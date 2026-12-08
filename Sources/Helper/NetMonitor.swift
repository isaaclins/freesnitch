import Foundation
import Darwin

final class NetMonitor: @unchecked Sendable {
    private var lsofTimer: DispatchSourceTimer?
    private var trafficTimer: DispatchSourceTimer?
    private var nettopProc: Process?
    private var nettopInput: Pipe?
    private var nettopOutput: FileHandle?
    /// Bumped on every start and stop, so output from a nettop that has
    /// already been replaced is dropped instead of landing in the new frame.
    private var nettopGeneration = 0
    /// Signed bundle id per process (pid and its executable path), so a
    /// binary swapped in at a path never inherits an earlier process's id.
    private var bundleIDs: [Int32: (path: String, id: CodeSigningIdentity.SignedBundle?)] = [:]
    /// Processes whose signature could not be read, and when to try again, so
    /// an app updated on disk while it runs is not checked on every poll.
    private var bundleIDRetry: [Int32: (path: String, after: Date)] = [:]
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.netmon", qos: .utility)

    var onConnections: (([Connection]) -> Void)?
    var onSample: ((TrafficSample) -> Void)?
    var onProcessUsage: (([ProcessUsage]) -> Void)?

    private var lastInterfaceTotals: [String: InterfaceTotals] = [:]
    private var lastTrafficUptime: TimeInterval = 0
    /// nettop output not yet cut into lines, as bytes: a pipe read can end
    /// inside a multibyte character, so text is decoded only up to the last
    /// newline (#470).
    private var pending = Data()
    private var frame: [String] = []
    /// Bytes per open socket from the latest nettop frame. lsof lists the
    /// connections but carries no byte counts, so without these every
    /// destination, country and app row in the Monitor read 0 bytes (#466).
    private var socketBytes: [SocketKey: SocketBytes] = [:]
    private(set) var isRunning = false
    /// The data sources that are not running and why, by source. nettop gives
    /// per-app usage and byte counts, lsof the connection list; the traffic
    /// graph comes from interface counters and keeps moving without either,
    /// so a monitor missing one looked healthy (#254). Under its own lock, not
    /// `queue`: status reads it, and must not wait behind an lsof poll.
    private var failures: [MonitorSource: String] = [:]
    private var lsofPolls = 0
    private let failuresLock = NSLock()
    private let nettopPath: String
    private let lsofPath: String

    /// The paths are fixed in the helper; a test points them at a missing or
    /// failing tool to replay a source that can't run.
    init(nettopPath: String = "/usr/bin/nettop", lsofPath: String = "/usr/sbin/lsof") {
        self.nettopPath = nettopPath
        self.lsofPath = lsofPath
    }

    /// Start and stop arrive on XPC threads while nettop output is parsed on
    /// `queue`; running both there keeps the frame state single-threaded.
    /// Returns the sources that could not start. A restart keeps what was
    /// failing until that source starts, so a recovery is logged and a
    /// source that is still down doesn't read healthy in between.
    @discardableResult
    func start() -> [MonitorSourceFailure] {
        queue.sync {
            stopLocked()   // idempotent: tear down any existing pollers before (re)starting
            startTrafficSampling()
            startNettop()
            // An lsof that can't start is in the start reply, not only in a
            // status a poll later. Only its launch is checked here: a full
            // scan can take seconds on a busy Mac and would hold up helper
            // launch and Restart Monitor.
            probeLsofLaunch()
            startLsofPolling()
            isRunning = true
        }
        return sourceFailures
    }

    /// The sources that are not running right now, nettop first.
    var sourceFailures: [MonitorSourceFailure] {
        failuresLock.lock(); defer { failuresLock.unlock() }
        return MonitorSource.allCases.compactMap { source in
            failures[source].map { MonitorSourceFailure(source: source.rawValue, reason: $0) }
        }
    }

    /// lsof polls finished since this monitor was made, so a test can wait for
    /// one instead of sleeping.
    var lsofPollCount: Int {
        failuresLock.lock(); defer { failuresLock.unlock() }
        return lsofPolls
    }

    /// Called on each change of a source's state, after it is logged: the
    /// reason it stopped, or nil when it runs again. For tests.
    var onSourceChange: ((MonitorSource, String?) -> Void)?

    /// Logs a source going down once, not on every poll, and its recovery
    /// once. A source that was never down has nothing to recover from.
    private func setFailure(_ source: MonitorSource, _ reason: String?) {
        failuresLock.lock()
        let changed = failures[source] != reason
        if let reason { failures[source] = reason } else { failures.removeValue(forKey: source) }
        failuresLock.unlock()
        guard changed else { return }
        if let reason {
            PSLog.error(PSLog.netmon, "\(public: source.rawValue) is not running: \(public: reason)")
        } else {
            PSLog.notice(PSLog.netmon, "\(public: source.rawValue) is running again")
        }
        onSourceChange?(source, reason)
    }

    /// Stopping on purpose is not a failure: nothing is reported afterwards.
    /// Cleared on `queue`, so a start that follows can't have its failures
    /// erased.
    func stop() {
        queue.sync {
            stopLocked()
            failuresLock.lock()
            failures = [:]
            failuresLock.unlock()
        }
    }

    private func stopLocked() {
        lsofTimer?.cancel(); lsofTimer = nil
        trafficTimer?.cancel(); trafficTimer = nil
        lastInterfaceTotals = [:]
        nettopGeneration += 1
        nettopOutput?.readabilityHandler = nil; nettopOutput = nil
        nettopProc?.terminate(); nettopProc = nil
        nettopInput = nil
        pending = Data(); frame = []
        socketBytes = [:]
        isRunning = false
    }

    private func startLsofPolling() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1.0, repeating: .seconds(2))
        t.setEventHandler { [weak self] in self?.pollLsof() }
        t.resume()
        lsofTimer = t
    }

    /// Launches `lsof -v`, which prints its version and exits, without
    /// waiting for it. A launch that throws is the same failure a poll would
    /// record, with the same reason; one that works leaves any earlier failure
    /// for the next poll to clear.
    private func probeLsofLaunch() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: lsofPath)
        p.arguments = ["-v"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch {
            setFailure(.lsof, "could not start (\(error.localizedDescription))")
        }
    }

    private func pollLsof() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: lsofPath)
        // `P` is lsof's protocol name (TCP/UDP). Without it every connected
        // socket was labelled tcp, including UDP (#253).
        p.arguments = ["-i", "-n", "-P", "-F", "pcnTP"]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = Pipe()
        do { try p.run() } catch {
            // Was silent: the connection list stayed empty with nothing in
            // the log (#254).
            setFailure(.lsof, "could not start (\(error.localizedDescription))")
            countLsofPoll()
            return
        }
        setFailure(.lsof, nil)
        defer { countLsofPoll() }
        // Drain the pipe BEFORE waiting. `lsof -i` on a busy Mac easily exceeds
        // the 64 KB pipe buffer, and waiting first deadlocks the monitor queue
        // permanently: lsof blocks writing, we block waiting, and the
        // connection list never updates again.
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard let txt = String(data: data, encoding: .utf8) else { return }
        onConnections?(parseLsofOutput(txt))
    }

    private func countLsofPoll() {
        failuresLock.lock(); lsofPolls += 1; failuresLock.unlock()
    }

    /// Connections from one `lsof -F pcnTP` dump. Internal so a test can feed
    /// TCP and UDP lines without running lsof.
    func parseLsofOutput(_ txt: String) -> [Connection] {
        var conns: [Connection] = []
        // A socket shared by two descriptors is listed once per descriptor;
        // counting it twice would double its bytes in every sum.
        var seen = Set<SocketKey>()
        var pid: Int32 = 0
        var pname = ""
        // lsof writes `PTCP` / `PUDP` (and rarer names) once per file, before
        // that file's `n` address. Lowercase matches Connection.protocolName.
        var protocolName = "tcp"
        for line in txt.split(separator: "\n") {
            guard let first = line.first else { continue }
            let rest = String(line.dropFirst())
            switch first {
            case "p":
                pid = Int32(rest) ?? 0
                protocolName = "tcp"
            case "c":
                pname = rest
            case "f":
                // Each file starts with `f`; a file without its own `P`
                // must not inherit the previous socket's protocol.
                protocolName = "tcp"
            case "P":
                let name = rest.lowercased()
                if !name.isEmpty { protocolName = name }
            case "n":
                if let (parsed, localIP) = parseN(line: rest, pid: pid, name: pname,
                                                  protocolName: protocolName) {
                    var c = parsed
                    let key = SocketKey(pid: pid, protocolName: c.protocolName,
                                        localAddress: NetMonitor.normalizedAddress(localIP), localPort: c.localPort,
                                        remoteAddress: NetMonitor.normalizedAddress(c.remoteIP),
                                        remotePort: c.remotePort)
                    guard seen.insert(key).inserted else { continue }
                    if let bytes = socketBytes[key] {
                        c.bytesIn = bytes.bytesIn
                        c.bytesOut = bytes.bytesOut
                    }
                    conns.append(c)
                }
            default: break
            }
        }
        return conns
    }

    private func parseN(line: String, pid: Int32, name: String,
                        protocolName: String) -> (Connection, localIP: String)? {
        guard line.contains("->") else { return nil }
        let parts = line.split(separator: " ").map(String.init)
        let addrPart = parts.first ?? line
        let halves = addrPart.split(separator: "-", maxSplits: 1).map(String.init)
        guard halves.count == 2 else { return nil }
        let local = halves[0]
        let remoteRaw = halves[1].hasPrefix(">") ? String(halves[1].dropFirst()) : halves[1]
        guard let (lip, lport) = splitHostPort(local) else { return nil }
        guard let (rip, rport) = splitHostPort(remoteRaw) else { return nil }
        let path = pidPath(pid)
        let bundle = bundleID(forPath: path, pid: pid)
        return (Connection(
            pid: pid,
            processName: name,
            processPath: path,
            processBundleId: bundle?.identifier,
            processTeamId: bundle?.team,
            localAddress: NetMonitor.normalizedAddress(lip),
            localPort: lport,
            remoteHost: rip,
            remoteIP: rip,
            remotePort: rport,
            direction: .outgoing,
            status: .established,
            protocolName: protocolName
        ), lip)
    }

    private func splitHostPort(_ s: String) -> (String, Int)? {
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let after = s.index(after: close)
            guard after < s.endIndex, s[after] == ":" else { return nil }
            let port = Int(s[s.index(after: after)...]) ?? 0
            return (host, port)
        }
        guard let lastColon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[s.startIndex..<lastColon])
        let portStr = s[s.index(after: lastColon)...]
        return (host, Int(portStr) ?? 0)
    }

    /// One syscall instead of spawning `ps` for every connection on every
    /// poll, which on a busy Mac was hundreds of processes every two seconds.
    private func pidPath(_ pid: Int32) -> String {
        guard pid > 0 else { return "" }
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return "" }
        return String(cString: buf)
    }

    /// The bundle id from the process's valid, Apple-issued code signature,
    /// never from its unsigned Info.plist (#351, see `CodeSigningIdentity`).
    /// It is checked for the running process and cached per process; a
    /// lookup that could not read any signature is not cached, so the next
    /// poll tries again.
    private func bundleID(forPath path: String, pid: Int32) -> CodeSigningIdentity.SignedBundle? {
        guard !path.isEmpty, pid > 0 else { return nil }
        if let cached = bundleIDs[pid], cached.path == path { return cached.id }
        if let retry = bundleIDRetry[pid], retry.path == path, retry.after > Date() { return nil }
        if bundleIDs.count > 1024 { bundleIDs.removeAll() }
        if bundleIDRetry.count > 1024 { bundleIDRetry.removeAll() }
        switch CodeSigningIdentity.resolve(executablePath: path, auditToken: nil, pid: pid, fileFallback: false) {
        case .unavailable:
            bundleIDRetry[pid] = (path, Date().addingTimeInterval(60))
            return nil
        case .noBundle:
            bundleIDs[pid] = (path, nil)
            return nil
        case .resolved(let signed):
            bundleIDs[pid] = (path, signed)
            return signed
        }
    }

    private func startNettop() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: nettopPath)
        // Per socket, not per process (`-P`): the socket lines are what give
        // each connection its bytes (#466). `-n` keeps addresses numeric, as
        // lsof writes them.
        p.arguments = ["-x", "-n", "-L", "0", "-J", "bytes_in,bytes_out", "-s", "1"]
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = Pipe()
        // nettop watches its standard input, and at end of file that watch
        // fires without pause: launchd gives the helper /dev/null, so nettop
        // spun at over 100% CPU on an idle Mac (#142, #144). A pipe that stays
        // open and never carries data keeps it asleep between samples.
        let input = Pipe(); p.standardInput = input
        let generation = nettopGeneration
        // A nettop that exits on its own leaves per-app usage empty for good;
        // say so. One stopped or replaced here has an older generation.
        p.terminationHandler = { [weak self] proc in
            let status = proc.terminationStatus
            let signalled = proc.terminationReason == .uncaughtSignal
            self?.queue.async { [weak self] in
                guard let self, self.nettopGeneration == generation else { return }
                self.setFailure(.nettop, signalled ? "stopped by signal \(status)" : "exited with status \(status)")
            }
        }
        do { try p.run() } catch {
            setFailure(.nettop, "could not start (\(error.localizedDescription))")
            return
        }
        setFailure(.nettop, nil)
        nettopProc = p
        nettopInput = input
        nettopOutput = pipe.fileHandleForReading
        pending = Data(); frame = []

        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            // At end of file the handler keeps firing with empty reads,
            // millions of times a second, until it is removed. Every nettop
            // that stopped or was replaced left the helper spinning (#144).
            if data.isEmpty { handle.readabilityHandler = nil; return }
            self?.queue.async { [weak self] in
                guard let self, self.nettopGeneration == generation else { return }
                self.ingestNettop(data)
            }
        }
    }

    /// nettop writes one *frame* per interval: a `,bytes_in,bytes_out,` header
    /// followed by one cumulative line per process and per socket. A pipe read is not a frame -
    /// it can split mid-line or carry half a frame - so reading whatever arrived
    /// as a frame produced nonsense (multi-GB/s spikes). Buffer, cut on the
    /// header, and only report whole frames.
    ///
    /// Cut in one pass: per-socket output is several times longer than the
    /// per-process output was, and copying the rest of the buffer after
    /// every line made each burst cost the square of its size (#466).
    ///
    /// Buffered as bytes, not text: a read that ended inside a multibyte
    /// character (an accented or non-Latin process name) failed to decode and
    /// was dropped whole, losing every line in it (#470). A newline byte is
    /// never part of a multibyte character, so everything up to the last one
    /// decodes cleanly; the rest waits for the next read. A byte that still
    /// isn't UTF-8 becomes U+FFFD instead of costing the read.
    /// Runs on `queue`; internal so a test can feed it chunks.
    func ingestNettop(_ chunk: Data) {
        pending.append(chunk)
        guard let lastNewline = pending.lastIndex(of: UInt8(ascii: "\n")) else { return }
        let complete = String(decoding: pending[pending.startIndex..<lastNewline], as: UTF8.self)
        let rest = Data(pending[pending.index(after: lastNewline)...])
        for sub in complete.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(sub)
            if line.hasPrefix(",bytes_in") {
                if !frame.isEmpty { completeFrame(frame) }
                frame = []
            } else if !line.isEmpty {
                frame.append(line)
            }
        }
        pending = rest
    }

    private func completeFrame(_ lines: [String]) {
        let parsed = NetMonitor.parseFrame(lines)
        socketBytes = parsed.sockets
        onProcessUsage?(parsed.usages)
    }

    /// One open socket, as both nettop and lsof can name it, with both
    /// addresses in the form `normalizedAddress` gives: two connections of
    /// one process can share both ports, and a TCP and a UDP socket can share
    /// every endpoint (TCP 443 next to QUIC 443 to one server), so the
    /// protocol is part of the key: lowercase `tcp` or `udp`.
    struct SocketKey: Hashable {
        let pid: Int32
        let protocolName: String
        let localAddress: String
        let localPort: Int
        let remoteAddress: String
        let remotePort: Int
    }

    /// The protocol of a nettop socket line, which starts `tcp4`, `tcp6`,
    /// `udp4`, `udp6` or `quic4` (QUIC runs over UDP, and lsof lists it as
    /// UDP). Spelled as lsof's protocol, lowercased, so the two sources agree.
    static func protocolName(nettopPrefix prefix: Substring) -> String {
        prefix.lowercased().hasPrefix("tcp") ? "tcp" : "udp"
    }

    /// One spelling per address. lsof writes a link-local IPv6 address with
    /// its interface inside it (`fe80:f::1`, interface 15) where nettop
    /// writes `fe80::1%en1`; both come out in lsof's form, so the same
    /// address on two interfaces stays two addresses. IPv4 behind IPv6
    /// (`::ffff:1.2.3.4`) comes out as plain IPv4.
    static func normalizedAddress(_ raw: String) -> String {
        var text = Substring(raw)
        if text.hasPrefix("["), text.hasSuffix("]") { text = text.dropFirst().dropLast() }
        var scope = ""
        if let percent = text.firstIndex(of: "%") {
            scope = String(text[text.index(after: percent)...])
            text = text[..<percent]
        }
        let plain = String(text)
        var v4 = in_addr()
        if inet_pton(AF_INET, plain, &v4) == 1 { return plain }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, plain, &v6) == 1 else { return plain.lowercased() }
        var bytes = withUnsafeBytes(of: &v6) { Array($0) }
        if bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff {
            return bytes[12...].map(String.init).joined(separator: ".")
        }
        // The kernel keeps a link-local address's interface in its second
        // group, which is what lsof shows.
        if bytes[0] == 0xfe, bytes[1] & 0xc0 == 0x80, bytes[2] == 0, bytes[3] == 0, !scope.isEmpty {
            let index = UInt32(scope) ?? if_nametoindex(scope)
            bytes[2] = UInt8((index >> 8) & 0xff)
            bytes[3] = UInt8(index & 0xff)
        }
        withUnsafeMutableBytes(of: &v6) { $0.copyBytes(from: bytes) }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &v6, &out, socklen_t(out.count)) != nil else { return plain.lowercased() }
        return String(cString: out)
    }

    struct SocketBytes: Equatable {
        var bytesIn: Int64
        var bytesOut: Int64
    }

    /// Reads one nettop frame: a cumulative `name.pid,in,out,` line per
    /// process, each followed by a `proto local<->remote,in,out,` line per
    /// socket of that process. Listening sockets and sockets without counts
    /// are skipped.
    static func parseFrame(_ lines: [String]) -> (usages: [ProcessUsage], sockets: [SocketKey: SocketBytes]) {
        var usages: [ProcessUsage] = []
        var sockets: [SocketKey: SocketBytes] = [:]
        var currentPID: Int32?
        for line in lines {
            let parts = line.split(separator: ",", omittingEmptySubsequences: false)
            guard parts.count >= 3 else { continue }
            let identifier = String(parts[0])
            let bin = Int64(parts[1])
            let bout = Int64(parts[2])

            if let arrow = identifier.range(of: "<->") {
                guard let pid = currentPID, let bin, let bout,
                      let space = identifier[..<arrow.lowerBound].firstIndex(of: " "),
                      let local = endpoint(identifier[identifier.index(after: space)..<arrow.lowerBound]),
                      let remote = endpoint(identifier[arrow.upperBound...]),
                      local.port > 0, remote.port > 0 else { continue }
                let key = SocketKey(pid: pid, protocolName: protocolName(nettopPrefix: identifier[..<space]),
                                    localAddress: normalizedAddress(local.host), localPort: local.port,
                                    remoteAddress: normalizedAddress(remote.host), remotePort: remote.port)
                var total = sockets[key] ?? SocketBytes(bytesIn: 0, bytesOut: 0)
                total.bytesIn &+= bin
                total.bytesOut &+= bout
                sockets[key] = total
                continue
            }

            let separator = identifier.lastIndex(of: ".")
            let processName: String
            let pid: Int32?
            if let separator,
               let parsedPID = Int32(String(identifier[identifier.index(after: separator)...])) {
                processName = String(identifier[..<separator])
                pid = parsedPID
            } else {
                processName = identifier
                pid = nil
            }
            currentPID = pid
            guard let bin, let bout else { continue }
            usages.append(ProcessUsage(processName: processName, pid: pid, bytesIn: bin, bytesOut: bout))
        }
        return (usages, sockets)
    }

    /// Address and port of a nettop endpoint: `1.2.3.4:443` for IPv4,
    /// `fe80::1%en1.443` for IPv6. `*` (no port) gives nil.
    private static func endpoint(_ text: Substring) -> (host: String, port: Int)? {
        let colon = text.lastIndex(of: ":")
        let dot = text.lastIndex(of: ".")
        guard let cut = [colon, dot].compactMap({ $0 }).max(),
              let port = Int(text[text.index(after: cut)...]) else { return nil }
        return (String(text[..<cut]), port)
    }

    /// The live speed comes from the interface counters, once a second.
    /// nettop block-buffers into a pipe, so its frames arrive in bursts of
    /// about eleven every eleven seconds; a rate taken from their arrival
    /// times updated the menu bar every ten seconds or more (#156).
    private func startTrafficSampling() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: NetMonitor.trafficSampleInterval, leeway: .milliseconds(100))
        t.setEventHandler { [weak self] in self?.sampleTraffic() }
        t.resume()
        trafficTimer = t
    }

    /// How often the live speed is sampled (#156).
    static let trafficSampleInterval: DispatchTimeInterval = .seconds(1)

    private func sampleTraffic() {
        recordTraffic(NetMonitor.interfaceTotals(), at: ProcessInfo.processInfo.systemUptime)
    }

    /// One tick of the live speed: the rate since the previous reading, from
    /// the uptime the reading was taken at, so a tick that fires late on a
    /// busy Mac still reports bytes per second. Runs on `queue`; the time is a
    /// parameter so a test can drive it without waiting on a real clock.
    func recordTraffic(_ totals: [String: InterfaceTotals], at now: TimeInterval) {
        let previous = lastInterfaceTotals
        let dt = now - lastTrafficUptime
        lastInterfaceTotals = totals
        lastTrafficUptime = now
        // The first reading is only a baseline: the counters run since boot.
        guard !previous.isEmpty, dt > 0 else { return }
        let (deltaIn, deltaOut) = NetMonitor.delta(from: previous, to: totals)
        onSample?(TrafficSample(timestamp: Date(),
                                bytesIn: Int64(Double(deltaIn) / dt),
                                bytesOut: Int64(Double(deltaOut) / dt)))
    }

    struct InterfaceTotals: Equatable {
        var bytesIn: UInt64
        var bytesOut: UInt64
    }

    /// Bytes moved since the previous reading, summed over the interfaces in
    /// both. An interface that appeared, vanished or was reset (its counter
    /// went down) contributes nothing for this second rather than a negative
    /// or since-boot jump.
    static func delta(from previous: [String: InterfaceTotals],
                      to current: [String: InterfaceTotals]) -> (UInt64, UInt64) {
        var bytesIn: UInt64 = 0
        var bytesOut: UInt64 = 0
        for (name, now) in current {
            guard let before = previous[name] else { continue }
            if now.bytesIn >= before.bytesIn { bytesIn &+= now.bytesIn - before.bytesIn }
            if now.bytesOut >= before.bytesOut { bytesOut &+= now.bytesOut - before.bytesOut }
        }
        return (bytesIn, bytesOut)
    }

    /// Byte counters of the interfaces traffic really leaves the Mac by:
    /// Ethernet-like ones (Wi-Fi, Ethernet, USB tethering) and cellular.
    /// Loopback, tunnels and bridges are left out, because their traffic is
    /// also counted on the interface it leaves by, and a VPN would otherwise
    /// count every byte twice. So are AirDrop, Sidecar, Internet Sharing and
    /// virtual machine interfaces, which are Ethernet-like but carry traffic
    /// that is local or counted again on the real interface.
    ///
    /// The per-interface MIB is read because it is exact and 64-bit for any
    /// user. `getifaddrs` and `NET_RT_IFLIST2` return counters truncated to
    /// 32 bits and rounded, which wrap every half minute at 1 Gbit/s.
    static func interfaceTotals() -> [String: InterfaceTotals] {
        guard let list = if_nameindex() else { return [:] }
        defer { if_freenameindex(list) }
        var totals: [String: InterfaceTotals] = [:]
        var entry = list
        while entry.pointee.if_index != 0, let rawName = entry.pointee.if_name {
            defer { entry += 1 }
            let name = String(cString: rawName)
            guard !excludedInterfacePrefixes.contains(where: { name.hasPrefix($0) }) else { continue }
            var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA,
                                Int32(entry.pointee.if_index), IFDATA_GENERAL]
            var data = ifmibdata()
            var length = MemoryLayout<ifmibdata>.size
            guard sysctl(&mib, UInt32(mib.count), &data, &length, nil, 0) == 0,
                  data.ifmd_flags & UInt32(IFF_LOOPBACK) == 0,
                  [IFT_ETHER, IFT_CELLULAR].contains(Int32(data.ifmd_data.ifi_type)) else { continue }
            totals[name] = InterfaceTotals(bytesIn: data.ifmd_data.ifi_ibytes,
                                           bytesOut: data.ifmd_data.ifi_obytes)
        }
        return totals
    }

    /// AirDrop and peer-to-peer Wi-Fi (awdl, llw, nan), Internet Sharing's
    /// access point (ap), the Mac's internal links (anpi) and virtual
    /// machines (vmenet).
    private static let excludedInterfacePrefixes = ["awdl", "llw", "nan", "ap", "anpi", "vmenet"]
}
