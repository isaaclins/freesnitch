#!/usr/bin/env bash
# The DNS proxy must only be reachable from this Mac (issue #205).
#
# The harness compiles the shipping helper sources. For the bind checks it
# starts a plain TCP listener with DNSProxy.listenerParameters and the helper's
# DNSUDPListener on a free high port, so it tests exactly the bind the helper
# uses. Other checks start a real DNSProxy, also on a free high port. Nothing
# touches port 53 or the Mac's DNS settings. It checks:
#
#   - 127.0.0.1 and ::1 accept TCP connections and UDP datagrams,
#   - the same port on every non-loopback address of this Mac does not,
#   - a wildcard bind (what the helper did before) does accept on those
#     addresses, so the harness can tell the bug from the fix,
#   - DNSProxy.isLoopbackPeer accepts only loopback peers,
#   - a listener whose port is already taken is created without a throw and
#     fails later in its state handler, and the helper's handler then stops
#     the proxy reporting itself running for 127.0.0.1 (UDP and TCP) but not
#     for ::1 (issue #490), checked on the handler alone and on a real
#     DNSProxy started on a squatted high port, never on port 53,
#   - each failure is recorded with its transport, address and reason, and
#     the helper status names which transport failed (issue #265),
#   - once a port conflict is released, the same proxy brings all four
#     listeners back and accepts TCP on ::1,
#   - a restart waits for the old listeners to report cancelled: while they
#     can't, it gives up after about two seconds without claiming to run,
#     and a retry once they can starts cleanly,
#   - overlapping start() and stop() calls from many queues at once end with
#     exactly one set of listeners: after concurrent starts the proxy runs and
#     answers, and after the final stop every 127.0.0.1 and ::1 port is free
#     again, so no start left a set behind that nothing cancels (issue #501),
#   - 4,000 lookups from ten clients at once, each from an ordinary socket of
#     its own, all get their answer over 127.0.0.1 and ::1, and so do several
#     lookups sent from one socket without waiting (issue #903).
#
# A runner with no non-loopback IPv4 or IPv6 address skips the LAN half and
# says so; the loopback and peer checks still run.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-dns-loopback.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network
import Darwin

struct Checks {
    var failures = 0
    mutating func expect(_ ok: Bool, _ message: String) {
        if ok { print("  ok   \(message)") } else { print("  FAIL \(message)"); failures += 1 }
    }
}

/// Records the first readiness or failure for each listener in one start.
final class ListenerOutcomes {
    struct Endpoint: Hashable {
        let transport: String
        let address: String
    }

    private let expected = Set(DNSProxy.loopbackHosts.flatMap { host in
        ["udp", "tcp"].map { Endpoint(transport: $0, address: "\(host)") }
    })
    private let condition = NSCondition()
    private var outcomes: [Endpoint: Bool] = [:]

    func record(transport: String, address: String, ready: Bool) {
        let endpoint = Endpoint(transport: transport, address: address)
        condition.lock(); defer { condition.unlock() }
        guard expected.contains(endpoint), outcomes[endpoint] == nil else { return }
        outcomes[endpoint] = ready
        if outcomes.count == expected.count { condition.signal() }
    }

    func waitForAll() -> [Endpoint: Bool]? {
        let deadline = Date().addingTimeInterval(5)
        condition.lock(); defer { condition.unlock() }
        while outcomes.count < expected.count {
            if !condition.wait(until: deadline), outcomes.count < expected.count { return nil }
        }
        return outcomes
    }

    func reset() {
        condition.lock(); defer { condition.unlock() }
        outcomes.removeAll()
    }
}

/// Every address of this Mac that is up and not loopback or link-local.
func externalAddresses() -> [NWEndpoint.Host] {
    var hosts: [NWEndpoint.Host] = []
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0, let first = list else { return [] }
    defer { freeifaddrs(list) }
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = cursor {
        defer { cursor = entry.pointee.ifa_next }
        let flags = Int32(entry.pointee.ifa_flags)
        guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let addr = entry.pointee.ifa_addr else { continue }
        var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let family = Int32(addr.pointee.sa_family)
        guard family == AF_INET || family == AF_INET6 else { continue }
        let length = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
        guard getnameinfo(addr, length, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
        let text = String(cString: buffer)
        if family == AF_INET, let v4 = IPv4Address(text), !v4.isLinkLocal { hosts.append(.ipv4(v4)) }
        if family == AF_INET6, !text.contains("%"), let v6 = IPv6Address(text), !v6.isLinkLocal { hosts.append(.ipv6(v6)) }
    }
    return hosts
}

/// A TCP listener with `tcp` and the helper's UDP listener on `host`, waited
/// for until both are bound. Without a host, for the wildcard control, only the
/// TCP one, on every address.
final class Bound {
    private var cancels: [() -> Void] = []
    var tcpAccepted = 0
    var udpReceived = 0
    /// isLoopbackPeer of every peer the listeners really heard from.
    var peerVerdicts: [Bool] = []
    /// Signalled once per accepted TCP connection and per received datagram,
    /// so the probes wait for an arrival instead of sleeping.
    let tcpArrival = DispatchSemaphore(value: 0)
    let udpArrival = DispatchSemaphore(value: 0)
    let lock = NSLock()
    let queue = DispatchQueue(label: "harness")

    init(tcp: NWParameters, host: NWEndpoint.Host?, port: NWEndpoint.Port) throws {
        let ready = DispatchSemaphore(value: 0)
        var failed = false
        let state: (NWListener.State) -> Void = { state in
            switch state {
            case .ready: ready.signal()
            case .failed: failed = true; ready.signal()
            default: break
            }
        }
        let tcpListener = host == nil ? try NWListener(using: tcp, on: port) : try NWListener(using: tcp)
        tcpListener.stateUpdateHandler = state
        tcpListener.newConnectionHandler = { [weak self] conn in
            guard let self else { return }
            self.lock.lock()
            self.peerVerdicts.append(DNSProxy.isLoopbackPeer(conn.endpoint)); self.tcpAccepted += 1
            self.lock.unlock()
            conn.start(queue: self.queue)
            self.tcpArrival.signal()
            conn.cancel()
        }
        tcpListener.start(queue: queue)
        cancels.append { tcpListener.cancel() }
        if let host {
            let udp = DNSUDPListener(host: host, port: port, queue: queue)
            udp.onState = state
            udp.onDatagram = { [weak self] _, peer, _ in
                guard let self else { return }
                self.lock.lock()
                self.peerVerdicts.append(DNSProxy.isLoopbackPeer(peer)); self.udpReceived += 1
                self.lock.unlock()
                self.udpArrival.signal()
            }
            udp.start()
            cancels.append { udp.cancel() }
        }
        for _ in cancels { _ = ready.wait(timeout: .now() + 5) }
        if failed { throw NSError(domain: "harness", code: 1, userInfo: [NSLocalizedDescriptionKey: "listener failed"]) }
    }
    func verdicts() -> [Bool] { lock.lock(); defer { lock.unlock() }; return peerVerdicts }
    func counts() -> (Int, Int) { lock.lock(); defer { lock.unlock() }; return (tcpAccepted, udpReceived) }
    func cancel() { cancels.forEach { $0() } }
}

/// True when a TCP connection to host:port reaches the ready state.
func tcpConnects(_ host: NWEndpoint.Host, _ port: NWEndpoint.Port) -> Bool {
    let conn = NWConnection(host: host, port: port, using: .tcp)
    let done = DispatchSemaphore(value: 0)
    var ready = false
    conn.stateUpdateHandler = { state in
        switch state {
        case .ready: ready = true; done.signal()
        case .failed, .waiting, .cancelled: done.signal()
        default: break
        }
    }
    conn.start(queue: DispatchQueue(label: "tcp-probe"))
    _ = done.wait(timeout: .now() + 3)
    conn.cancel()
    return ready
}

/// Sends one datagram to host:port.
func sendUDP(_ host: NWEndpoint.Host, _ port: NWEndpoint.Port) {
    let conn = NWConnection(host: host, port: port, using: .udp)
    let done = DispatchSemaphore(value: 0)
    conn.stateUpdateHandler = { state in
        if case .ready = state {
            conn.send(content: Data([0x12, 0x34]), completion: .contentProcessed { _ in done.signal() })
        } else if case .failed = state { done.signal() }
    }
    conn.start(queue: DispatchQueue(label: "udp-probe"))
    _ = done.wait(timeout: .now() + 3)
    conn.cancel()
}

/// Sends one lookup per id from a single ordinary socket, all at once, and
/// returns how many of them got their own answer. An `NWConnection` would be
/// too slow to set up to show a lookup lost between two clients (#903).
func lookups(_ ids: [UInt16], _ host: NWEndpoint.Host, _ port: NWEndpoint.Port) -> Int {
    var hints = addrinfo(); hints.ai_socktype = SOCK_DGRAM; hints.ai_flags = AI_NUMERICHOST
    var found: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo("\(host)", "\(port.rawValue)", &hints, &found) == 0, let to = found else { return 0 }
    defer { freeaddrinfo(found) }
    let fd = socket(to.pointee.ai_family, SOCK_DGRAM, 0); defer { close(fd) }
    var patience = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &patience, socklen_t(MemoryLayout<timeval>.size))
    guard connect(fd, to.pointee.ai_addr, to.pointee.ai_addrlen) == 0 else { return 0 }
    for id in ids {
        let query = [UInt8](SystemDNSProbe.query(id: id, name: "burst\(id).example"))
        _ = Darwin.send(fd, query, query.count, 0)
    }
    var missing = Set(ids)
    var buffer = [UInt8](repeating: 0, count: 512)
    while !missing.isEmpty {
        guard recv(fd, &buffer, buffer.count, 0) >= 12 else { break }
        missing.remove(UInt16(buffer[0]) << 8 | UInt16(buffer[1]))
    }
    return ids.count - missing.count
}

/// Squats `proto` on host:port without address reuse; nil if it can't. A taken
/// port is reported to the state handler, so that ends the wait at once.
func squat(_ proto: String, _ host: NWEndpoint.Host, _ port: NWEndpoint.Port) -> NWListener? {
    let params: NWParameters = proto == "udp" ? .udp : .tcp
    params.requiredLocalEndpoint = .hostPort(host: host, port: port)
    guard let l = try? NWListener(using: params) else { return nil }
    let settled = DispatchSemaphore(value: 0)
    var bound = false
    l.newConnectionHandler = { $0.cancel() }
    l.stateUpdateHandler = { state in
        switch state {
        case .ready: bound = true; settled.signal()
        case .failed: settled.signal()
        default: break
        }
    }
    l.start(queue: DispatchQueue(label: "squat"))
    guard settled.wait(timeout: .now() + 5) == .success, bound else { l.cancel(); return nil }
    return l
}
/// Cancels `l` and waits until it has let go of its port.
func release(_ l: NWListener) -> Bool {
    let gone = DispatchSemaphore(value: 0)
    l.stateUpdateHandler = { if case .cancelled = $0 { gone.signal() } }
    l.cancel()
    return gone.wait(timeout: .now() + 5) == .success
}
/// True when nothing holds `proto` on host:port anymore: a squatter
/// without address reuse can bind it. A cancelled listener lets go of
/// its socket on its own queue, so a quick failure is tried again
/// for up to 3 s; a squat that hangs uses its own 5 s timeout once.
func isFree(_ proto: String, _ host: NWEndpoint.Host, _ port: NWEndpoint.Port) -> Bool {
    let deadline = DispatchTime.now() + 3
    repeat {
        if let l = squat(proto, host, port) { _ = release(l); return true }
        Thread.sleep(forTimeInterval: 0.05)
    } while DispatchTime.now() < deadline
    return false
}
/// True when udp and tcp on every loopback address can bind `port`.
func allFree(_ port: NWEndpoint.Port) -> Bool {
    DNSProxy.loopbackHosts.allSatisfy { host in ["udp", "tcp"].allSatisfy { isFree($0, host, port) } }
}

/// A random high port that nothing on this Mac holds on any loopback address,
/// for udp or tcp. A random port alone collides now and then with a socket of
/// something else on a busy Mac, which would look like a failed bind or start
/// (#506). Each candidate is squatted once per address and transport and let
/// go again. The range stays below 49152, where the ports start that macOS
/// hands out for outgoing connections, so none of those can take the port
/// between this check and the test's own bind (#870). If 50 candidates in a
/// row are taken, the run stops and says so instead of testing on a port it
/// could not check.
func freePort() -> NWEndpoint.Port {
    for _ in 0..<50 {
        let port = NWEndpoint.Port(rawValue: UInt16.random(in: 40000...49151))!
        let free = DNSProxy.loopbackHosts.allSatisfy { host in
            ["udp", "tcp"].allSatisfy { proto in squat(proto, host, port).map(release) ?? false }
        }
        if free { return port }
    }
    print("  FAIL no port in 40000-49151 was free for udp and tcp on every loopback address after 50 tries")
    exit(1)
}

@main
struct Main {
    static func main() {
        var checks = Checks()
        let external = externalAddresses()

        print("peer check")
        func peer(_ text: String) -> Bool {
            DNSProxy.isLoopbackPeer(.hostPort(host: NWEndpoint.Host(text), port: 53))
        }
        checks.expect(peer("127.0.0.1"), "127.0.0.1 is a loopback peer")
        checks.expect(peer("127.8.9.10"), "127.8.9.10 is a loopback peer")
        checks.expect(peer("::1"), "::1 is a loopback peer")
        checks.expect(peer("::ffff:127.0.0.1"), "::ffff:127.0.0.1 is a loopback peer")
        for text in ["::127.0.0.1", "192.168.1.20", "10.0.0.2", "100.64.1.1", "0.0.0.0", "fe80::1", "2001:db8::1", "::ffff:192.168.1.20", "::"] {
            checks.expect(!peer(text), "\(text) is not a loopback peer")
        }
        checks.expect(!DNSProxy.isLoopbackPeer(.service(name: "x", type: "_dns._udp", domain: "local", interface: nil)),
                      "a non host:port endpoint is not a loopback peer")
        checks.expect(DNSProxy.loopbackHosts.count == 2, "the proxy binds exactly two hosts")
        for host in DNSProxy.loopbackHosts {
            checks.expect(DNSProxy.isLoopbackPeer(.hostPort(host: host, port: 53)), "the proxy only binds loopback (\(host))")
        }

        print("what Settings counts as reaching the proxy")
        checks.expect(DNSProxy.loopbackHosts.map { "\($0)" } == [DNSProxyAddress.ipv4, DNSProxyAddress.ipv6],
                      "Settings and the helper agree on the proxy's addresses")
        for server in ["127.0.0.1", "::1"] {
            checks.expect(DNSProxyAddress.reachesProxy(server), "\(server) reaches the proxy")
        }
        for server in ["127.0.0.2", "127.0.0.53", "192.168.1.20", "9.9.9.9", "::", "fe80::1"] {
            checks.expect(!DNSProxyAddress.reachesProxy(server), "\(server) does not reach the proxy")
        }
        let own: Set<String> = ["127.0.0.1", "::1", "192.168.1.20", "fd00::20"]
        checks.expect(DNSProxyAddress.ownNetworkResolvers(["192.168.1.20", "9.9.9.9", "fd00::20"], own: own) == ["192.168.1.20", "fd00::20"],
                      "a DNS server set to this Mac's own network address is named")
        checks.expect(DNSProxyAddress.ownNetworkResolvers(["127.0.0.1", "::1", "127.0.0.2", "192.168.1.1"], own: own).isEmpty,
                      "loopback and other machines are not counted as this Mac's network address")

        print("helper bind")
        let port = freePort()
        var bound: [Bound] = []
        do {
            for host in DNSProxy.loopbackHosts {
                bound.append(try Bound(tcp: DNSProxy.listenerParameters(.tcp, host: host, port: port),
                                       host: host, port: port))
            }
        } catch {
            checks.expect(false, "binding the helper's loopback listeners on \(port): \(error)")
        }
        func total() -> (Int, Int) { bound.reduce((0, 0)) { ($0.0 + $1.counts().0, $0.1 + $1.counts().1) } }
        /// Waits up to `seconds` for any listener to report an arrival.
        func anyArrival(within seconds: Double) -> Bool {
            let deadline = DispatchTime.now() + seconds
            while DispatchTime.now() < deadline {
                for b in bound {
                    if b.tcpArrival.wait(timeout: .now()) == .success { return true }
                    if b.udpArrival.wait(timeout: .now()) == .success { return true }
                }
                Thread.sleep(forTimeInterval: 0.02)
            }
            return false
        }

        for (host, b) in zip(DNSProxy.loopbackHosts, bound) {
            checks.expect(tcpConnects(host, port), "tcp to \(host):\(port) is accepted")
            checks.expect(b.tcpArrival.wait(timeout: .now() + 5) == .success, "the tcp connection to \(host) reached its listener")
            sendUDP(host, port)
            checks.expect(b.udpArrival.wait(timeout: .now() + 5) == .success, "udp to \(host):\(port) is received")
        }

        if external.isEmpty {
            print("  skip no non-loopback address on this machine, the LAN half cannot run here")
        }
        for host in external {
            let (tcpBefore, udpBefore) = total()
            checks.expect(!tcpConnects(host, port), "tcp to \(host):\(port) is refused")
            sendUDP(host, port)
            // Proving that nothing arrived can only be a bounded wait.
            checks.expect(!anyArrival(within: 1), "nothing sent to \(host) arrived within a second")
            let (tcpAfter, udpAfter) = total()
            checks.expect(tcpAfter == tcpBefore, "no tcp connection from \(host) reached the listener")
            checks.expect(udpAfter == udpBefore, "no udp datagram sent to \(host) reached the listener")
        }
        let realPeers = bound.flatMap { $0.verdicts() }
        checks.expect(!realPeers.isEmpty && realPeers.allSatisfy { $0 },
                      "every peer really heard over loopback passes isLoopbackPeer (\(realPeers.count) seen)")
        bound.forEach { $0.cancel() }

        if !external.isEmpty {
            print("wildcard bind (the behaviour before #205), to prove the probe can see the bug")
            let wildPort = freePort()
            do {
                let tcp = NWParameters.tcp; tcp.allowLocalEndpointReuse = true
                let wild = try Bound(tcp: tcp, host: nil, port: wildPort)
                var reached = 0
                for host in external where tcpConnects(host, wildPort) {
                    if wild.tcpArrival.wait(timeout: .now() + 5) == .success { reached += 1 }
                }
                checks.expect(reached > 0, "a wildcard bind is reachable through a non-loopback address")
                // Over a LAN address the peer is that address, not loopback,
                // so the peer check would close these if the bind ever widened.
                let lanPeers = wild.verdicts()
                checks.expect(!lanPeers.isEmpty && !lanPeers.contains(true),
                              "connections really accepted through a non-loopback address fail isLoopbackPeer (\(lanPeers.count) seen)")
                wild.cancel()
            } catch {
                checks.expect(false, "binding the wildcard control listener: \(error)")
            }
        }

        print("a listener whose port is taken (#490)")
        for host in DNSProxy.loopbackHosts {
            let primary = host == DNSProxy.loopbackHosts[0]
            for proto in ["udp", "tcp"] {
                let takenPort = freePort()
                let base: () -> NWParameters = { proto == "udp" ? .udp : .tcp }
                // The squatter binds without address reuse, so the helper's
                // listener cannot share the port.
                let squatParams = base()
                squatParams.requiredLocalEndpoint = .hostPort(host: host, port: takenPort)
                let squatReady = DispatchSemaphore(value: 0)
                guard let squatter = try? NWListener(using: squatParams) else {
                    checks.expect(false, "could not create the \(proto) squatter on \(host)"); continue
                }
                squatter.newConnectionHandler = { $0.cancel() }
                squatter.stateUpdateHandler = { if case .ready = $0 { squatReady.signal() } }
                squatter.start(queue: DispatchQueue(label: "squatter"))
                guard squatReady.wait(timeout: .now() + 5) == .success else {
                    checks.expect(false, "the \(proto) squatter on \(host):\(takenPort) never got ready"); squatter.cancel(); continue
                }
                let failed = DispatchSemaphore(value: 0)
                let lock = NSLock()
                var reported: [DNSListenerFailure] = []
                let helperHandler = DNSProxy.listenerStateHandler(proto, host: host) { failure in
                    lock.lock(); reported.append(failure); lock.unlock()
                }
                let onState: (NWListener.State) -> Void = { state in
                    helperHandler(state)
                    if case .failed = state { failed.signal() }
                }
                let cancelListener: () -> Void
                if proto == "udp" {
                    let listener = DNSUDPListener(host: host, port: takenPort, queue: DispatchQueue(label: "taken"))
                    listener.onState = onState
                    listener.start()
                    cancelListener = { listener.cancel() }
                } else {
                    do {
                        let listener = try NWListener(using: DNSProxy.listenerParameters(.tcp, host: host, port: takenPort))
                        checks.expect(true, "tcp on a taken \(host) port is created without a throw")
                        listener.newConnectionHandler = { $0.cancel() }
                        listener.stateUpdateHandler = onState
                        listener.start(queue: DispatchQueue(label: "taken"))
                        cancelListener = { listener.cancel() }
                    } catch {
                        checks.expect(false, "tcp on a taken \(host) port threw instead of failing later: \(error)")
                        squatter.cancel(); continue
                    }
                }
                checks.expect(failed.wait(timeout: .now() + 5) == .success, "\(proto) on a taken \(host) port reports .failed")
                lock.lock(); let seen = reported; lock.unlock()
                // #265: every failure is handed on with its transport, its
                // address and a reason, on 127.0.0.1 and ::1 alike.
                checks.expect(seen.count == 1 && seen[0].transport == proto && seen[0].address == "\(host)"
                              && !seen[0].reason.isEmpty,
                              "a failed \(proto) listener on \(host) is reported with its transport and reason (\(seen))")
                checks.expect(seen.first?.reason == "Address already in use",
                              "the reason reads plainly (\(seen.first?.reason ?? "none"))")
                if primary {
                    checks.expect(DNSProxy.failureStopsProxy(on: host), "a failed \(proto) listener on \(host) stops the proxy reporting itself running")
                } else {
                    checks.expect(!DNSProxy.failureStopsProxy(on: host), "a failed \(proto) listener on \(host) leaves the proxy running")
                }
                cancelListener()
                squatter.cancel()
            }
        }

        print("a real proxy started on a taken port (#490)")
        /// True once `proxy.running` equals `want` within `seconds`.
        func settles(_ proxy: DNSProxy, to want: Bool, within seconds: Double) -> Bool {
            let deadline = DispatchTime.now() + seconds
            while DispatchTime.now() < deadline {
                if proxy.running == want { return true }
                Thread.sleep(forTimeInterval: 0.02)
            }
            return proxy.running == want
        }
        // Only 127.0.0.1 here: on macOS a port squatted on ::1 also makes the
        // 127.0.0.1 bind of the same port fail, so a ::1-only failure can't
        // be staged with a real proxy. The handler check above covers ::1.
        let host = DNSProxy.loopbackHosts[0]
        for proto in ["tcp", "udp"] {
            let takenPort = freePort()
            guard let squatter = squat(proto, host, takenPort) else {
                checks.expect(false, "could not squat \(proto) \(host):\(takenPort)"); continue
            }
            let proxy = DNSProxy()
            let listenerOutcomes = ListenerOutcomes()
            proxy.onListenerState = { transport, address, failure in
                listenerOutcomes.record(transport: transport, address: address, ready: failure == nil)
            }
            do { try proxy.start(port: takenPort.rawValue) } catch {
                checks.expect(false, "start on a taken \(proto) \(host) port threw: \(error)")
                squatter.cancel(); continue
            }
            // Wait for the usable sibling listeners to bind too. Restarting
            // before they bind can miss a race with their cancellation.
            guard listenerOutcomes.waitForAll() != nil else {
                checks.expect(false, "all four listeners reported readiness or failure on the taken \(proto) port")
                _ = release(squatter); proxy.stop(); continue
            }
            checks.expect(!proxy.running,
                          "a proxy whose \(proto) port on \(host) is taken stops reporting itself running")
            // #265: the status names the transport that failed, and only it.
            let failed = proxy.failedListeners
            checks.expect(failed.contains { $0.transport == proto && $0.address == "\(host)" && !$0.reason.isEmpty },
                          "the proxy records its failed \(proto) listener on \(host) with a reason (\(failed))")
            checks.expect(!failed.contains { $0.transport != proto && $0.address == "\(host)" },
                          "the \(proto) failure does not mark the other transport on \(host) failed (\(failed))")
            // The same proxy starts again once the port is free: the
            // leftover listeners are cancelled and the new generation
            // stays running.
            guard release(squatter) else {
                checks.expect(false, "the \(proto) squatter never let go of \(takenPort)"); proxy.stop(); continue
            }
            listenerOutcomes.reset()
            do {
                try proxy.start(port: takenPort.rawValue)
                let outcomes = listenerOutcomes.waitForAll()
                checks.expect(outcomes?.values.allSatisfy { $0 } == true,
                              "all four distinct listeners reported ready after the \(proto) conflict")
                checks.expect(proxy.running,
                              "starting again on the freed \(proto) port keeps the proxy running")
                let restartFailures = proxy.failedListeners
                checks.expect(restartFailures.isEmpty, "all listeners restart after the \(proto) conflict (\(restartFailures))")
                checks.expect(tcpConnects(DNSProxy.loopbackHosts[1], takenPort),
                              "TCP on ::1 accepts connections after the \(proto) conflict")
            } catch { checks.expect(false, "restart on the freed port threw: \(error)") }
            proxy.stop()
            checks.expect(!proxy.running, "stop clears running")
        }

        print("the helper status says which transports failed (#265)")
        func status(active: Bool, _ failed: [DNSListenerFailure]?) -> HelperStatus {
            HelperStatus(version: "t", running: true, pfctlActive: true, dnsProxyActive: active, dnsProxyPort: 53,
                         activeRules: 0, blockedToday: 0, dnsProxyFailedListeners: failed)
        }
        let tcp4 = DNSListenerFailure(transport: "tcp", address: "127.0.0.1", reason: "POSIXErrorCode: Address already in use")
        let udp6 = DNSListenerFailure(transport: "udp", address: "::1", reason: "POSIXErrorCode: Can't assign requested address")
        checks.expect(status(active: true, nil).dnsProxySummary == "running", "an older helper with no list reads running")
        checks.expect(status(active: false, []).dnsProxySummary == "stopped", "a stopped proxy reads stopped")
        checks.expect(status(active: false, [tcp4]).dnsProxySummary
                      == "only partly running, TCP on 127.0.0.1 failed (POSIXErrorCode: Address already in use)",
                      "a failed 127.0.0.1 TCP listener reads as partly running, naming TCP")
        let everything = ["127.0.0.1", "::1"].flatMap { a in ["udp", "tcp"].map { DNSListenerFailure(transport: $0, address: a, reason: "x") } }
        checks.expect(status(active: false, everything).dnsProxySummary.hasPrefix("not serving, UDP on 127.0.0.1 failed (x), TCP"),
                      "all four listeners failed reads as not serving")
        checks.expect(status(active: true, [udp6]).dnsProxySummary.hasPrefix("running, but UDP on ::1 failed"),
                      "a failed ::1 listener keeps the proxy running and names it")
        do {
            let encoded = try FreeSnitchWireCodec.encode(status(active: false, [tcp4]))
            let decoded = try FreeSnitchWireCodec.decode(HelperStatus.self, from: encoded)
            checks.expect(decoded.dnsProxyFailedListeners == [tcp4], "the failure list survives the XPC payload")
            var old = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
            old.removeValue(forKey: "dnsProxyFailedListeners")
            let legacy = try FreeSnitchWireCodec.decode(HelperStatus.self, from: JSONSerialization.data(withJSONObject: old))
            checks.expect(legacy.dnsProxyFailedListeners == nil, "a payload from an older helper still decodes")
        } catch { checks.expect(false, "status round trip: \(error)") }

        print("a restart waits for the old listeners to let go")
        do {
            // Holding the proxy's queue in a listener callback keeps the old
            // listeners from reporting .cancelled, the state a restart has to
            // wait for. The restart then gives up after its timeout instead of
            // binding next to sockets that may still hold the port.
            let holdPort = freePort()
            let proxy = DNSProxy()
            let holdLock = NSLock(); var holding = true
            let entered = DispatchSemaphore(value: 0)
            let resume = DispatchSemaphore(value: 0)
            proxy.onListenerState = { _, _, _ in
                holdLock.lock(); let hold = holding; holding = false; holdLock.unlock()
                if hold { entered.signal(); resume.wait() }
            }
            do { try proxy.start(port: holdPort.rawValue) } catch {
                checks.expect(false, "start before the held restart threw: \(error)")
            }
            checks.expect(entered.wait(timeout: .now() + 5) == .success, "a listener callback is held on the proxy's queue")
            proxy.stop()
            let began = Date()
            var timedOut = false
            do { try proxy.start(port: holdPort.rawValue) } catch let error as NSError {
                timedOut = error.domain == "DNSProxy" && error.code == 2
            }
            let waited = Date().timeIntervalSince(began)
            checks.expect(timedOut, "a restart while the old listeners are still cancelling throws the timeout")
            checks.expect(waited >= 1.5 && waited < 5, "the restart gave up after about two seconds (\(waited))")
            checks.expect(!proxy.running, "a restart that timed out does not mark the proxy running")
            resume.signal()
            do {
                try proxy.start(port: holdPort.rawValue)
                checks.expect(proxy.running && !settles(proxy, to: false, within: 0.5),
                              "once the callbacks run again, a retry starts the proxy")
                checks.expect(tcpConnects(DNSProxy.loopbackHosts[1], holdPort), "the retry serves TCP on ::1")
            } catch { checks.expect(false, "retry after the held restart threw: \(error)") }
            proxy.stop()
            checks.expect(allFree(holdPort), "stop after the retry frees every port")
        }

        print("every lookup of a burst is answered (#903)")
        do {
            let burstPort = freePort()
            let proxy = DNSProxy()
            // Silent Deny answers by itself, so nothing leaves this Mac.
            proxy.applyPolicy(mode: .silentDeny, rules: [])
            let outcomes = ListenerOutcomes()
            proxy.onListenerState = { transport, address, failure in
                outcomes.record(transport: transport, address: address, ready: failure == nil)
            }
            do { try proxy.start(port: burstPort.rawValue) } catch { checks.expect(false, "start before the burst threw: \(error)") }
            checks.expect(outcomes.waitForAll()?.values.allSatisfy { $0 } == true, "all four listeners are ready before the burst")
            for host in DNSProxy.loopbackHosts {
                let lock = NSLock(); var lost = 0
                DispatchQueue.concurrentPerform(iterations: 10) { client in
                    for i in 0..<200 where lookups([UInt16(client * 200 + i)], host, burstPort) != 1 {
                        lock.lock(); lost += 1; lock.unlock()
                    }
                }
                checks.expect(lost == 0, "2,000 lookups from ten clients at once over \(host) all got their answer (\(lost) lost)")
                let answered = lookups(Array(1...20), host, burstPort)
                checks.expect(answered == 20, "20 lookups sent from one socket at once over \(host) all got their answer (\(answered))")
            }
            proxy.stop()
        }

        print("overlapping start and stop calls (#501)")
        let callers = 32
        for round in 1...5 {
            let racePort = freePort()
            let proxy = DNSProxy()
            // Every caller starts at the same moment on its own queue.
            let gate = DispatchGroup(); gate.enter()
            let done = DispatchGroup()
            let errLock = NSLock(); var errors: [String] = []
            for i in 0..<callers {
                done.enter()
                DispatchQueue(label: "start-\(i)").async {
                    gate.wait()
                    do { try proxy.start(port: racePort.rawValue) } catch {
                        errLock.lock(); errors.append("\(error)"); errLock.unlock()
                    }
                    done.leave()
                }
            }
            gate.leave(); done.wait()
            checks.expect(errors.isEmpty, "round \(round): \(callers) overlapping starts did not throw \(errors.first ?? "")")
            checks.expect(proxy.running && !settles(proxy, to: false, within: 0.5),
                          "round \(round): after \(callers) overlapping starts the proxy is running")
            // One stop must free every port: a second set left behind by an
            // unserialized start would still hold them.
            proxy.stop()
            checks.expect(!proxy.running, "round \(round): stop after overlapping starts clears running")
            checks.expect(allFree(racePort), "round \(round): stop after overlapping starts frees every port")

            // Starts and stops mixed, then one final stop: nothing may stay bound.
            let mixGate = DispatchGroup(); mixGate.enter()
            let mixDone = DispatchGroup()
            for i in 0..<callers {
                mixDone.enter()
                DispatchQueue(label: "mix-\(i)").async {
                    mixGate.wait()
                    if i % 2 == 0 { try? proxy.start(port: racePort.rawValue) } else { proxy.stop() }
                    mixDone.leave()
                }
            }
            mixGate.leave(); mixDone.wait()
            proxy.stop()
            checks.expect(!proxy.running && allFree(racePort),
                          "round \(round): overlapping starts and stops then one stop leave nothing bound")
            // And the proxy still starts cleanly on that port afterwards.
            do {
                try proxy.start(port: racePort.rawValue)
                checks.expect(proxy.running && !settles(proxy, to: false, within: 0.5),
                              "round \(round): the proxy starts again after the race")
            } catch { checks.expect(false, "round \(round): start after the race threw: \(error)") }
            proxy.stop()
            checks.expect(allFree(racePort), "round \(round): final stop frees every port")
        }

        if checks.failures > 0 {
            print("dns proxy loopback: \(checks.failures) failure(s)")
            exit(1)
        }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/verify" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/verify"
printf 'dns proxy loopback verification: PASS\n'
