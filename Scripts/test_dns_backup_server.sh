#!/usr/bin/env bash
# The optional backup DNS over HTTPS server is asked only when the first one
# can't be reached (issue #899).
#
# The harness compiles the shipping helper sources and runs real DNSProxy
# instances on free high ports, with two plain-HTTP DoH stand-ins and a plain
# DNS stand-in on loopback. It never uses port 53 or the Mac's DNS settings.
# It checks: no backup set, first server down (failing at once and timing out),
# first server back, both down, refusals and slow lookups that must not switch,
# both asked at once with the backup faster (#930), looking up the backup
# server's own name, and that the backup's answers go through the blocklist and
# rebind checks.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-dns-backup.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network
import Darwin

final class Checks {
    var failures = 0
    func expect(_ ok: Bool, _ message: String) {
        if ok { print("  ok   \(message)") } else { print("  FAIL \(message)"); failures += 1 }
    }
}

func freePort(_ type: Int32) -> UInt16 {
    let fd = socket(AF_INET, type, 0)
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } }
    _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    return UInt16(bigEndian: addr.sin_port)
}

func query(id: UInt16, name: String) -> Data {
    var d = Data([UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in name.split(separator: ".") {
        d.append(UInt8(label.utf8.count)); d.append(contentsOf: Array(label.utf8))
    }
    d.append(contentsOf: [0, 0, 1, 0, 1])
    return d
}

/// A reply to `q` with one A record. The last byte tells who answered.
func answer(to q: Data, last: UInt8) -> Data { answer(to: q, address: [192, 0, 2, last]) }
func answer(to q: Data, address: [UInt8]) -> Data {
    var r = q
    r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1
    r.append(contentsOf: [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + address)
    return r
}
/// A reply to `q` with a CNAME to tracker.example and no address.
func alias(to q: Data) -> Data {
    let target: [UInt8] = [7] + Array("tracker".utf8) + [7] + Array("example".utf8) + [0]
    var r = q
    r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1
    r.append(contentsOf: [0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, UInt8(target.count)] + target)
    return r
}
let viaFirst = "192.0.2.1", viaPlain = "192.0.2.2", viaBackup = "192.0.2.3"

/// The system picks the port, so no other process can take it first.
func start(_ listener: NWListener, _ queue: DispatchQueue) {
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = {
        if case .ready = $0 { ready.signal() }
        if case .failed(let error) = $0 { print("  FAIL a stand-in could not listen: \(error)"); exit(1) }
    }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 10) == .success else { print("  FAIL a stand-in never started"); exit(1) }
}

/// Plain HTTP/1.1 DoH stand-in. `mode`, or the first label, picks the reply.
final class FakeDoH {
    var port: UInt16 { listener.port!.rawValue }
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake-doh")
    private var seen: [String: Int] = [:]   // only touched on `queue`
    private var held: [(NWConnection, String, Data)] = []   // not answered unless released
    enum Mode { case answer, refuse, notDNS, hang }
    private var mode = Mode.answer
    private let last: UInt8
    var url: String { "http://127.0.0.1:\(port)/dns-query" }
    func become(_ new: Mode) { queue.sync { mode = new } }
    /// Switches to `new` and answers the lookups held back so far that way.
    func release(as new: Mode) {
        queue.sync {
            mode = new
            for (c, name, q) in held { send(c, name, q) }
            held = []
        }
    }
    var total: Int { queue.sync { seen.values.reduce(0, +) } }
    init(last: UInt8) throws {
        self.last = last
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] c in
            guard let self else { return }
            c.start(queue: self.queue); self.read(c, Data())
        }
        start(listener, queue)
    }
    func asked(_ name: String) -> Int { queue.sync { seen[name] ?? 0 } }
    private func read(_ c: NWConnection, _ acc: Data) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 65535) { data, _, done, _ in
            var buf = acc; if let data { buf.append(data) }
            guard let sep = buf.range(of: Data("\r\n\r\n".utf8)) else {
                if done { c.cancel() } else { self.read(c, buf) }; return
            }
            let head = String(decoding: buf[..<sep.lowerBound], as: UTF8.self)
            let length = head.split(separator: "\r\n")
                .first { $0.lowercased().hasPrefix("content-length:") }
                .flatMap { Int($0.split(separator: ":")[1].trimmingCharacters(in: .whitespaces)) } ?? 0
            let body = Data(buf[sep.upperBound...])
            if body.count < length { if done { c.cancel() } else { self.read(c, buf) }; return }
            self.respond(c, path: head.split(separator: " ").dropFirst().first.map(String.init) ?? "/", q: body)
        }
    }
    private func respond(_ c: NWConnection, path: String, q: Data) {
        let name = DNSWire.firstQuestion(q)?.name ?? "?"
        seen[name, default: 0] += 1
        if mode == .hang || name.hasPrefix("slow") { held.append((c, name, q)); return }
        send(c, name, q)
    }
    private func send(_ c: NWConnection, _ name: String, _ q: Data) {
        let refused = mode == .refuse || name.hasPrefix("refused")
        let status = refused ? "429 Too Many Requests" : "200 OK"
        // A hotel's sign-in page: reached something, but not the DoH server.
        let body: Data = refused || mode == .notDNS ? Data("<html>sign in</html>".utf8)
            : name.hasPrefix("alias") ? alias(to: q) : name.hasPrefix("private") ? answer(to: q, address: [192, 168, 1, 1])
            : answer(to: q, last: last)
        var out = Data("HTTP/1.1 \(status)\r\nContent-Type: application/dns-message\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8)
        out.append(body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }
}

/// Plain DNS stand-in: remembers every name that reached it.
final class FakePlain {
    var port: UInt16 { listener.port!.rawValue }
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake-plain")
    private var names: [String] = []
    init() throws {
        let params = NWParameters.udp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] c in
            guard let self else { return }
            c.start(queue: self.queue)
            c.receiveMessage { data, _, _, _ in
                guard let data else { return }
                self.names.append(DNSWire.firstQuestion(data)?.name ?? "?")
                c.send(content: answer(to: data, last: 2), completion: .contentProcessed { _ in })
            }
        }
        start(listener, queue)
    }
    var asked: [String] { queue.sync { names } }
}

/// Stands still unless a case moves it, so a loaded machine can't push an
/// answer out of the proxy's "answered lately" window.
final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var time = Date()
    func advance(_ by: TimeInterval) { lock.lock(); time += by; lock.unlock() }
    func now() -> Date { lock.lock(); defer { lock.unlock() }; return time }
}

/// One proxy with its own stand-ins, so the cases can't disturb each other.
final class Setup {
    let first: FakeDoH, backup: FakeDoH, plain: FakePlain, proxy = DNSProxy(), clock = Clock()
    let port = freePort(SOCK_DGRAM)
    init(first mode: FakeDoH.Mode = .answer, backup backupMode: FakeDoH.Mode? = .answer, switchOn: Bool = true) throws {
        first = try FakeDoH(last: 1); backup = try FakeDoH(last: 3); plain = try FakePlain()
        first.become(mode)
        proxy.now = clock.now
        proxy.mode = .silentAllow
        proxy.plainDNSPort = plain.port
        proxy.dohURL = first.url
        if let backupMode { backup.become(backupMode); proxy.backupDoHURL = backup.url }
        if switchOn { proxy.systemFallback = ["127.0.0.1"] }
        let up = DispatchSemaphore(value: 0)
        proxy.onListenerState = { transport, address, failure in
            guard transport == "udp", address == "127.0.0.1" else { return }
            if let failure { print("  FAIL the proxy is not listening: \(failure)"); exit(1) }
            up.signal()
        }
        try proxy.start(port: port)
        guard up.wait(timeout: .now() + 10) == .success else { print("  FAIL the proxy never listened"); exit(1) }
    }
    deinit { proxy.stop() }

    /// "servfail", "nxdomain", the address, or "none" when no reply came.
    func ask(_ name: String) -> String {
        let conn = NWConnection(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!, using: .udp)
        let got = DispatchSemaphore(value: 0)
        var result = "none"
        conn.start(queue: DispatchQueue(label: "client"))
        conn.send(content: query(id: 7, name: name), completion: .contentProcessed { _ in })
        conn.receiveMessage { data, _, _, _ in
            if let data, data.count >= 12 {
                switch data[3] & 0x0f {
                case 0: result = DNSWire.extractAnswers(data)?.first ?? "empty"
                case 2: result = "servfail"
                case 3: result = "nxdomain"
                default: result = "other"
                }
            }
            got.signal()
        }
        _ = got.wait(timeout: .now() + 15)
        conn.cancel()
        return result
    }
}

func inParallel(_ work: [() -> Void]) {
    let group = DispatchGroup()
    for item in work {
        group.enter()
        Thread.detachNewThread { item(); group.leave() }
    }
    group.wait()
}

/// Whether a lookup for `name` gets to `server`.
func reached(_ server: FakeDoH, _ name: String) -> Bool {
    let by = Date().addingTimeInterval(10)
    while server.asked(name) == 0, Date() < by { usleep(10_000) }
    return server.asked(name) == 1
}

/// Whether the status gets to `n` lookups answered by the backup.
func counted(_ s: Setup, _ n: Int) -> Bool {
    let by = Date().addingTimeInterval(10)
    while s.proxy.backupAnswers.count() < n, Date() < by { usleep(10_000) }
    return s.proxy.backupAnswers.count() == n
}

@main
struct Verify {
    static func main() throws {
        let checks = Checks()

        print("1. no backup set")
        do {
            let s = try Setup(first: .notDNS, backup: nil), off = try Setup(first: .notDNS, backup: nil, switchOn: false)
            checks.expect(s.ask("a.example") == viaPlain && s.ask("b.example") == viaPlain, "switch on: plain DNS as before")
            checks.expect(s.first.asked("b.example") == 1, "and every lookup tries the first server")
            checks.expect(off.ask("a.example") == "servfail" && off.plain.asked.isEmpty, "switch off: SERVFAIL as before")
            s.proxy.backupDoHURL = s.first.url
            checks.expect(s.proxy.backupDoHURL == nil, "the first server is no backup for itself")
        }

        print("2. the first server works")
        do {
            let s = try Setup()
            checks.expect(s.ask("a.example") == viaFirst, "it answers")
            checks.expect(s.ask("refused.example") == "servfail", "a lookup it refuses while it answers others is SERVFAIL")
            checks.expect(s.ask("b.example") == viaFirst, "and the next one goes to it again")
            checks.expect(s.backup.total == 0 && s.plain.asked.isEmpty, "the backup and plain DNS never heard of any")
        }

        print("3. the first server is down, then back")
        do {
            let s = try Setup(first: .notDNS)
            let got = (0..<6).map { s.ask("down\($0).example") }
            checks.expect(got.allSatisfy { $0 == viaBackup }, "the backup answers: \(got)")
            checks.expect(s.plain.asked.isEmpty && s.proxy.plainFallbacks.count() == 0, "nothing went out unencrypted")
            // One of them went to both servers and counts once the first one failed it.
            checks.expect(counted(s, 6), "and the status counts them: \(s.proxy.backupAnswers.count())")
            checks.expect(s.first.total == 2, "the first server is not asked every time: \(s.first.total)")
            s.clock.advance(DNSProxy.firstServerRetryInterval)
            _ = s.ask("retry.example")
            let by = Date().addingTimeInterval(10)
            while s.first.asked("retry.example") == 0, Date() < by { usleep(10_000) }
            checks.expect(s.first.asked("retry.example") == 1, "it is tried again after a few seconds")
            s.first.become(.answer)
            s.clock.advance(DNSProxy.firstServerRetryInterval)
            _ = s.ask("back.example")
            // Both were asked; the first server's answer can land after the
            // backup's, so wait for a lookup the backup never sees.
            var n = 0, alone = false
            while !alone, Date() < by {
                n += 1
                alone = s.ask("back\(n).example") == viaFirst && s.backup.asked("back\(n).example") == 0
            }
            checks.expect(alone, "once it answers, lookups go to it alone")
            let seen = s.backup.total
            checks.expect(s.ask("after.example") == viaFirst && s.backup.total == seen, "and stay there")
        }

        print("4. both down")
        do {
            let s = try Setup(first: .notDNS, backup: .notDNS), off = try Setup(first: .notDNS, backup: .notDNS, switchOn: false)
            let names = ["a.example", "b.example", "c.example"]
            checks.expect(names.allSatisfy { s.ask($0) == viaPlain }, "switch on: plain DNS answers")
            checks.expect(names.allSatisfy { s.first.asked($0) == 1 && s.backup.asked($0) == 1 }, "after both failed for that very lookup")
            checks.expect(s.proxy.plainFallbacks.count() == 3 && s.proxy.backupAnswers.count() == 0, "counted as unencrypted")
            checks.expect(names.allSatisfy { off.ask($0) == "servfail" } && off.plain.asked.isEmpty, "switch off: SERVFAIL, never plain DNS")
            s.backup.become(.answer)
            checks.expect(s.ask("d.example") == viaBackup, "the backup is used as soon as it answers")
            // The first server is retried with the first lookup after that.
            _ = s.ask("e.example")
            s.backup.become(.notDNS)
            s.first.become(.answer)
            s.clock.advance(1)   // so the backup's last answer is older than this lookup
            checks.expect(s.ask("f.example") == viaFirst && !s.plain.asked.contains("f.example"),
                          "a backup that fails too sends the lookup to the first server before plain DNS")
        }

        print("5. a first server that refuses everything")
        do {
            let s = try Setup(first: .refuse)
            checks.expect(s.ask("a.example") == viaBackup && s.ask("b.example") == viaBackup, "the backup answers")
            checks.expect(s.first.asked("b.example") == 2, "but the first server, which is there, is still tried first")
        }

        print("6. timeouts")
        do {
            let dead = try Setup(first: .hang), slow = try Setup(), both = try Setup(first: .hang, backup: .hang)
            var deadGot = "", slowGot = "", bothGot = ""
            checks.expect(slow.ask("warm.example") == viaFirst, "the first server answers")
            inParallel([{ deadGot = dead.ask("a.example") }, { slowGot = slow.ask("slow.example") },
                        { bothGot = both.ask("a.example") }])
            checks.expect(deadGot == viaBackup, "a server that never answers: the backup does: \(deadGot)")
            checks.expect(slowGot == "servfail" && slow.backup.total == 0, "one slow lookup doesn't switch: \(slowGot)")
            checks.expect(bothGot == viaPlain, "both silent: plain DNS: \(bothGot)")
            let next = (0..<5).map { dead.ask("next\($0).example") }
            checks.expect(next.allSatisfy { $0 == viaBackup } && (1..<5).allSatisfy { dead.first.asked("next\($0).example") == 0 },
                          "later lookups don't wait for it: \(next)")
        }

        print("7. the backup server's own name")
        do {
            let s = try Setup(first: .notDNS)
            s.proxy.backupDoHURL = "https://backup.example/dns-query"
            s.proxy.blocklist = ["backup.example", "ads.example"]
            checks.expect(s.ask("backup.example") == viaPlain, "resolves through plain DNS, even on a blocklist")
            checks.expect(s.first.total == 0 && s.proxy.plainFallbacks.count() == 0, "without DoH, and isn't counted as unencrypted")
            checks.expect(s.ask("ads.example") == "nxdomain", "other listed names stay blocked")
            s.proxy.systemFallback = nil
            s.proxy.handPointed = { ["127.0.0.1"] }
            checks.expect(s.ask("backup.example") == viaPlain, "the same when the Mac is pointed here by hand")
        }

        print("8. the backup's answers are checked like any other")
        do {
            let s = try Setup(first: .notDNS)
            s.proxy.blocklist = ["tracker.example", "listed.example"]
            s.proxy.rebindProtection = true
            checks.expect(s.ask("alias.example") == "nxdomain", "an alias to a listed name is refused")
            checks.expect(s.ask("private.example") == "empty", "a private address is refused")
            checks.expect(s.ask("listed.example") == "nxdomain" && s.backup.asked("listed.example") == 0, "a listed name is never sent to it")
        }

        print("9. both asked at once and the backup is faster (#930)")
        for firstIsBack in [true, false] {
            let s = try Setup(first: .notDNS, backup: .notDNS)
            _ = s.ask("offline.example")
            s.first.become(.hang)
            s.backup.become(.answer)
            checks.expect(s.ask("a.example") == viaBackup && reached(s.first, "a.example"),
                          "the backup's answer goes out while the first server still works on it")
            checks.expect(s.ask("b.example") == viaBackup && reached(s.first, "b.example"), "the next lookup goes to both as well")
            checks.expect(s.ask("c.example") == viaBackup && s.first.asked("c.example") == 0, "the one after that to the backup alone")
            checks.expect(s.proxy.backupAnswers.count() == 0, "none of them counts yet")
            if !firstIsBack {
                s.first.release(as: .notDNS)
                checks.expect(counted(s, 3), "the first server stays down: all three count: \(s.proxy.backupAnswers.count())")
                continue
            }
            // One more is still on its way to the backup when the first server answers.
            s.backup.become(.hang)
            let late = DispatchSemaphore(value: 0)
            Thread.detachNewThread { _ = s.ask("late.example"); late.signal() }
            checks.expect(reached(s.backup, "late.example"), "a fourth one is still at the backup")
            s.backup.become(.answer)
            s.first.release(as: .answer)
            // Once a lookup goes to the first server alone, its answer was handled.
            let by = Date().addingTimeInterval(10)
            var n = 0, alone = false
            while !alone, Date() < by {
                n += 1
                alone = s.ask("next\(n).example") == viaFirst && s.backup.asked("next\(n).example") == 0
            }
            s.backup.release(as: .answer)
            late.wait()
            checks.expect(alone && s.proxy.backupAnswers.count() == 0, "the first server answers: none of them counts")
        }

        print("10. the saved setting")
        checks.expect(HelperService.restoredDoHBackup(from: nil) == nil && HelperService.restoredDoHBackup(from: "") == nil, "empty means no backup")
        checks.expect(HelperService.restoredDoHBackup(from: "http://dns.example/q") == nil, "one that isn't HTTPS is left out")
        checks.expect(HelperService.restoredDoHBackup(from: "https://dns.example/q") == "https://dns.example/q", "a valid one is used")

        if checks.failures > 0 { print("dns backup server: \(checks.failures) failure(s)"); exit(1) }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -Onone -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/verify" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/verify"
printf 'dns backup server verification: PASS\n'
