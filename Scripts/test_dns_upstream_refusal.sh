#!/usr/bin/env bash
# A lookup leaves this Mac unencrypted only when the DNS over HTTPS server
# can't be reached, not when the server refuses that one lookup (issue #851).
#
# The harness compiles the shipping helper sources and runs real DNSProxy
# instances on free high ports, with a plain-HTTP DoH stand-in and a plain DNS
# stand-in on loopback. It never uses port 53 or the Mac's DNS settings. With
# the "Use FreeFirewall for this Mac's DNS" switch on it checks:
#
#   1. a burst over the server's rate limit (HTTP 429 and 403) is asked again
#      over DoH and answered there, and nothing reaches plain DNS,
#   2. a lookup the server keeps refusing while it answers others is SERVFAIL,
#      not plain DNS, and plain DNS again once the server has answered nothing
#      for a while,
#   3. a server that refuses everything still falls back to plain DNS soon,
#   4. a lookup that times out while the server answers others, or shortly after
#      it did, is SERVFAIL, and goes to plain DNS when the server answers
#      nothing,
#   5. a dropped connection is tried again over DoH, and when that is dropped too
#      the lookup is SERVFAIL if the server answered another one since it was
#      first sent, and goes to plain DNS if the last answer is older (#883),
#   6. a blocklist naming the DoH server doesn't cut the proxy off from it,
#      while other listed names and a deny rule for the server still apply.
#
# With the switch off, a refused lookup is retried and never goes to plain DNS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-dns-refusal.XXXXXX")"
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
func answer(to q: Data, last: UInt8) -> Data {
    var r = q
    r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1
    r.append(contentsOf: [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last])
    return r
}
let viaDoH = "192.0.2.1", viaPlain = "192.0.2.2"

func start(_ listener: NWListener, _ queue: DispatchQueue) {
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 10) == .success else { print("  FAIL a stand-in never started"); exit(1) }
}

/// Plain HTTP/1.1 DoH stand-in. The path or the first label picks the reply.
final class FakeDoH {
    let port = freePort(SOCK_STREAM)
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake-doh")
    private var seen: [String: Int] = [:]   // only touched on `queue`
    private var held: [NWConnection] = []   // never answered
    private var firstTries: [String: () -> Void] = [:]   // wait for `endFirstTry`
    init() throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
        listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] c in
            guard let self else { return }
            c.start(queue: self.queue); self.read(c, Data())
        }
        start(listener, queue)
    }
    func asked(_ name: String) -> Int { queue.sync { seen[name] ?? 0 } }
    /// Ends the first try of a "lost" (dropped) or "flaky" (HTTP 429) lookup.
    func endFirstTry(_ name: String) { queue.sync { firstTries.removeValue(forKey: name)?() } }
    /// From here on a connection to the server is refused.
    func stop() {
        let gone = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .cancelled = $0 { gone.signal() } }
        listener.cancel()
        guard gone.wait(timeout: .now() + 10) == .success else { print("  FAIL the DoH stand-in never stopped"); exit(1) }
    }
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
        let count = seen[name]!
        var status = "200 OK"
        if path == "/refuse-all" { status = "403 Forbidden" }
        if name.hasPrefix("limited") && count <= 2 { status = count == 1 ? "429 Too Many Requests" : "403 Forbidden" }
        if name.hasPrefix("refused") { status = "429 Too Many Requests" }
        if name.hasPrefix("slow") { held.append(c); return }
        if name.hasPrefix("dropped") && count == 1 { c.cancel(); return }
        if name.hasPrefix("gone") { c.cancel(); return }
        if name.hasPrefix("lost") || name.hasPrefix("flaky") {
            guard count == 1 else { c.cancel(); return }
            firstTries[name] = {
                if name.hasPrefix("lost") { c.cancel() } else { self.send(c, "429 Too Many Requests", q) }
            }
            return
        }
        send(c, status, q)
    }
    private func send(_ c: NWConnection, _ status: String, _ q: Data) {
        let body = status == "200 OK" ? answer(to: q, last: 1) : Data("no".utf8)
        var out = Data("HTTP/1.1 \(status)\r\nContent-Type: application/dns-message\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8)
        out.append(body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }
}

/// Plain DNS stand-in: remembers every name that reached it.
final class FakePlain {
    let port = freePort(SOCK_DGRAM)
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake-plain")
    private var names: [String] = []
    init() throws {
        let params = NWParameters.udp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!)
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

/// What the proxy reports for the Insights log. It reports before it replies.
final class LookupLog: @unchecked Sendable {
    private let lock = NSLock()
    private var lookups: [DNSLookup] = []
    func add(_ lookup: DNSLookup) { lock.lock(); lookups.append(lookup); lock.unlock() }
    func causes(of name: String) -> [DNSLookupCause?] {
        lock.lock(); defer { lock.unlock() }
        return lookups.filter { $0.domain == name }.map(\.cause)
    }
}

/// One proxy with its own stand-ins, so the cases can't disturb each other.
final class Setup {
    let doh: FakeDoH, plain: FakePlain, proxy = DNSProxy(), clock = Clock()
    let port = freePort(SOCK_DGRAM)
    init(path: String = "/dns-query", switchOn: Bool = true) throws {
        doh = try FakeDoH(); plain = try FakePlain()
        proxy.now = clock.now
        proxy.mode = .silentAllow
        proxy.plainDNSPort = plain.port
        proxy.dohURL = "http://127.0.0.1:\(doh.port)\(path)"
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
    func ask(all names: [String]) -> [String] {
        let lock = NSLock()
        var out = [String](repeating: "none", count: names.count)
        let group = DispatchGroup()
        for (i, name) in names.enumerated() {
            group.enter()
            Thread.detachNewThread {
                let r = self.ask(name)
                lock.lock(); out[i] = r; lock.unlock()
                group.leave()
            }
        }
        group.wait()
        return out
    }
}

@main
struct Verify {
    static func main() throws {
        let checks = Checks()

        print("1. a rate limited burst")
        do {
            let s = try Setup()
            checks.expect(s.ask("warm.example") == viaDoH, "the server answers over DoH")
            let burst = s.ask(all: (0..<30).map { "limited\($0).example" })
            checks.expect(burst.allSatisfy { $0 == viaDoH }, "every refused lookup is answered over DoH in the end: \(Set(burst))")
            checks.expect(s.plain.asked.isEmpty, "none of them reached plain DNS: \(s.plain.asked.count)")
            checks.expect(s.proxy.plainFallbacks.count() == 0, "and none is counted as unencrypted")
        }

        print("2. one lookup the server keeps refusing")
        do {
            let s = try Setup()
            let log = LookupLog()
            s.proxy.onLookup = log.add
            _ = s.ask("warm.example")
            checks.expect(s.ask("refused.example") == "servfail", "SERVFAIL while the server answers others")
            checks.expect(s.doh.asked("refused.example") == 4, "after three more tries: \(s.doh.asked("refused.example"))")
            checks.expect(s.plain.asked.isEmpty, "and its name never went out unencrypted")
            s.clock.advance(60)
            checks.expect(s.ask("refused2.example") == viaPlain, "a server that answered nothing for a minute: plain DNS keeps the Mac online")
            checks.expect(s.doh.asked("refused2.example") == 2, "after one more try: \(s.doh.asked("refused2.example"))")
            checks.expect(log.causes(of: "refused.example") == [.unanswered], "the log has the refused lookup once, as unanswered")
            checks.expect(log.causes(of: "refused2.example") == [nil], "and the one plain DNS answered once, as answered")
            _ = s.ask("warm2.example")
            s.clock.advance(-3600)
            checks.expect(s.ask("refused3.example") == viaPlain, "a clock set back doesn't hold lookups off plain DNS")
        }

        print("3. a server that refuses everything")
        do {
            let s = try Setup(path: "/refuse-all")
            checks.expect(s.ask("site.example") == viaPlain, "the lookup is answered through plain DNS")
            checks.expect(s.doh.asked("site.example") == 2, "after a single retry: \(s.doh.asked("site.example"))")
            checks.expect(s.proxy.plainFallbacks.count() == 1, "and counted as unencrypted")
        }

        print("4. timeouts")
        do {
            let busy = try Setup(), dead = try Setup(), lone = try Setup(), stale = try Setup()
            var slowBusy = "", slowDead = "", slowLone = "", slowStale = ""
            _ = lone.ask("warm.example")
            _ = stale.ask("warm.example")
            stale.clock.advance(60)
            let group = DispatchGroup()
            for work in [{ slowBusy = busy.ask("slow.example") }, { slowDead = dead.ask("slow.example") },
                         { slowLone = lone.ask("slow.example") }, { slowStale = stale.ask("slow.example") }] {
                group.enter()
                Thread.detachNewThread { work(); group.leave() }
            }
            // The other lookup is answered while the slow one is waiting.
            let by = Date().addingTimeInterval(4)
            while busy.doh.asked("slow.example") == 0, Date() < by { usleep(10_000) }
            checks.expect(busy.ask("other.example") == viaDoH, "another lookup is answered meanwhile")
            group.wait()
            checks.expect(slowBusy == "servfail" && busy.plain.asked.isEmpty,
                          "a timeout while the server answers others is SERVFAIL, not plain DNS: \(slowBusy)")
            checks.expect(slowLone == "servfail" && lone.plain.asked.isEmpty,
                          "so is a lone timeout right after an answer: \(slowLone)")
            checks.expect(slowStale == viaPlain, "a timeout a minute after the last answer goes to plain DNS: \(slowStale)")
            checks.expect(slowDead == viaPlain, "a timeout with no other answer goes to plain DNS: \(slowDead)")
        }

        print("5. a dropped connection")
        do {
            let s = try Setup()
            checks.expect(s.ask("dropped.example") == viaDoH && s.plain.asked.isEmpty, "is tried again over DoH")

            // Another lookup is answered during the first try, and every later
            // try is dropped. The clock moves on before the second try starts.
            for (name, first, tries) in [("lost.example", "dropped", 2), ("flaky.example", "refused", 3)] {
                let s = try Setup()
                var result = ""
                let group = DispatchGroup()
                group.enter()
                Thread.detachNewThread { result = s.ask(name); group.leave() }
                let by = Date().addingTimeInterval(4)
                while s.doh.asked(name) == 0, Date() < by { usleep(10_000) }
                checks.expect(s.ask("other.example") == viaDoH, "another lookup is answered while the first try waits")
                s.clock.advance(1)
                s.doh.endFirstTry(name)
                group.wait()
                checks.expect(result == "servfail" && s.plain.asked.isEmpty,
                              "first try \(first), then dropped: SERVFAIL, not plain DNS: \(result)")
                checks.expect(s.doh.asked(name) == tries, "after \(tries) tries: \(s.doh.asked(name))")
            }

            // An answer from before the lookup says nothing about the network
            // the Mac is on now, so a sign-in page loads right away.
            let moved = try Setup()
            _ = moved.ask("warm.example")
            moved.clock.advance(3)
            checks.expect(moved.ask("gone.example") == viaPlain, "dropped twice, last answer 3 seconds before: plain DNS")
            checks.expect(moved.doh.asked("gone.example") == 2, "after a single retry: \(moved.doh.asked("gone.example"))")
            moved.doh.stop()
            checks.expect(moved.ask("hotel.example") == viaPlain, "no connection, last answer 3 seconds before: plain DNS")
            checks.expect(moved.doh.asked("hotel.example") == 0, "without reaching the server")
        }

        print("6. a blocklist that names the DoH server")
        do {
            let s = try Setup()
            s.proxy.dohURL = "https://doh.example/dns-query"
            s.proxy.blocklist = ["doh.example", "ads.example"]
            checks.expect(s.ask("doh.example") == viaPlain, "the server's own name still resolves")
            checks.expect(s.ask("ads.example") == "nxdomain", "other listed names stay blocked")
            s.proxy.rules = [Rule(remoteHost: "doh.example", action: .deny)]
            checks.expect(s.ask("doh.example") == "nxdomain", "a deny rule for the server still applies")
            s.proxy.rules = []
            s.proxy.systemFallback = nil
            checks.expect(s.ask("doh.example") == "nxdomain", "switch off: the list applies to it as before")
        }

        print("7. switch off")
        do {
            let s = try Setup(switchOn: false)
            checks.expect(s.ask("warm.example") == viaDoH && s.ask("limited.example") == viaDoH, "a refused lookup is retried over DoH")
            checks.expect(s.ask("refused.example") == "servfail" && s.plain.asked.isEmpty, "and never goes to plain DNS")
        }

        if checks.failures > 0 { print("dns upstream refusal: \(checks.failures) failure(s)"); exit(1) }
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
printf 'dns upstream refusal verification: PASS\n'
