#!/usr/bin/env bash
# DNS rebind protection (#852): with the switch on, a public name that
# resolves to a private address gets no address.
#
# Sends real DNS queries through a real DNSProxy on a free 127.0.0.1 port
# (never port 53, the Mac's DNS settings are not touched) to stand-in DoH and
# plain DNS servers on 127.0.0.1. It checks that:
#
#   - with the switch off, every answer passes through unchanged,
#   - with it on, private, link-local, loopback and unspecified addresses are
#     refused in A and AAAA answers, mapped into IPv6, mixed with public ones,
#     behind a CNAME, in the additional section and in HTTPS address hints,
#   - a refusal is "no record of this type", not "no such name",
#   - public answers, local names, names an allow rule covers and the DoH
#     server's own name still resolve,
#   - answers from plain DNS are judged too,
#   - a refusal is counted and logged with the address,
#   - changing the mode, rules, lists or DoH server keeps the switch,
#   - `@@` exception lines of a list are not counted as entries.
#
# Compiled from the real Sources/Helper and Sources/Shared, never a copy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-rebind.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network

func wire(_ name: String) -> Data {
    var d = Data()
    for label in name.split(separator: ".") { d.append(UInt8(label.utf8.count)); d.append(contentsOf: label.utf8) }
    d.append(0)
    return d
}
func be16(_ v: Int) -> Data { Data([UInt8(v >> 8), UInt8(v & 0xff)]) }

struct Record {
    var type: Int, data: Data
    static func a(_ ip: String) -> Record { Record(type: 1, data: IPv4Address(ip)!.rawValue) }
    static func aaaa(_ ip: String) -> Record { Record(type: 28, data: IPv6Address(ip)!.rawValue) }
    static func cname(_ name: String) -> Record { Record(type: 5, data: wire(name)) }
    /// An HTTPS record for "this name" with alpn h2 and the given hints.
    static func https(v4: [String] = [], v6: [String] = [], type: Int = 65) -> Record {
        var d = Data([0, 1, 0, 0, 1, 0, 3, 2]) + Data("h2".utf8)
        let four = v4.reduce(Data()) { $0 + IPv4Address($1)!.rawValue }
        let six = v6.reduce(Data()) { $0 + IPv6Address($1)!.rawValue }
        if !four.isEmpty { d += be16(4) + be16(four.count) + four }
        if !six.isEmpty { d += be16(6) + be16(six.count) + six }
        return Record(type: type, data: d)
    }
}

func query(_ name: String, type: Int, id: Int) -> Data {
    be16(id) + Data([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]) + wire(name) + be16(type) + be16(1)
}
func answer(to q: Data, _ records: [Record], additional: [Record] = []) -> Data {
    var r = q
    r[2] = 0x81; r[3] = 0x80; r[7] = UInt8(records.count); r[11] = UInt8(additional.count)
    for record in records + additional {
        r += Data([0xc0, 0x0c]) + be16(record.type) + Data([0, 1, 0, 0, 0, 60]) + be16(record.data.count) + record.data
    }
    return r
}

/// What the stand-in servers answer next.
final class Zone: @unchecked Sendable {
    private let lock = NSLock()
    private var records: [Record] = [], additional: [Record] = []
    func set(_ r: [Record], _ extra: [Record]) { lock.lock(); records = r; additional = extra; lock.unlock() }
    func reply(to q: Data) -> Data { lock.lock(); defer { lock.unlock() }; return answer(to: q, records, additional: additional) }
}
let zone = Zone()
let servers = DispatchQueue(label: "servers")

/// Listens on a port the system picks and returns it.
func listen(_ params: NWParameters, _ handle: @escaping (NWConnection) -> Void) -> (NWListener, UInt16) {
    params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let listener = try! NWListener(using: params)
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
    listener.newConnectionHandler = { $0.start(queue: servers); handle($0) }
    listener.start(queue: servers)
    guard ready.wait(timeout: .now() + 10) == .success else { print("rebind: FAIL: a stand-in never started"); exit(1) }
    return (listener, listener.port!.rawValue)
}
func serveDoH(_ c: NWConnection, _ acc: Data = Data()) {
    c.receive(minimumIncompleteLength: 1, maximumLength: 65535) { data, _, done, _ in
        let buf = acc + (data ?? Data())
        if let sep = buf.range(of: Data("\r\n\r\n".utf8)) {
            let length = String(decoding: buf[..<sep.lowerBound], as: UTF8.self).lowercased().split(separator: "\r\n")
                .first { $0.hasPrefix("content-length:") }
                .flatMap { Int($0.dropFirst(15).trimmingCharacters(in: .whitespaces)) } ?? 0
            let body = Data(buf[sep.upperBound...])
            if body.count >= length {
                let out = zone.reply(to: body)
                c.send(content: Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(out.count)\r\nConnection: close\r\n\r\n".utf8) + out,
                       completion: .contentProcessed { _ in c.cancel() })
                return
            }
        }
        if done { c.cancel() } else { serveDoH(c, buf) }
    }
}

@main
struct Verify {
    static var failures = 0
    static func check(_ ok: Bool, _ what: String) {
        print(ok ? "rebind: PASS: \(what)" : "rebind: FAIL: \(what)")
        if !ok { failures += 1 }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let (doh, dohPort) = listen(.tcp) { serveDoH($0) }
        let (plain, plainPort) = listen(.udp) { c in
            c.receiveMessage { data, _, _, _ in
                if let data { c.send(content: zone.reply(to: data), completion: .contentProcessed { _ in }) }
            }
        }
        defer { doh.cancel(); plain.cancel() }

        let proxy = DNSProxy()
        let goodDoH = "http://127.0.0.1:\(dohPort)/dns-query"
        proxy.dohURL = goodDoH
        proxy.plainDNSPort = plainPort
        proxy.mode = .silentAllow
        let lock = NSLock(); var blocks: [(String, String?)] = []
        proxy.onBlock = { d, r in lock.lock(); blocks.append((d, r)); lock.unlock() }
        func lastBlock() -> (String, String?)? { lock.lock(); defer { lock.unlock() }; return blocks.last }
        let up = DispatchSemaphore(value: 0)
        proxy.onListenerState = { transport, address, failure in
            guard transport == "udp", address == "127.0.0.1" else { return }
            if let failure { print("rebind: FAIL: the proxy is not listening: \(failure)"); exit(1) }
            up.signal()
        }
        let port = UInt16.random(in: 40000...60000)
        try! proxy.start(port: port)
        guard up.wait(timeout: .now() + 10) == .success else { print("rebind: FAIL: the proxy never listened"); exit(1) }

        enum Outcome: Equatable { case passed, refused, other(String) }
        var id = 0x4000
        /// Looks `name` up while the servers answer with `records`.
        func ask(_ name: String, _ records: [Record], additional: [Record] = [], type: Int? = nil) -> Outcome {
            zone.set(records, additional)
            id += 1
            let q = query(name, type: type ?? records.last!.type, id: id)
            let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .udp)
            let got = DispatchSemaphore(value: 0)
            var reply: Data?
            c.start(queue: DispatchQueue(label: "client"))
            c.send(content: q, completion: .contentProcessed { _ in })
            c.receiveMessage { data, _, _, _ in reply = data; got.signal() }
            _ = got.wait(timeout: .now() + 8)
            c.cancel()
            guard let reply else { return .other("no reply") }
            if reply == zone.reply(to: q) { return .passed }
            // NOERROR, a response to this query with its question, no records.
            var empty = q; empty[2] = 0x81; empty[3] = 0x80
            return reply == empty ? .refused : .other(reply.map { String(format: "%02x", $0) }.joined())
        }

        let home = "rebind.example.com"
        let privateAnswers: [Record] = [
            .a("192.168.1.1"), .a("10.0.0.1"), .a("172.16.0.1"), .a("172.31.255.255"), .a("169.254.169.254"),
            .a("127.0.0.1"), .a("0.0.0.0"),
            .aaaa("fd00::1"), .aaaa("fc00::1"), .aaaa("fe80::1"), .aaaa("febf::1"), .aaaa("::1"), .aaaa("::"),
            .aaaa("::ffff:192.168.1.1"), .aaaa("::ffff:127.0.0.1"),
            .https(v4: ["192.168.1.1"]), .https(v6: ["fd00::1"]), .https(v4: ["93.184.216.34", "10.0.0.1"]),
            .https(v4: ["93.184.216.34"], v6: ["2606:4700::1", "::ffff:10.0.0.1"]), .https(v4: ["10.0.0.1"], type: 64),
        ]
        let publicAnswers: [Record] = [
            .a("93.184.216.34"), .a("172.15.0.1"), .a("172.32.0.1"), .a("192.169.0.1"), .a("169.253.0.1"), .a("11.0.0.1"),
            .a("100.100.1.1"), .aaaa("2606:4700::1111"), .aaaa("::ffff:93.184.216.34"), .aaaa("64:ff9b::5db8:d822"),
            .https(), .https(v4: ["93.184.216.34"], v6: ["2606:4700::1"]),
        ]
        func text(_ r: Record) -> String { "type \(r.type) " + r.data.map { String(format: "%02x", $0) }.joined() }

        check(!proxy.rebindProtection && !DNSPolicy().rebindProtection, "the switch is off by default")
        for r in privateAnswers + publicAnswers { check(ask(home, [r]) == .passed, "off: passes unchanged: \(text(r))") }

        proxy.rebindProtection = true
        for r in privateAnswers { let o = ask(home, [r]); check(o == .refused, "on: refused: \(text(r)) (\(o))") }
        for r in publicAnswers { check(ask(home, [r]) == .passed, "on: a public answer passes unchanged: \(text(r))") }
        check(ask(home, [.a("93.184.216.34"), .a("192.168.1.1")]) == .refused, "a private address next to a public one is refused")
        check(ask(home, [.cname("router.lan"), .a("192.168.1.1")]) == .refused, "a public name pointing to a local one is refused")
        check(ask(home, [.https()], additional: [.a("192.168.1.1")]) == .refused, "a private address in the additional section is refused")

        _ = ask(home, [.a("192.168.1.1")])
        let block = lastBlock()
        check(block?.0 == home, "the refusal is reported for the name")
        let line = HelperService.blockLogMessage(domain: block?.0 ?? "", reason: block?.1)
        check(line == "blocked: \(home) (DNS rebind protection: it points to the private address 192.168.1.1)", "the log says why: \(line)")
        let stats = proxy.statistics
        lock.lock(); let blocked = blocks.count; lock.unlock()
        check(stats.blocked == blocked && stats.queries == stats.blocked + stats.allowed, "each lookup is counted once (\(stats))")

        let lan = Record.a("192.168.1.1")
        for name in ["printer.local", "nas.lan", "a.home.arpa", "db.internal", "x.localdomain", "app.localhost",
                     "nas.home", "wiki.corp", "wiki.intranet", "nas.private", "router", "NAS.LAN"] {
            check(ask(name, [lan]) == .passed, "a local name still resolves: \(name)")
        }
        for name in ["lan.example.com", "evillan.com", "xlocal.net", "arpa.example"] {
            check(ask(name, [lan]) == .refused, "a public name that only looks local is refused: \(name)")
        }

        proxy.rules = [Rule(remoteHost: "*.plex.direct", action: .allow)]
        check(ask("1-2-3-4.abc.plex.direct", [lan]) == .passed, "a name an allow rule covers still resolves")
        check(ask(home, [lan]) == .refused, "a rule for another name changes nothing, and new rules keep the switch on")
        proxy.rules = [Rule(remoteHost: home, action: .allow)]
        check(ask(home, [lan]) == .passed, "an allow rule for the exact name lets it resolve")
        check(ask(home, [.https(v4: ["192.168.1.1"])]) == .passed, "its HTTPS hints too")
        var off = Rule(remoteHost: home, action: .allow); off.enabled = false
        for (rule, what) in [(off, "disabled"), (Rule(action: .allow), "without a host"),
                             (Rule(processName: "Safari", remoteHost: home, action: .allow), "for one app")] {
            proxy.rules = [rule]
            check(ask(home, [lan]) == .refused, "an allow rule \(what) does not let it resolve")
        }
        proxy.applyPolicy(mode: .silentAllow, rules: [])
        proxy.blocklist = ["ads.example"]
        check(ask(home, [lan]) == .refused, "a new mode, rule set and blocklist keep the switch on")

        // The DoH server's own name goes to plain DNS while the switch points
        // the Mac here; any other name lands there when DoH can't be reached.
        proxy.systemFallback = ["127.0.0.1"]
        proxy.dohURL = "https://doh.example.com:1/dns-query"
        check(ask("doh.example.com", [lan]) == .passed, "the DoH server's own name may be private")
        proxy.dohURL = "http://127.0.0.1:1/dns-query"
        check(ask(home, [lan]) == .refused, "an answer from plain DNS is refused too")
        check(ask(home, [.a("93.184.216.34")]) == .passed, "and a public one passes")
        proxy.systemFallback = nil
        proxy.dohURL = goodDoH

        proxy.rebindProtection = false
        check(ask(home, [lan]) == .passed, "turned off again, the answer passes")
        proxy.stop()

        let list = """
        ! Title: HaGeZi's DNS Rebind Protection
        /^192\\.168\\.(?:\\d{1,3})\\.(?:\\d{1,3})$/
        ||ip6-loopback^
        @@||lan^
        @@||home.arpa^$important
        @@plain.example
        ads.example
        """
        let names = BlocklistManager.parse(list, maxEntries: 100)
        check(names == ["ip6-loopback", "ads.example"], "exceptions and regular expressions are not entries: \(names ?? [])")

        if failures > 0 { print("rebind: \(failures) failure(s)"); exit(1) }
        print("dns rebind protection verification: PASS")
    }
}
SWIFT

SDK="$(xcrun --show-sdk-path)"
# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/verify" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/verify"
