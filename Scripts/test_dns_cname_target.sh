#!/usr/bin/env bash
# Regression harness for #283 and #549.
#
# The DNS proxy judged only the name that was looked up. An unlisted alias
# whose CNAME points at a blocklisted name came back with the listed name's
# address. This sends real DNS queries through a real DNSProxy on a free
# 127.0.0.1 port (never port 53, the Mac's DNS settings are not touched) to a
# stand-in DoH upstream on 127.0.0.1 that replays an answer recorded from
# Cloudflare: www.microsoft.com -> www.microsoft.com-c-3.edgekey.net ->
# e13678.dscb.akamaiedge.net -> 184.25.54.100. It checks that:
#
#   - with no list or rule the recorded answer is passed through unchanged,
#   - a listed target, at either step of the chain or by a parent domain,
#     turns the answer into NXDOMAIN, in Silent Allow and in Silent Deny,
#   - "Allow Anyway" for the target lets it through again,
#   - a deny rule naming the target refuses it; one for another port, one
#     for one app, a disabled one and one behind an allow or ask rule for the
#     target don't,
#   - allowing the looked-up name by rule does not switch the list off for
#     its target, and an allow with no host never does,
#   - the block is counted and reported with the target that caused it,
#   - an HTTPS answer recorded from Cloudflare for www.facebook.com (a CNAME
#     to star-mini.c10r.facebook.com, which carries one HTTPS record with
#     target "." and one with target star-mini.fallback.c10r.facebook.com)
#     is refused when only the HTTPS target is listed or denied, the same
#     record read as SVCB (type 64) and an AliasMode record are too, and the
#     "." target ("this name") never refuses anything (#549).
#
# Compiled from the real Sources/Helper and Sources/Shared, never a copy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cname.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network

func hex(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return d
}

// A Cloudflare DoH answer for www.microsoft.com A, recorded 2026-11-25. Its
// names use compression pointers, as real answers do.
let recorded = hex("12348180000100030000000003777777096d6963726f736f667403636f6d0000010001c00c0005000100000d9a002303777777096d6963726f736f667407636f6d2d632d3307656467656b6579036e657400c02f000500010000030e00190665313336373804647363620a616b616d616965646765c04dc05e000100010000000b0004b8193664")

// A Cloudflare DoH answer for www.facebook.com HTTPS (type 65), recorded
// 2026-12-02: a CNAME to star-mini.c10r.facebook.com, then two HTTPS records
// for that name, priority 2 with target star-mini.fallback.c10r.facebook.com
// and priority 1 with target "." (this name), both with alpn h2,h3.
let recordedHTTPS = hex("123481800001000300000000037777770866616365626f6f6b03636f6d0000410001c00c00050001000009fe001109737461722d6d696e690463313072c010c02e004100010000180e0032000209737461722d6d696e690866616c6c6261636b04633130720866616365626f6f6b03636f6d0000010006026832026833c02e004100010000180e000d00010000010006026832026833")

/// The answer the stand-in upstream replays, chosen per lookup.
let replayLock = NSLock()
var replaying = recorded
func replay() -> Data { replayLock.lock(); defer { replayLock.unlock() }; return replaying }
func setReplay(_ answer: Data) { replayLock.lock(); replaying = answer; replayLock.unlock() }

/// `answer` with every HTTPS record's type set to `type`, its question type
/// included, so the same recorded bytes stand in for SVCB (64).
func retyped(_ answer: Data, to type: UInt16) -> Data {
    var out = answer
    // The question type sits right after the question name.
    guard let (_, qEnd) = DNSWire.readName(out, from: 12) else { return out }
    if out[qEnd] == 0 && out[qEnd + 1] == 65 { out[qEnd] = UInt8(type >> 8); out[qEnd + 1] = UInt8(type & 0xff) }
    for record in DNSWire.answerRecords(out) ?? [] where record.type == 65 {
        out[record.start - 10] = UInt8(type >> 8); out[record.start - 9] = UInt8(type & 0xff)
    }
    return out
}

/// A one-answer DoH server: every POST gets `recorded` back, with the
/// query's own id so the client accepts it.
final class FakeUpstream {
    let listener: NWListener
    /// The port the system gave the listener (it binds port 0).
    let port: UInt16
    let queue = DispatchQueue(label: "upstream")
    struct NotListening: Error { let reason: String }
    init() throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        listener = try NWListener(using: params)
        listener.newConnectionHandler = { [queue] conn in
            conn.start(queue: queue)
            FakeUpstream.read(conn, Data())
        }
        let settled = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var failure: String? = "not listening after 10 seconds"
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: lock.lock(); failure = nil; lock.unlock(); settled.signal()
            case .failed(let error): lock.lock(); failure = "\(error)"; lock.unlock(); settled.signal()
            default: break
            }
        }
        listener.start(queue: queue)
        _ = settled.wait(timeout: .now() + 10)
        lock.lock(); let reason = failure; lock.unlock()
        if let reason { throw NotListening(reason: reason) }
        guard let bound = listener.port?.rawValue, bound != 0 else { throw NotListening(reason: "it has no port") }
        port = bound
    }
    static func read(_ conn: NWConnection, _ buf: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, err in
            var buf = buf; if let data { buf.append(data) }
            let sep = Data("\r\n\r\n".utf8)
            if let r = buf.range(of: sep) {
                let head = String(decoding: buf[..<r.lowerBound], as: UTF8.self).lowercased()
                let len = head.split(separator: "\r\n").first { $0.hasPrefix("content-length:") }
                    .flatMap { Int($0.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) } ?? 0
                let body = buf[r.upperBound...]
                if body.count >= len {
                    var answer = replay()
                    if body.count >= 2 { answer[0] = body[body.startIndex]; answer[1] = body[body.startIndex + 1] }
                    var out = Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(answer.count)\r\nConnection: close\r\n\r\n".utf8)
                    out.append(answer)
                    conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
                    return
                }
            }
            if done || err != nil { conn.cancel(); return }
            read(conn, buf)
        }
    }
}

func query(_ name: String, id: UInt16, type: UInt16 = 1) -> Data {
    var d = Data([UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in name.split(separator: ".") { d.append(UInt8(label.utf8.count)); d.append(contentsOf: label.utf8) }
    d.append(contentsOf: [0, UInt8(type >> 8), UInt8(type & 0xff), 0, 1])
    return d
}

func ask(_ port: UInt16, _ payload: Data) -> Data? {
    let conn = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .udp)
    let got = DispatchSemaphore(value: 0)
    var answer: Data?
    conn.stateUpdateHandler = { state in
        if case .ready = state {
            conn.send(content: payload, completion: .contentProcessed { _ in })
            conn.receiveMessage { data, _, _, _ in answer = data; got.signal() }
        }
    }
    conn.start(queue: DispatchQueue(label: "client"))
    _ = got.wait(timeout: .now() + 4)
    conn.cancel()
    return answer
}

/// True when a plain bind, without address reuse, gets `port` on 127.0.0.1.
/// It fails for a port that is in use or still in TIME_WAIT.
func canBind(_ port: UInt16, _ type: Int32) -> Bool {
    let fd = socket(AF_INET, type, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    var a = sockaddr_in(); a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
    }
}

/// A port for the proxy, which can't bind port 0 because its four listeners
/// share one number. Each candidate is checked for udp and tcp on 127.0.0.1.
/// The range stays below 49152, where the ports start that macOS hands out
/// for outgoing connections, so none of those can take it after the check.
/// ::1 is left out: no lookup here uses it, and a Mac may not have it.
func freePort() -> UInt16 {
    for port in (UInt16(40000)...49151).shuffled().prefix(50)
    where canBind(port, SOCK_DGRAM) && canBind(port, SOCK_STREAM) { return port }
    print("cname: FAIL: none of 50 ports in 40000-49151 was free on 127.0.0.1")
    exit(1)
}

@main
struct Verify {
    static var failures = 0
    static func check(_ ok: Bool, _ what: String) {
        print(ok ? "cname: PASS: \(what)" : "cname: FAIL: \(what)")
        if !ok { failures += 1 }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let upstream: FakeUpstream
        do { upstream = try FakeUpstream() } catch {
            let reason = (error as? FakeUpstream.NotListening)?.reason ?? "\(error)"
            print("cname: FAIL: the stand-in DoH server did not start: \(reason)"); exit(1)
        }
        let proxy = DNSProxy()
        let port = freePort()
        let blockLock = NSLock(); var blocks: [(String, String?)] = []
        proxy.onBlock = { d, r in blockLock.lock(); blocks.append((d, r)); blockLock.unlock() }
        proxy.dohURL = "http://127.0.0.1:\(upstream.port)/dns-query"
        do { try proxy.start(port: port) } catch { print("cname: FAIL: start: \(error)"); exit(1) }
        // `running` is set before the bind finishes, so wait for the proxy
        // to answer a real query instead of guessing how long that takes.
        var answered = false
        for _ in 0..<20 where !answered { answered = ask(port, query("www.microsoft.com", id: 1)) != nil }
        guard answered else { print("cname: FAIL: the proxy on \(port) never answered"); exit(1) }
        var id: UInt16 = 0x4000

        enum Outcome: Equatable { case passed, nxdomain, other(String) }
        func lookup(_ mode: AppMode, _ list: Set<String>, _ rules: [Rule],
                    name: String = "www.microsoft.com", type: UInt16 = 1, answer: Data = recorded) -> Outcome {
            proxy.applyPolicy(mode: mode, rules: rules)
            proxy.blocklist = list
            setReplay(answer)
            id &+= 1
            let q = query(name, id: id, type: type)
            guard let a = ask(port, q) else { return .other("no reply") }
            guard a.count > 12, a[0] == q[0], a[1] == q[1] else { return .other("wrong id") }
            if a[3] & 0x0f == 3, a[6] == 0, a[7] == 0 { return .nxdomain }
            var expected = answer; expected[0] = q[0]; expected[1] = q[1]
            return a == expected ? .passed : .other("changed answer")
        }

        let target = "e13678.dscb.akamaiedge.net"
        check(DNSWire.aliasTargets(recorded) == ["www.microsoft.com-c-3.edgekey.net", target],
              "both CNAME targets are read from the recorded answer")
        check(DNSWire.extractAnswers(recorded) == ["184.25.54.100"], "the address is still read")

        for mode in [AppMode.silentAllow, .silentDeny] {
            let allowName = Rule(remoteHost: "www.microsoft.com", action: .allow, priority: 50)
            let rules = mode == .silentDeny ? [allowName] : []
            check(lookup(mode, [], rules) == .passed, "\(mode): no list, the recorded answer passes unchanged")
            check(lookup(mode, [target], rules) == .nxdomain, "\(mode): listed final target is refused")
            check(lookup(mode, ["www.microsoft.com-c-3.edgekey.net"], rules) == .nxdomain, "\(mode): listed middle target is refused")
            check(lookup(mode, ["akamaiedge.net"], rules) == .nxdomain, "\(mode): a listed parent of the target is refused")
            check(lookup(mode, ["other.example"], rules) == .passed, "\(mode): an unrelated list entry changes nothing")
        }

        let anyway = BlocklistDomain.allowAnywayRule(for: target, listName: "Ads")
        check(lookup(.silentAllow, ["akamaiedge.net"], [anyway]) == .passed, "Allow Anyway for the target lets it through")
        let anywayAlias = BlocklistDomain.allowAnywayRule(for: "www.microsoft.com", listName: "Ads")
        check(lookup(.silentAllow, ["akamaiedge.net"], [anywayAlias]) == .nxdomain,
              "allowing the looked-up name does not switch the list off for its target")
        check(lookup(.silentAllow, ["akamaiedge.net"], [Rule(action: .allow, priority: 100)]) == .nxdomain,
              "an allow with no host does not switch the list off for a target")

        let denyTarget = Rule(remoteHost: "*.edgekey.net", action: .deny, priority: 50)
        check(lookup(.silentAllow, [], [denyTarget]) == .nxdomain, "a deny rule naming the target refuses it")
        check(lookup(.silentAllow, [], [Rule(remoteHost: target, remotePort: 443, action: .deny, priority: 50)]) == .passed,
              "a deny rule for one port of the target does not refuse the lookup")
        check(lookup(.silentAllow, [], [Rule(processName: "Safari", remoteHost: target, action: .deny, priority: 50)]) == .passed,
              "a deny rule for one app does not refuse the lookup for all")
        var off = denyTarget; off.enabled = false
        check(lookup(.silentAllow, [], [off]) == .passed, "a disabled deny rule does nothing")
        let denyEdge = Rule(remoteHost: "*.akamaiedge.net", action: .deny, priority: 50)
        check(lookup(.silentAllow, [], [Rule(remoteHost: target, action: .allow, priority: 100), denyEdge]) == .passed,
              "an allow for the target ahead of a broader deny lets it through")
        check(lookup(.silentAllow, [], [Rule(remoteHost: target, action: .ask, priority: 100), denyEdge]) == .passed,
              "an ask rule for the target ahead of a broader deny lets it through without a second question")
        check(lookup(.silentAllow, [], [Rule(remoteHost: target, action: .allow, priority: 100), denyTarget]) == .nxdomain,
              "an allow for the last target does not excuse a denied step before it")

        // #549: HTTPS and SVCB targets are judged like CNAME targets.
        let fb = "www.facebook.com", star = "star-mini.c10r.facebook.com"
        let fallback = "star-mini.fallback.c10r.facebook.com"
        let svcb = retyped(recordedHTTPS, to: 64)
        check(DNSWire.aliasTargets(recordedHTTPS) == [star, fallback],
              "the CNAME and the HTTPS target are read, the \".\" target is left out")
        check(DNSWire.aliasTargets(svcb) == [star, fallback], "the same record read as SVCB gives the same targets")
        func lookupHTTPS(_ mode: AppMode, _ list: Set<String>, _ rules: [Rule], answer: Data = recordedHTTPS) -> Outcome {
            lookup(mode, list, rules, name: fb, type: answer == svcb ? 64 : 65, answer: answer)
        }
        for mode in [AppMode.silentAllow, .silentDeny] {
            let rules = mode == .silentDeny ? [Rule(remoteHost: fb, action: .allow, priority: 50)] : []
            check(lookupHTTPS(mode, [], rules) == .passed, "\(mode): no list, the recorded HTTPS answer passes unchanged")
            check(lookupHTTPS(mode, [fallback], rules) == .nxdomain, "\(mode): a listed HTTPS target is refused")
            check(lookupHTTPS(mode, ["fallback.c10r.facebook.com"], rules) == .nxdomain,
                  "\(mode): a listed parent of the HTTPS target is refused")
            check(lookupHTTPS(mode, [fallback], rules, answer: svcb) == .nxdomain, "\(mode): a listed SVCB target is refused")
        }
        check(lookupHTTPS(.silentAllow, [], [Rule(remoteHost: "*.fallback.c10r.facebook.com", action: .deny, priority: 50)]) == .nxdomain,
              "a deny rule naming the HTTPS target refuses it")
        check(lookupHTTPS(.silentAllow, [fallback], [BlocklistDomain.allowAnywayRule(for: fallback, listName: "Ads")]) == .passed,
              "Allow Anyway for the HTTPS target lets it through")
        check(lookupHTTPS(.silentAllow, [], [Rule(processName: "Safari", remoteHost: fallback, action: .deny, priority: 50)]) == .passed,
              "a deny rule for one app does not refuse the HTTPS answer for all")
        check(lookupHTTPS(.silentAllow, ["c10r.facebook.com.example"], []) == .passed,
              "an unrelated list entry changes nothing for the HTTPS answer")
        // An AliasMode record: the priority-2 record with its priority set to 0.
        var alias = recordedHTTPS
        if let records = DNSWire.answerRecords(alias), let https = records.first(where: { $0.type == 65 }) {
            alias[https.start] = 0; alias[https.start + 1] = 0
        }
        check(DNSWire.aliasTargets(alias) == [star, fallback], "an AliasMode target is read")
        check(lookupHTTPS(.silentAllow, [fallback], [], answer: alias) == .nxdomain, "a listed AliasMode target is refused")
        var dotOnly = recordedHTTPS
        // Point the priority-2 record's target at "." by zeroing its first
        // label length; the rest of the RDATA is then ignored by the reader.
        if let records = DNSWire.answerRecords(dotOnly), let https = records.first(where: { $0.type == 65 }) {
            dotOnly[https.start + 2] = 0
        }
        check(DNSWire.aliasTargets(dotOnly) == [star], "a \".\" target is left alone")
        check(lookupHTTPS(.silentAllow, [fallback], [], answer: dotOnly) == .passed,
              "with only \".\" targets, a list entry for another name refuses nothing")

        blockLock.lock(); let seen = blocks; blockLock.unlock()
        check(seen.contains { $0.0 == "www.microsoft.com" && $0.1 == "via \(target)" },
              "the block is reported for the looked-up name with its target")
        check(seen.contains { $0.0 == fb && $0.1 == "via \(fallback)" },
              "an HTTPS block is reported for the looked-up name with its target")
        let stats = proxy.statistics
        check(stats.blocked == seen.count && stats.queries == stats.blocked + stats.allowed,
              "each lookup is counted once, as blocked or allowed (\(stats))")

        proxy.stop()
        if failures > 0 { print("cname: \(failures) failure(s)"); exit(1) }
        print("dns cname target verification: PASS")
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
