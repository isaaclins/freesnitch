#!/usr/bin/env bash
# The Insights log (#888): single connections and name lookups, with the
# blocklist or rule that decided a lookup.
#
# Compiled from the real Sources/Helper and Sources/Shared, never a copy. It
# checks that:
#
#   - the DNS policy says what decided a lookup without changing the verdict,
#   - a real DNSProxy on a free 127.0.0.1 port (never port 53, the Mac's DNS
#     settings are not touched) reports each lookup once with its reason,
#   - lookups settled together count once, and name every enabled list that has
#     the name, but no list that is off,
#   - the store merges both kinds by time, filters, pages and ranks them,
#   - a list, a rule or a search with special characters matches only itself,
#   - the log is capped, ages out after 14 days, stops with recording and goes
#     with Delete History,
#   - a report from a helper without the log still decodes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-log.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network
import SQLite3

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
    print("insights log: FAIL: none of 50 ports in 40000-49151 was free on 127.0.0.1")
    exit(1)
}

@main
struct Verify {
    static var failures = 0
    static func check(_ ok: Bool, _ what: String) {
        print(ok ? "insights log: PASS: \(what)" : "insights log: FAIL: \(what)")
        if !ok { failures += 1 }
    }

    static func policy() {
        func rule(_ host: String?, _ action: RuleAction, app: String? = nil) -> Rule {
            Rule(processName: app, remoteHost: host, action: action)
        }
        let lists: Set<String> = ["ads.example", "deep.tracker.example"]
        func judge(_ name: String, _ rules: [Rule] = [], _ mode: AppMode = .silentAllow) -> (RuleAction, String) {
            let policy = DNSPolicy(mode: mode, rules: rules, blocklist: lists)
            let (action, cause) = policy.judge(name)
            check(action == policy.verdict(forName: name), "\(name): judge and verdict agree")
            return (action, cause.map { "\($0.kind.rawValue):\($0.detail ?? "-")" } ?? "none")
        }
        check(judge("ads.example") == (.deny, "blocklist:ads.example"), "a listed name names its entry")
        check(judge("a.b.ads.example") == (.deny, "blocklist:ads.example"), "a subdomain names the entry that covers it")
        check(judge("tracker.example") == (.allow, "none"), "an unlisted parent is allowed with no reason")
        check(judge("x.site.example", [rule("*.site.example", .deny)]) == (.deny, "rule:*.site.example"), "a deny rule is named")
        check(judge("ads.example", [rule("ads.example", .allow)]) == (.allow, "rule:ads.example"), "Allow Anyway is named")
        check(judge("ads.example", [rule(nil, .allow)]) == (.deny, "blocklist:ads.example"), "a broad allow does not lift the list")
        check(judge("site.example", [], .silentDeny) == (.deny, "mode:-"), "Silent Deny is the reason when no rule is")
        check(judge("site.example", [], .alert) == (.ask, "none"), "an ask has no reason yet")
        let deny = DNSPolicy(mode: .silentDeny, rules: [rule("cname.example", .deny)], blocklist: lists)
        check(deny.aliasRefusal("x.ads.example")?.detail == "ads.example", "a listed target names its entry")
        check(deny.aliasRefusal("cname.example")?.kind == .rule, "a denied target names the rule")
        check(deny.aliasRefusal("fine.example") == nil && !deny.refusesAliasTarget("fine.example"), "the mode never refuses a target")
        check(DNSPolicy.coveringEntries(of: "a.b.c.example") == ["a.b.c.example", "*.b.c.example", "b.c.example", "*.c.example", "c.example", "*.example"],
              "every entry that would cover a name, wildcards too, never a bare top level")
        let wild = DNSPolicy(mode: .silentAllow, blocklist: ["*.wild.example"])
        check(wild.judge("a.b.wild.example").cause?.detail == "*.wild.example", "a wildcard entry is named as it is listed")
        check(wild.aliasRefusal("x.wild.example")?.detail == "*.wild.example", "a target a wildcard covers names it")
        check(wild.judge("wild.example").cause == nil, "a wildcard says nothing about its own name")
        for name in ["a.b.c.example", "example", "x.example", "."] {
            for entry in ["a.b.c.example", "b.c.example", "c.example", "example", "x.example",
                          "*.a.b.c.example", "*.b.c.example", "*.c.example", "*.example", "*.x.example", "*"] {
                check(DNSPolicy.isBlocklisted(name, in: [entry]) == DNSPolicy.coveringEntries(of: name).contains(entry),
                      "coverage of \(name) by \(entry) is judged alike")
            }
        }
    }

    static func proxy() {
        let proxy = DNSProxy()
        proxy.dohURL = "http://127.0.0.1:1/dns-query"   // nothing answers there
        proxy.applyPolicy(mode: .silentAllow, rules: [Rule(remoteHost: "denied.example", action: .deny)])
        proxy.blocklist = ["ads.example"]
        let got = DispatchSemaphore(value: 0), up = DispatchSemaphore(value: 0), lock = NSLock()
        var seen: [DNSLookup] = []
        proxy.onLookup = { lookup in lock.lock(); seen.append(lookup); lock.unlock(); got.signal() }
        proxy.onAsk = { _, answer in answer(false) }
        proxy.onListenerState = { transport, address, _ in if transport == "udp", address == "127.0.0.1" { up.signal() } }
        let port = freePort()
        do { try proxy.start(port: port) } catch { check(false, "the proxy starts: \(error)"); return }
        guard up.wait(timeout: .now() + 10) == .success, proxy.running else { check(false, "the proxy listens"); return }
        func ask(_ name: String) -> DNSLookup? {
            var q = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            for label in name.split(separator: ".") { q.append(UInt8(label.utf8.count)); q.append(contentsOf: label.utf8) }
            q.append(contentsOf: [0, 0, 1, 0, 1])
            let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .udp)
            c.start(queue: DispatchQueue(label: "client"))
            c.send(content: q, completion: .contentProcessed { _ in })
            defer { c.cancel() }
            guard got.wait(timeout: .now() + 10) == .success else { return nil }
            lock.lock(); defer { lock.unlock() }
            return seen.last
        }
        var hit = ask("WWW.ads.example")
        check(hit?.domain == "www.ads.example" && hit?.blocked == true && hit?.cause == .blocklist && hit?.detail == "ads.example",
              "a blocked lookup is reported with its entry")
        hit = ask("denied.example")
        check(hit?.blocked == true && hit?.cause == .rule, "a denied lookup is reported with its rule")
        hit = ask("dead.example")
        check(hit?.blocked == false && hit?.cause == .unanswered, "a lookup the server never answered says so")
        proxy.mode = .alert
        hit = ask("asked.example")
        check(hit?.blocked == true && hit?.cause == .alert, "a lookup the user denied says so")
        check(seen.count == 4 && proxy.statistics.queries == 4, "each lookup is reported once")
        proxy.stop()
    }

    static func collector(_ dir: String) throws {
        let rules = try RuleStore(path: dir + "/rules.sqlite")
        let lists = Array(rules.allBlocklists().prefix(3))
        guard lists.count == 3 else { check(false, "the store has lists to test with"); return }
        for (index, list) in lists.enumerated() {
            var list = list; list.enabled = index < 2
            try rules.updateBlocklist(list)
        }
        try rules.replaceBlocklistEntries(blocklistID: lists[0].id, domains: ["ads.example"])
        try rules.replaceBlocklistEntries(blocklistID: lists[1].id, domains: ["www.ads.example", "other.example"])
        try rules.replaceBlocklistEntries(blocklistID: lists[2].id, domains: ["ads.example"])
        let enabled = Set(rules.allBlocklists().filter(\.enabled).map(\.name))
        let expected = [lists[0].name, lists[1].name].sorted()
        check(enabled.isSuperset(of: expected) && !enabled.contains(lists[2].name), "two of the three lists are on")

        let saved = DispatchSemaphore(value: 0)
        var batches: [[DNSLookup]] = []
        let log = DNSLookupLog(delay: 0.2, listNames: rules.blocklistNames(carrying:)) { batches.append($0); saved.signal() }
        for _ in 0..<3 { log.add(DNSLookup(domain: "www.ads.example", blocked: true, cause: .blocklist, detail: "www.ads.example")) }
        log.add(DNSLookup(domain: "fine.example", blocked: false))
        log.add(DNSLookup(domain: "alias.example", blocked: true, cause: .blocklist, detail: "ads.example", target: "ads.example"))
        _ = saved.wait(timeout: .now() + 10)
        let batch = batches.first ?? []
        check(batch.map(\.domain) == ["www.ads.example", "fine.example", "alias.example"], "lookups settled together count once, in order")
        check(batch.first?.blocklists.sorted() == expected, "every enabled list that covers the name is named, none that is off")
        check(batch.last?.blocklists == [lists[0].name], "a refused target is looked up, not the name that led to it")
        check(batch.count == 3 && batch[1].blocklists.isEmpty, "an allowed lookup names no list")
        log.add(DNSLookup(domain: "fine.example", blocked: false))
        check(saved.wait(timeout: .now() + 10) == .success && batches.count == 2, "the next round is written too")
        try rules.replaceBlocklistEntries(blocklistID: lists[1].id, domains: ["*.wild.example"])
        check(rules.blocklistNames(carrying: DNSPolicy.coveringEntries(of: "a.b.wild.example")) == [lists[1].name],
              "a list that covers the name with a wildcard is named")
        check(rules.blocklistNames(carrying: ["' OR 1=1 --"]).isEmpty, "a hostile name matches no list")
        // Replaced names stay saved until they are cleared, which can stop part
        // way. This is one of them, under the key the list started with.
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        let leftover = "INSERT INTO blocklist_entries(blocklist_id, domain) VALUES('\(lists[0].id.uuidString)','replaced.example');"
        check(sqlite3_open(dir + "/rules.sqlite", &db) == SQLITE_OK && sqlite3_busy_timeout(db, 10_000) == SQLITE_OK
              && sqlite3_exec(db, leftover, nil, nil, nil) == SQLITE_OK, "a replaced name is still saved")
        check(rules.blocklistNames(carrying: ["replaced.example"]).isEmpty, "a list is not named for a name it no longer has")
    }

    static func store(_ dir: String) throws {
        let store = try InsightsStore(path: dir + "/Insights/insights.sqlite", expectedUID: getuid(), maxLookupRows: 1000)
        let now = Date(), day: TimeInterval = 86_400
        func flow(_ ago: TimeInterval, _ app: String, _ host: String, _ ip: String, _ decision: FlowDecision?, port: Int = 443) -> FlowObservation {
            FlowObservation(connection: Connection(pid: 1, processName: app, processPath: "/Applications/\(app).app", processBundleId: "x.\(app)",
                                                   remoteHost: host, remoteIP: ip, remotePort: port, direction: .outgoing, protocolName: "tcp"),
                            observedAt: now.addingTimeInterval(-ago), decision: decision)
        }
        func lookup(_ ago: TimeInterval, _ name: String, _ cause: DNSLookupCause? = nil, _ detail: String? = nil, blocked: Bool = false,
                    lists: [String] = []) -> DNSLookup {
            DNSLookup(observedAt: now.addingTimeInterval(-ago), domain: name, blocked: blocked, cause: cause, detail: detail, blocklists: lists)
        }
        func log(_ filter: InsightsLogFilter? = nil, days: Double = 7, limit: Int = 50, offset: Int = 0, after first: InsightsReport? = nil) throws -> InsightsReport {
            try store.report(for: InsightsQuery(kind: .log, since: first?.rangeStart ?? now.addingTimeInterval(-days * day),
                                                until: first?.rangeEnd ?? now.addingTimeInterval(1), limit: limit, offset: offset,
                                                recordedThrough: first?.recordedThrough, namesRecordedThrough: first?.namesRecordedThrough, log: filter))
        }
        try store.record([flow(10, "Mail", "imap.example", "192.0.2.1", .allowed), flow(30, "TV", "ads.example", "192.0.2.2", .blocked),
                          flow(50, "Mail", "", "192.0.2.9", .unfiltered), flow(55, "Mail", "imap.example", "192.0.2.53", .allowed, port: 53),
                          flow(60, "Old", "old.example", "192.0.2.3", nil)])
        try store.recordDNSMappings([DNSMapping(domain: "named.example", ip: "192.0.2.9", observedAt: now)])
        try store.recordLookups([lookup(20, "ads.example", .blocklist, "ads.example", blocked: true, lists: ["Li", "List 100%"]),
                                 lookup(40, "ads.example", .blocklist, "ads.example", blocked: true, lists: ["Li_t"]),
                                 lookup(45, "a_b.example"), lookup(46, "axb.example"),
                                 lookup(5, "imap.example"), lookup(1, "bad\u{07}name.example"), lookup(1, "")])
        let all = try log()
        check(all.log.map(\.destination) == ["imap.example", "imap.example", "ads.example", "ads.example", "ads.example",
                                             "a_b.example", "axb.example", "named.example", "old.example"],
              "both kinds by time, no port 53 flow, no unshowable name: \(all.log.map(\.destination))")
        check(all.log[1].appName == "Mail" && all.log[1].kind == .connection && all.log[0].appName == nil && all.log[0].kind == .lookup,
              "a connection has its app, a lookup has none")
        check(all.log[2].blocklists == ["Li", "List 100%"] && all.log[2].detail == "ads.example" && all.log[2].canAllowAnyway,
              "a blocked lookup carries its lists and entry")
        check(all.log[3].status == .blocked && !all.log[3].canAllowAnyway, "a blocked connection claims no list")
        check(all.log.last?.status == .unknown, "a connection without a decision is not called allowed")
        check(Set(all.log.map(\.id)).count == all.log.count, "ids are unique")

        check(try log(.init(decision: .blocked)).log.count == 3, "only blocked")
        check(try log(.init(decision: .unfiltered)).log.map(\.destination) == ["named.example"], "only not filtered")
        check(try log(.init(blocklist: "Li")).log.count == 1, "a list's name matches only that list")
        check(try log(.init(blocklist: "List 100%")).log.count == 1, "the second list of a lookup is found too")
        check(try log(.init(search: "a_b")).log.map(\.destination) == ["a_b.example"], "an underscore is not a wildcard")
        check(try log(.init(search: "%")).log.isEmpty, "a percent sign is not a wildcard")
        check(try log(.init(search: " MAIL ")).log.count == 2, "an app is found in any case")
        check(try log(.init(search: "named")).log.count == 1, "an address is found by the name it was looked up under")

        // A process is also found by the app it belongs to.
        func helper(_ name: String, _ path: String, _ host: String, _ direction: RuleDirection = .outgoing) -> FlowObservation {
            FlowObservation(connection: Connection(pid: 1, processName: name, processPath: path, remoteHost: host, remoteIP: "192.0.2.80",
                                                   remotePort: 443, direction: direction, protocolName: "tcp"),
                            observedAt: now.addingTimeInterval(-10 * day), decision: .allowed)
        }
        func old(_ filter: InsightsLogFilter) throws -> [String] {
            try store.report(for: InsightsQuery(kind: .log, since: now.addingTimeInterval(-11 * day), until: now.addingTimeInterval(-9 * day),
                                                log: filter)).log.map(\.destination)
        }
        let web = "com.apple.WebKit.Networking"
        try store.record([helper("plugin-container", "/Applications/Firefox.app/Contents/MacOS/plugin-container.app/Contents/MacOS/plugin-container", "fox.example"),
                          helper(web, "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/\(web).xpc/Contents/MacOS/\(web)", "page.example"),
                          helper("sshd", "/usr/sbin/sshd", "caller.example", .incoming)])
        check(try old(.init(search: "firefox")) == ["fox.example"], "a helper process is found by its app")
        check(try old(.init(search: "applications")).isEmpty, "the folder an app is in is not its name")
        var safari = InsightsLogFilter(search: "safari")
        check(try old(safari).isEmpty, "the web process does not carry Safari's name")
        safari.searchFindsWebContent = true
        check(try old(safari) == ["page.example"], "but is found when the app says the search means it")
        check(try Set(old(.init())) == ["fox.example", "page.example"] && !old(.init(groupedByName: true)).contains("caller.example"),
              "an incoming connection is not a request")

        let groups = try log(.init(groupedByName: true)).log
        check(groups.first?.destination == "ads.example" && groups.first?.count == 3 && groups.first?.decisions.blocked == 3,
              "grouped: the most blocked name first, both kinds counted")
        check(groups.first?.blocklists == ["Li", "List 100%"], "grouped: the latest block names its lists")
        check(groups.dropFirst().first?.destination == "imap.example" && groups[1].status == .allowed, "grouped: then the busiest")
        check(try log(.init(groupedByName: true)).log.filter { $0.destination == "named.example" }.count == 1, "grouped: a named address has one row")
        check(try log(.init(blocklist: "Li_t", groupedByName: true)).log.first?.blocklists == ["Li_t"], "grouped by one list: that list's block")

        // Paging reads one line of history while more arrives.
        let first = try log(limit: 4)
        try store.recordLookups([lookup(12, "late.example")])
        try store.record([flow(13, "Mail", "late.example", "192.0.2.4", .allowed)])
        var paged = first.log
        while paged.count < 20 {
            let next = try log(limit: 4, offset: paged.count, after: first)
            paged += next.log
            if !next.hasMore { break }
        }
        check(first.hasMore && paged.map(\.id) == all.log.map(\.id), "pages add up to the whole log, whatever arrives meanwhile")
        check(try log(days: 300).source == .rawEvents, "a long range still reads single requests")

        try store.setRecordingEnabled(false)
        let before = try log().log.count
        try store.recordLookups([lookup(2, "off.example")])
        check(try log().log.count == before, "nothing is logged while recording is off")
        try store.setRecordingEnabled(true)

        try store.recordLookups([lookup(15 * day, "expired.example")])
        try store.prune()
        check(try log(.init(search: "expired"), days: 30).log.isEmpty, "lookups age out after 14 days")
        try store.recordLookups((0..<1500).map { lookup(0, "n\($0).example") })
        check(try log(.init(search: "n0.example")).log.isEmpty && log(.init(search: "n1499.example")).log.count == 1,
              "past the cap the oldest go and the newest stay")
        try store.purge()
        check(try log().log.isEmpty, "Delete History empties the log")
        try store.recordLookups([lookup(5, "before.example")])
        check(try log().log.isEmpty, "a lookup from before the delete does not come back")

        // Apps that connect without a name, over two addresses, and its lookup.
        try store.recordDNSMappings(["192.0.2.71", "2001:db8::71"].map { DNSMapping(domain: "cdn.example", ip: $0, observedAt: Date()) })
        try store.record(["192.0.2.71", "2001:db8::71"].enumerated().map { index, ip in
            FlowObservation(connection: Connection(pid: 1, processName: "TV", processPath: "/TV.app", remoteHost: index == 0 ? "" : ip,
                                                   remoteIP: ip, remotePort: 443, direction: .outgoing, protocolName: "tcp"),
                            observedAt: Date(), decision: .blocked)
        } + [FlowObservation(connection: Connection(pid: 1, processName: "TV", processPath: "/TV.app", remoteHost: "CDN.example",
                                                    remoteIP: "192.0.2.72", remotePort: 443, direction: .outgoing, protocolName: "tcp"),
                             observedAt: Date(), decision: .allowed)])
        try store.recordLookups([DNSLookup(domain: "cdn.example", blocked: true, cause: .blocklist, blocklists: ["Li"])])
        let one = try store.report(for: InsightsQuery(kind: .log, since: now.addingTimeInterval(-day), until: Date().addingTimeInterval(1),
                                                      log: .init(groupedByName: true))).log
        check(one.map(\.destination) == ["cdn.example"] && one.first?.count == 4 && one.first?.decisions.blocked == 3
              && one.first?.blocklists == ["Li"], "grouped: nameless connections count under their name: \(one.map(\.destination))")

        // Speed on a full log. A page must stay far under the app's 10 second limit.
        let big = try InsightsStore(path: dir + "/Big/insights.sqlite", expectedUID: getuid())
        // Typed step by step: as one expression each, older Xcodes give up on them.
        for chunk in 0..<100 {
            try big.recordLookups((0..<2000).map { (i: Int) -> DNSLookup in
                let ago: Int = 200_000 - chunk * 2000 - i
                let blocked: Bool = i % 3 == 0
                return lookup(TimeInterval(ago), "h\(i % 700).example", blocked: blocked)
            })
        }
        for chunk in 0..<100 {
            try big.record((0..<1000).map { (i: Int) -> FlowObservation in
                let ago: Int = 100_000 - chunk * 1000 - i
                return flow(TimeInterval(ago), "App\(i % 20)", "c\(i % 700).example", "192.0.2.\(i % 250)", .allowed)
            })
        }
        for (what, filter) in [("newest", nil), ("rare search", InsightsLogFilter(search: "zzz")), ("grouped", InsightsLogFilter(groupedByName: true))] {
            let start = Date()
            _ = try big.report(for: InsightsQuery(kind: .log, since: now.addingTimeInterval(-7 * day), until: now, log: filter))
            let took = Date().timeIntervalSince(start)
            check(took < 5, "200,000 lookups and 100,000 connections, \(what): \(Int(took * 1000)) ms")
        }
        let size = (try FileManager.default.attributesOfItem(atPath: dir + "/Big/insights.sqlite")[.size] as? Int ?? 0) / 1_048_576
        check(size < 100, "a full log takes \(size) MB")
    }

    static func wire() throws {
        let report = InsightsReport(kind: .log, rangeStart: Date(timeIntervalSince1970: 0), rangeEnd: Date(), source: .rawEvents,
                                    recordingEnabled: true, limit: 50, offset: 0, hasMore: false)
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(report)) as! [String: Any]
        json["log"] = nil
        let old = try JSONDecoder().decode(InsightsReport.self, from: JSONSerialization.data(withJSONObject: json))
        check(old.log.isEmpty, "a report from a helper without the log decodes")
        let long = InsightsQuery(kind: .log, since: Date(timeIntervalSinceNow: -60), log: .init(search: String(repeating: "x", count: 5000)))
        check((try? long.validate()) == nil, "an endless search is refused")
        check((try? InsightsQuery(kind: .apps, since: Date(timeIntervalSinceNow: -60), log: .init()).validate()) == nil,
              "a log filter on another list is refused")
    }

    static func main() throws {
        setvbuf(stdout, nil, _IONBF, 0)
        let dir = CommandLine.arguments[1]
        policy()
        proxy()
        try collector(dir)
        try store(dir)
        try wire()
        if failures > 0 { print("insights log: \(failures) failure(s)"); exit(1) }
        print("insights log verification: PASS")
    }
}
SWIFT

SDK="$(xcrun --show-sdk-path)"
# shellcheck disable=SC2046
# Not optimised: it builds in a third of the time, and the speed checks have room.
xcrun swiftc -Onone -j 4 -sdk "$SDK" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/verify" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
mkdir -m 700 "$TMP/data" "$TMP/data/Insights" "$TMP/data/Big"
"$TMP/verify" "$TMP/data"
