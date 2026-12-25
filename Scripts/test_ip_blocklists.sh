#!/usr/bin/env bash
# Deterministic harness for the IP and CIDR blocklists (issue #51).
#
# The harness is compiled from the real helper and shared sources, never from a
# copy, so it exercises the shipping IPBlocklistSet, IPBlocklistPolicy,
# BlocklistManager and PFManager. It asserts, in this order:
#
#   1. IPv4 and IPv6 CIDR membership, including both boundaries of a range.
#   2. A prefix above 32 for IPv4 or above 128 for IPv6 is rejected, and a
#      rejected entry matches nothing rather than everything.
#   3. Loopback, the configured resolvers, DHCP and the app's own traffic are
#      never blocked, even when a feed lists them explicitly, and the pf anchor
#      never emits them.
#      Deny rules that name an app are never written to pf (issue #155), nor
#      are denies that name a hostname and an address (issue #302), and the
#      anchor follows the matcher's priority order (issue #181).
#   4. A malformed or unreachable feed leaves enforcement fail-open, and an
#      address feed never leaks into the domain blocklist.
#      Feeds are downloaded again after start (issue #491): "Refresh Lists"
#      reaches them, a schedule does so daily, retries a failed download after
#      an hour and backs off up to a day, and a list or feed switched off
#      mid-download stays off. A failed re-download keeps blocking the feed's
#      last good download and says so (issue #525), also after the helper
#      restarts (issue #650); a feed that never downloaded, was switched off
#      since, or whose address changed blocks nothing, and the saved copy has
#      a size bound.
#   5. Matching is bounded: a lookup allocates nothing that grows with the set,
#      and a lookup takes at most floor(log2(n)) + 1 search steps, counted, not timed.
#   6. A feed of more than 100k entries loads fully and answers correctly. The
#      load and lookup times are printed, and only checked against a limit when
#      FREESNITCH_BENCH=1 is set, so a busy machine cannot fail the harness
#      (issue #356). Lookup cost is already bounded by the counted steps in 5.
#   7. Every anchor rendered above is valid pf: each rule line is checked
#      against the grammar here, and parsed by `pfctl -n` (parse only, nothing
#      is loaded) wherever pfctl can run. One line pf refuses makes it refuse
#      the whole anchor (issue #298).
#   8. Feed and list bodies are read one line at a time (issue #545): lines
#      ending in "\r\n" are read like any other, and parsing a 32 MB feed of
#      tiny lines, in a process of its own, grows the peak memory by little
#      more than the entries it keeps, never by an array of every line.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-ip-blocklists.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Darwin
import SQLite3

final class Checks {
    private var failures: [String] = []
    private var passed = 0

    func expect(_ condition: Bool, _ message: String) {
        if condition {
            passed += 1
        } else {
            failures.append(message)
        }
    }

    func note(_ message: String) {
        print("ip blocklist harness: \(message)")
    }

    func finish(_ label: String) {
        guard failures.isEmpty else {
            for failure in failures {
                FileHandle.standardError.write(Data(("ip blocklist harness: FAIL: " + failure + "\n").utf8))
            }
            exit(1)
        }
        print("ip blocklist harness: \(label): \(passed) assertions PASS")
    }
}

/// pf takes `port` only after a `from` or `to` host (pf.conf(5), `hosts`).
/// A bare `port N` is a syntax error, and pfctl then refuses the whole anchor
/// (issue #298). The rendered anchor is also kept for `pfctl -n` below.
func checkPFSyntax(_ name: String, _ anchor: String, _ checks: Checks) {
    for line in anchor.split(separator: "\n").map(String.init)
    where !line.hasPrefix("#") && line.contains(" port ") {
        let beforePort = line.components(separatedBy: " port ")[0]
        checks.expect(beforePort.contains(" to ") || beforePort.contains(" from "),
                      "\(name): pf refuses a port without a host before it: '\(line)'")
    }
    if let dir = ProcessInfo.processInfo.environment["PF_SYNTAX_DIR"] {
        do {
            try anchor.write(toFile: "\(dir)/\(name).conf", atomically: true, encoding: .utf8)
        } catch {
            checks.expect(false, "\(name): could not keep the anchor for pfctl: \(error)")
        }
    }
}

/// pf's decision for one outgoing TCP/UDP packet: the anchor's lines, then
/// `after` (rules after the anchor in /etc/pf.conf). Last match wins, a quick
/// match stops, and a tag sticks to the packet even when a later rule decides
/// (pf.conf(5), `tag`). Only the outgoing forms the anchor writes are read;
/// a line this can't read fails the check instead of being skipped.
///
/// The packet is one that opens a connection, unless `open` is set: then it is
/// a TCP packet without SYN, of a connection from `localPort` that pf has no
/// state for. pf adds `flags S/SA` to a pass that keeps state, so only a pass
/// written with `flags /S` takes that packet.
func pfDecidesOut(_ anchor: String, to address: String, port: Int, feed: [String], after: [String] = [],
                  open: Bool = false, localPort: Int = 50000) -> String? {
    let feedSet = IPBlocklistSet(entries: feed)
    var decision = "pass"
    var tag: String?
    let lines = anchor.split(separator: "\n").map(String.init) + after
    for line in lines where line.hasPrefix("pass out") || line.hasPrefix("block out") {
        var words = line.split(separator: " ").map(String.init)
        let verb = words.removeFirst()
        words.removeFirst() // out
        var quick = false
        if words.first == "quick" { quick = true; words.removeFirst() }
        if Array(words.prefix(5)) == ["proto", "{", "tcp", "udp", "}"] { words.removeFirst(5) }
        else if Array(words.prefix(2)) == ["proto", "tcp"] { words.removeFirst(2) }
        var localPortMatches = true
        if Array(words.prefix(4)) == ["from", "any", "port", "<"] {
            guard words.count >= 5, let bound = Int(words[4]) else { return nil }
            localPortMatches = localPort < bound
            words.removeFirst(5)
        }
        guard words.first == "to", words.count >= 2 else { return nil }
        let host = words[1]
        words.removeFirst(2)
        var rulePort: Int?
        if words.first == "port" {
            guard words.count >= 2 else { return nil }
            if words[1] == "{" {
                guard let close = words.firstIndex(of: "}") else { return nil }
                let ports = words[2..<close].compactMap(Int.init)
                if !ports.contains(port) { continue }
                words.removeFirst(close + 1)
            } else {
                guard let p = Int(words[1]) else { return nil }
                rulePort = p
                words.removeFirst(2)
            }
        }
        var setsTag: String?
        var unlessTagged: String?
        var openOnly = false
        if Array(words.prefix(4)) == ["flags", "/S", "no", "state"] { openOnly = true; words.removeFirst(4) }
        while !words.isEmpty {
            if words.count >= 2, words[0] == "tag" { setsTag = words[1]; words.removeFirst(2) }
            else if words.count >= 3, words[0] == "!", words[1] == "tagged" { unlessTagged = words[2]; words.removeFirst(3) }
            else { return nil }
        }
        let hostMatches: Bool
        if host == "any" { hostMatches = true }
        else if host == "<\(PFManager.ipBlocklistTable)>" { hostMatches = feedSet.contains(address) }
        else { hostMatches = IPBlocklistSet(entries: [host]).contains(address) }
        guard hostMatches, localPortMatches, rulePort == nil || rulePort == port else { continue }
        if verb == "pass" && openOnly != open { continue }
        if let unlessTagged, tag == unlessTagged { continue }
        if let setsTag { tag = setsTag }
        decision = verb
        if quick { return decision }
    }
    return decision
}

/// The outgoing half of a user's deny.
func blocks(_ anchor: String, _ target: String) -> Bool {
    anchor.contains("block out quick proto { tcp udp } \(target)\n")
}

func generatedEntries(_ count: Int) -> [String] {
    // Distinct, non-adjacent /25 networks, so nothing merges and the range
    // count really is the entry count. 33.0.0.0 and up is ordinary public
    // space: none of it is loopback, private, link-local or multicast.
    var entries: [String] = []
    entries.reserveCapacity(count)
    for index in 0..<count {
        let a = 33 + index / 65_536
        let b = (index / 256) % 256
        let c = index % 256
        entries.append("\(a).\(b).\(c).0/25")
    }
    return entries
}

/// Peak resident memory of this process so far, in bytes (ru_maxrss is in
/// bytes on macOS).
func peakResidentBytes() -> Int {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    return Int(usage.ru_maxrss)
}

/// Issue #545, run in a process of its own so no earlier check has already
/// raised the peak: a feed at the 32 MB byte ceiling made of tiny lines is
/// about 16 million lines. Splitting it into an array first held all of them
/// at once (about 32 bytes each, over 500 MB) before the entry limit was
/// looked at. Walking it line by line keeps the parse to what it keeps.
func checkParserMemory(_ checks: Checks) {
    let lines = IPBlocklistLimits.maxFeedBytes / 2
    // What the parse keeps: at most 500k one-letter strings in an array,
    // about 8 MB. An array of every line would be many times this ceiling.
    let ceiling = 64 * 1024 * 1024

    // Comment lines first, while the peak is still only the body: nothing
    // is kept, so any growth here is the walk itself.
    let comments = String(repeating: "#\n", count: lines)
    let beforeComments = peakResidentBytes()
    let none = IPBlocklistFeedParser.entries(from: comments)
    let grownComments = peakResidentBytes() - beforeComments
    checks.expect(none.isEmpty, "a feed of only comment lines must yield nothing, got \(none.count)")
    checks.expect(grownComments < ceiling,
                  "parsing \(lines) comment lines grew the peak by \(grownComments / 1_048_576) MB, more than \(ceiling / 1_048_576) MB")
    checks.note("parsing a 32 MB feed of \(lines) comment lines grew the peak by \(grownComments / 1_048_576) MB")

    let body = String(repeating: "a\n", count: lines)
    let before = peakResidentBytes()
    let entries = IPBlocklistFeedParser.entries(from: body)
    let grown = peakResidentBytes() - before
    checks.expect(entries.count == IPBlocklistLimits.maxEntriesPerFeed,
                  "a feed of \(lines) tiny lines must stop at the entry limit, got \(entries.count)")
    checks.expect(grown < ceiling,
                  "parsing \(lines) tiny lines grew the peak by \(grown / 1_048_576) MB, more than \(ceiling / 1_048_576) MB")
    checks.note("parsing a \(body.utf8.count / 1_048_576) MB feed of \(lines) lines grew the peak by \(grown / 1_048_576) MB")
    checks.finish("feed parser memory")
}

@main
struct IPBlocklistHarness {
    static func main() async {
        let checks = Checks()
        if CommandLine.arguments.dropFirst().first == "--parser-memory" {
            checkParserMemory(checks)
            return
        }

        // Feed and list bodies end lines at "\n" or "\r\n" (#545). Swift
        // reads "\r\n" as one Character, so a Character search for "\n" read
        // a Windows-style body as one line and kept nothing from it.
        let crlfFeed = IPBlocklistFeedParser.entries(from: "# head\r\n203.0.113.0/24 ; SBL1\r\n\r\n198.51.100.7\r\n2001:db8::/32")
        checks.expect(crlfFeed == ["203.0.113.0/24", "198.51.100.7", "2001:db8::/32"],
                      "a feed with \\r\\n line endings must yield each entry, got \(crlfFeed)")
        let mixedFeed = IPBlocklistFeedParser.entries(from: "203.0.113.1\n203.0.113.2\r\n\n203.0.113.3\n")
        checks.expect(mixedFeed == ["203.0.113.1", "203.0.113.2", "203.0.113.3"],
                      "a feed with mixed line endings must yield each entry, got \(mixedFeed)")
        checks.expect(IPBlocklistFeedParser.entries(from: "203.0.113.9\r") == ["203.0.113.9"],
                      "a last line ending in a lone \\r must still yield its entry")
        checks.expect(IPBlocklistFeedParser.entries(from: "1.1.1.1\n2.2.2.2\n3.3.3.3\n", limit: 2) == ["1.1.1.1", "2.2.2.2"],
                      "the feed parser must stop at its entry limit")
        checks.expect(IPBlocklistFeedParser.entries(from: String(repeating: "1", count: IPBlocklistLimits.maxLineLength + 1) + "\r\n9.9.9.9").count == 1,
                      "an over-long line must be skipped and the next line still read")
        let crlfList = BlocklistManager.parse("# hosts\r\n0.0.0.0 ads.example\r\n||track.example^\r\nplain.example\r\n", maxEntries: 10)
        checks.expect(crlfList == ["ads.example", "track.example", "plain.example"],
                      "a domain list with \\r\\n line endings must yield each name, got \(String(describing: crlfList))")
        checks.expect(BlocklistManager.parse("a.example\nb.example\nc.example\n", maxEntries: 2) == nil,
                      "a domain list over its entry ceiling must still be refused whole")

        // Hosts aliases must reach the DNS proxy's blocklist too (#207).
        let hosts = "0.0.0.0 ads.example\tTracker.example ads.example # ignored.example\r\n"
                  + "::1 localhost v6.example extra.example#comment\n"
                  + "192.0.2.1 first.example last.example\n"
        let names: Set<String> = ["ads.example", "tracker.example", "v6.example", "extra.example",
                                  "first.example", "last.example"]
        let parsedHosts = BlocklistManager.parse(hosts, maxEntries: names.count)
        checks.expect(parsedHosts == names, "hosts entries must include every distinct alias, got \(String(describing: parsedHosts))")
        let hostsPolicy = DNSPolicy(mode: .silentAllow, blocklist: parsedHosts ?? [])
        for name in names.sorted() {
            checks.expect(hostsPolicy.verdict(forName: name) == .deny, "DNS must block \(name)")
        }
        checks.expect(hostsPolicy.verdict(forName: "ignored.example") == .allow, "a hosts comment must not block a name")
        checks.expect(BlocklistManager.parse("127.0.0.1 a.example b.example", maxEntries: 1) == nil,
                      "an alias exceeding the entry ceiling must reject the whole list")
        let absoluteHosts = BlocklistManager.parse("::1 Localhost. . Ads.example. Tracker.example.# note", maxEntries: 8)
        checks.expect(absoluteHosts == ["ads.example", "tracker.example"],
                      "absolute hosts names must match the wire spelling and retain exclusions")
        let absolutePolicy = DNSPolicy(mode: .silentAllow, blocklist: absoluteHosts ?? [])
        checks.expect(absolutePolicy.verdict(forName: "tracker.example") == .deny,
                      "DNS must block a dotless lookup for a trailing-dot alias")
        checks.expect(BlocklistManager.parse("0.0.0.0 Ads.example. ads.example", maxEntries: 1) == ["ads.example"],
                      "dotted and dotless spellings must count as one entry")
        let annotatedHosts = "0.0.0.0 ads.example tracker.example ; note.example # more\n"
                           + "::1 ipv6.example.;attached.example\n"
        let annotatedNames = BlocklistManager.parse(annotatedHosts, maxEntries: 10)
        checks.expect(annotatedNames == ["ads.example", "tracker.example", "ipv6.example"],
                      "hosts aliases must stop at a spaced or attached semicolon")
        let annotatedPolicy = DNSPolicy(mode: .silentAllow, blocklist: annotatedNames ?? [])
        checks.expect(annotatedPolicy.verdict(forName: "note.example") == .allow,
                      "DNS must allow a name mentioned only in a semicolon comment")
        checks.expect(annotatedPolicy.verdict(forName: "ipv6.example") == .deny,
                      "DNS must block the alias immediately before a semicolon")
        checks.expect(BlocklistManager.parse(annotatedHosts, maxEntries: 3) != nil,
                      "semicolon comments must not count against the entry limit")

        // Plain-domain lines: one name, comments and a root dot dropped (#830).
        let plainList = "Tracker.example.\n"
                  + "ads.example # note\n"
                  + "semi.example ; other.example\n"
                  + "attached.example#tail.example\n"
                  + "two.example second.example\n"
                  + "||adblock.example^\n"
                  + "localhost.\n"
        let plainNames: Set<String> = ["tracker.example", "ads.example", "semi.example",
                                       "attached.example", "two.example", "adblock.example"]
        let parsedPlain = BlocklistManager.parse(plainList, maxEntries: plainNames.count)
        checks.expect(parsedPlain == plainNames,
                      "plain-domain lines must keep the first name without a root dot, got \(String(describing: parsedPlain))")
        let plainPolicy = DNSPolicy(mode: .silentAllow, blocklist: parsedPlain ?? [])
        for name in plainNames.sorted() {
            checks.expect(plainPolicy.verdict(forName: name) == .deny, "DNS must block plain-domain name \(name)")
        }
        for name in ["note", "other.example", "tail.example", "second.example", "localhost"] {
            checks.expect(plainPolicy.verdict(forName: name) == .allow, "DNS must not block \(name) from a plain-domain comment or extra word")
        }
        // Adblock element-hiding rules name the site they hide parts of;
        // they must never block that site.
        let cosmetic = "cosmetic.example##.ad\n"
                     + "cosmetic.example#@#.ad\n"
                     + "cosmetic.example#?#.ad:has(a)\n"
                     + "cosmetic.example#$#.ad { display: none }\n"
                     + "cosmetic.example#%#//scriptlet('x')\n"
                     + "a.example,b.example##.banner\n"
                     + "##.global-ad\n"
                     + "||csp.example^$csp=script-src 'self'\n"
                     + "||replace.example^$replace=/<div class=\"ad\">//\n"
        let cosmeticNames = BlocklistManager.parse(cosmetic, maxEntries: 10)
        checks.expect(cosmeticNames == [],
                      "Adblock element-hiding rules must not become names to block, got \(String(describing: cosmeticNames))")
        let spacedHash = BlocklistManager.parse("spaced.example ## note\nquestion.example #? maybe\n", maxEntries: 2)
        checks.expect(spacedHash == ["spaced.example", "question.example"],
                      "a spaced comment that starts like element hiding must keep the name, got \(String(describing: spacedHash))")
        checks.expect(BlocklistManager.parse("||Dotted.example.^\n", maxEntries: 1) == ["dotted.example"],
                      "an Adblock name with a root dot must match the wire spelling")
        // What the note in the Add Blocklist sheet promises (#857).
        let noted = "plain.example\n0.0.0.0 hosts.example\n||adblock.example^\n*.wildcard.example\n"
        let notedPolicy = DNSPolicy(mode: .silentAllow, blocklist: BlocklistManager.parse(noted, maxEntries: 10) ?? [])
        for name in ["plain.example", "hosts.example", "adblock.example"] {
            checks.expect(notedPolicy.verdict(forName: name) == .deny, "DNS must block \(name)")
            checks.expect(notedPolicy.verdict(forName: "sub." + name) == .deny, "DNS must block subdomains of \(name)")
        }
        checks.expect(notedPolicy.verdict(forName: "sub.wildcard.example") == .deny, "DNS must block what a wildcard line names")
        checks.expect(notedPolicy.verdict(forName: "wildcard.example") == .allow,
                      "a wildcard line must leave its own name reachable; if it does not now, change the sheet's note")
        // Wildcards and exceptions in every spelling a list uses (#866).
        let wild = "*.Example.org.\n0.0.0.0 *.hosts.example\n||*.adblock.example^\n*.both.example\nboth.example\n"
                 + "*\n*.\n||*^\nads*.example\n*ads.example\n||ads.*.example^\n*.ads.*\n*.*.example\n*.localhost\n"
                 + "@@||excepted.example^\n@@||excepted.example^|\n@@plain.example\n"
        let wildNames: Set<String> = ["*.example.org", "*.hosts.example", "*.adblock.example", "*.both.example", "both.example"]
        let parsedWild = BlocklistManager.parse(wild, maxEntries: wildNames.count)
        checks.expect(parsedWild == wildNames,
                      "only leading wildcards may count as entries, got \(String(describing: parsedWild))")
        let wildPolicy = DNSPolicy(mode: .silentAllow, blocklist: parsedWild ?? [])
        for name in ["ads.example.org", "a.b.example.org", "x.hosts.example", "x.adblock.example", "both.example", "x.both.example"] {
            checks.expect(wildPolicy.verdict(forName: name) == .deny, "DNS must block \(name)")
        }
        for name in ["example.org", "org", "badexample.org", "hosts.example", "adblock.example",
                     "excepted.example", "x.excepted.example", "plain.example", "ads1.example"] {
            checks.expect(wildPolicy.verdict(forName: name) == .allow, "DNS must not block \(name)")
        }
        checks.expect(wildPolicy.refusesAliasTarget("ads.example.org") && !wildPolicy.refusesAliasTarget("example.org"),
                      "a wildcard must judge a CNAME target like a lookup")
        // A wildcard whose options narrow it must not block everything below it.
        let narrowed = "||*.top^$denyallow=good.top\n||*.shop^$third-party\n||*.kept.example^$important\n||*.end.example^|\n||*.bare.example$denyallow=a.bare.example\n"
        checks.expect(BlocklistManager.parse(narrowed, maxEntries: 10) == ["*.kept.example", "*.end.example"],
                      "a wildcard with narrowing options must be skipped")
        checks.expect(BlocklistManager.parse("||*.off.example^\n||*.off.example^$badfilter\n||off.example^\n", maxEntries: 10) == ["off.example"],
                      "$badfilter must switch off a wildcard rule, and only that one")
        // Options without a "^" must not turn a plain name into an entry either.
        let bare = BlocklistManager.parse("||plain.example$third-party\n||site.example$removeparam=x\n", maxEntries: 10) ?? []
        checks.expect(!DNSPolicy.isBlocklisted("plain.example", in: bare) && !DNSPolicy.isBlocklisted("www.site.example", in: bare),
                      "a name with options and no caret must not block the site")
        // "Allow Anyway" on a wildcard entry opens it, and nothing else.
        let wildAllow = BlocklistDomain.allowAnywayRule(for: "*.example.org", listName: "Wild")
        checks.expect((try? RuleTransportBoundary.validate(rule: wildAllow)) != nil,
                      "the helper must accept the rule Allow Anyway writes for a wildcard")
        let wildAllowed = DNSPolicy(mode: .silentAllow, rules: [wildAllow], blocklist: parsedWild ?? [])
        checks.expect(wildAllowed.verdict(forName: "ads.example.org") == .allow, "Allow Anyway must open a wildcard entry")
        checks.expect(wildAllowed.verdict(forName: "x.hosts.example") == .deny, "Allow Anyway must leave other wildcards alone")
        // Adblock rules that cover less than the whole name block nothing;
        // options that change nothing for DNS keep the name (#872).
        let narrowing = ["denyallow=cdn.example", "third-party", "3p", "~third-party", "script,image", "popup",
                         "domain=a.example|b.example", "dnstype=AAAA", "dnstype=~A", "client=10.0.0.1",
                         "important,third-party", "all,domain=a.example", "badfilter,third-party", "unknown"]
        for option in narrowing {
            checks.expect(BlocklistManager.parse("||narrow.example^$\(option)\nkept.example\n", maxEntries: 10) == ["kept.example"],
                          "an Adblock rule with $\(option) must not block the whole name")
        }
        for path in ["^*/ads.js", "^path", "^*", "/ads.js", "^*/ads.js$important"] {
            checks.expect(BlocklistManager.parse("||narrow.example\(path)\n", maxEntries: 10) == [],
                          "an Adblock rule for \(path) must not block the whole name")
        }
        for tail in ["", "^", "|", "^|", "$all", "^$important", "^$IMPORTANT", "^|$important", "^$all", "^$doc", "^$document,important"] {
            checks.expect(BlocklistManager.parse("||Whole.example\(tail)\n", maxEntries: 10) == ["whole.example"],
                          "an Adblock rule ending in '\(tail)' must block the name")
        }
        // The same rules written without the `||` (#912): they block the name
        // they spell out, or nothing, and never count as a dead entry.
        for tail in ["^", "|", "^|", "$all", "^$important", "^$document,important", "^ # note"] {
            let bare = BlocklistManager.parse("Bare.example\(tail)\n", maxEntries: 10)
            checks.expect(bare == ["bare.example"],
                          "'Bare.example\(tail)' must block the name, got \(String(describing: bare))")
            let policy = DNSPolicy(mode: .silentAllow, blocklist: bare ?? [])
            checks.expect(policy.verdict(forName: "bare.example") == .deny && policy.verdict(forName: "sub.bare.example") == .deny,
                          "DNS must block bare.example and its subdomains for '\(tail)'")
            checks.expect(policy.verdict(forName: "example") == .allow && policy.verdict(forName: "notbare.example") == .allow,
                          "'Bare.example\(tail)' must block nothing outside bare.example")
        }
        for option in narrowing {
            for name in ["narrow.example", "*.narrow.example"] {
                checks.expect(BlocklistManager.parse("\(name)^$\(option)\nkept.example\n", maxEntries: 10) == ["kept.example"],
                              "\(name)^ with $\(option) must not block or count")
            }
        }
        // With a leading "*." they block the names below, never the name itself.
        for tail in ["", "^", "|", "^|", "$all", "^$important"] {
            let below = BlocklistManager.parse("*.Below.example\(tail)\n", maxEntries: 10)
            checks.expect(below == ["*.below.example"],
                          "'*.Below.example\(tail)' must keep its wildcard, got \(String(describing: below))")
            let policy = DNSPolicy(mode: .silentAllow, blocklist: below ?? [])
            checks.expect(policy.verdict(forName: "sub.below.example") == .deny && policy.verdict(forName: "below.example") == .allow,
                          "'*.Below.example\(tail)' must block the subdomains only")
        }
        checks.expect(BlocklistManager.parse("*.off.example^\n||*.off.example^\noff.example^\n*.off.example^$badfilter\n", maxEntries: 10)
                        == ["off.example"],
                      "$badfilter without the || must switch off the wildcard, and only that")
        for dead in ["*.192.0.2.1^", "*..example.org^", "*.example.org:8080^", "||ads*.example.org^", "*example.org^",
                     ".example.org^", ".example.org", "|example.org^", "|https://example.org^", "example.org^*/ads.js",
                     "example.org:8080^", "||example.org:8080^", "banner^", "com^", "example.org^$csp=script-src 'self'",
                     "example.org^$important other", "*.example.org^$badfilter", "0.0.0.0 ads*.example.org", "ads..example.org",
                     "192.0.2.1^", "||192.0.2.1^", "192.0.2.1"] {
            let parsed = BlocklistManager.parse(dead + "\nkept.example\n", maxEntries: 1)
            checks.expect(parsed == ["kept.example"],
                          "'\(dead)' must not block or count, got \(String(describing: parsed))")
        }
        checks.expect(BlocklistManager.parse("_dmarc.my-site.example\nm\u{FC}ller.example\nzip\n", maxEntries: 3)
                        == ["_dmarc.my-site.example", "m\u{FC}ller.example", "zip"],
                      "plain names must stay as they are")
        checks.expect(BlocklistManager.parse("off.example^\noff.example^$badfilter\n", maxEntries: 10) == [],
                      "$badfilter must also switch off a rule without the ||")
        // `$badfilter` switches off its own rule, wherever it stands.
        let switchedOff = "||early.example^$badfilter\n||early.example^\n||late.example^$important\n"
                        + "||late.example.^$important,badfilter\n||sub.late.example^\n||alone.example^$badfilter\n"
        checks.expect(BlocklistManager.parse(switchedOff, maxEntries: 10) == ["sub.late.example"],
                      "$badfilter must switch its rule off and block nothing itself")
        checks.expect(BlocklistManager.parse("ads.example.\nads.example\n", maxEntries: 1) == ["ads.example"],
                      "dotted and dotless plain-domain spellings must count as one entry")

        // 1. IPv4 membership and boundaries.
        let v4 = IPBlocklistSet(entries: ["203.0.113.0/24", "198.51.100.7", "8.8.4.0/30"])
        checks.expect(v4.acceptedEntryCount == 3, "three valid IPv4 entries should be accepted, got \(v4.acceptedEntryCount)")
        checks.expect(v4.contains("203.0.113.0"), "the first address of 203.0.113.0/24 must match")
        checks.expect(v4.contains("203.0.113.255"), "the last address of 203.0.113.0/24 must match")
        checks.expect(!v4.contains("203.0.112.255"), "the address below 203.0.113.0/24 must not match")
        checks.expect(!v4.contains("203.0.114.0"), "the address above 203.0.113.0/24 must not match")
        checks.expect(v4.contains("198.51.100.7"), "a bare IPv4 literal must match itself")
        checks.expect(!v4.contains("198.51.100.8"), "a bare IPv4 literal must not match its neighbour")
        checks.expect(v4.contains("8.8.4.0") && v4.contains("8.8.4.3"), "both ends of a /30 must match")
        checks.expect(!v4.contains("8.8.4.4"), "the address past a /30 must not match")
        checks.expect(!v4.contains("2001:db8::1"), "an IPv4 set must never answer for an IPv6 address")

        // 2. IPv6 membership and boundaries.
        let v6 = IPBlocklistSet(entries: ["2001:db8::/32", "2606:4700::1"])
        checks.expect(v6.acceptedEntryCount == 2, "two valid IPv6 entries should be accepted, got \(v6.acceptedEntryCount)")
        checks.expect(v6.contains("2001:db8::"), "the first address of 2001:db8::/32 must match")
        checks.expect(v6.contains("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), "the last address of 2001:db8::/32 must match")
        checks.expect(!v6.contains("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"), "the address below 2001:db8::/32 must not match")
        checks.expect(!v6.contains("2001:db9::"), "the address above 2001:db8::/32 must not match")
        checks.expect(v6.contains("2606:4700:0000::1"), "an IPv6 literal must match another spelling of the same address")
        checks.expect(!v6.contains("2606:4700::2"), "an IPv6 literal must not match its neighbour")
        checks.expect(!v6.contains("192.0.2.1"), "an IPv6 set must never answer for an IPv4 address")

        // 3. Prefix length bounds, the #37 and #41 rule.
        let overlong = IPBlocklistSet(entries: [
            "203.0.113.0/33",
            "203.0.113.0/64",
            "2001:db8::/129",
            "2001:db8::/255",
            "203.0.113.0/-1",
            "203.0.113.0/x",
            "203.0.113.0/"
        ])
        checks.expect(overlong.acceptedEntryCount == 0, "no over-long or non-numeric prefix may be accepted, got \(overlong.acceptedEntryCount)")
        checks.expect(overlong.rejectedEntryCount == 7, "every malformed prefix must be counted as rejected, got \(overlong.rejectedEntryCount)")
        checks.expect(overlong.isEmpty, "a set built only from malformed prefixes must be empty")
        checks.expect(!overlong.contains("203.0.113.5"), "a rejected /33 must not match its own network")
        checks.expect(!overlong.contains("1.2.3.4"), "a rejected prefix must never widen into a match-everything mask")
        checks.expect(!overlong.contains("2001:db8::1"), "a rejected /129 must not match its own network")

        let edge = IPBlocklistSet(entries: ["203.0.113.5/32", "2001:db8::5/128", "203.0.113.0/31"])
        checks.expect(edge.acceptedEntryCount == 3, "the maximum legal prefix lengths must still be accepted")
        checks.expect(edge.contains("203.0.113.5") && !edge.contains("203.0.113.6"), "a /32 must cover exactly one address")
        checks.expect(edge.contains("2001:db8::5") && !edge.contains("2001:db8::6"), "a /128 must cover exactly one address")
        checks.expect(edge.contains("203.0.113.0") && edge.contains("203.0.113.1"), "a /31 must cover exactly two addresses")

        // 4. A hostile feed. Everything protected is refused at load, and the
        //    bypasses outrank whatever survives.
        let hostileEntries = [
            "127.0.0.1", "127.0.0.0/8", "::1", "localhost",
            "0.0.0.0", "0.0.0.0/0", "::/0", "255.255.255.255",
            "10.0.0.0/8", "172.16.0.0/12", "192.168.1.0/24", "169.254.0.0/16",
            "224.0.0.0/4", "ff00::/8", "fe80::/10", "fc00::/7",
            // FireHOL Level 1 lists the shared range Tailscale uses (#424).
            "100.64.0.0/10", "100.90.0.0/16", "100.100.100.100", "198.18.0.0/15",
            "fd7a:115c:a1e0::/48",
            "9.9.9.9", "203.0.113.9", "2606:4700::1"
        ]
        let hostile = IPBlocklistSet(entries: hostileEntries)
        checks.expect(hostile.acceptedEntryCount == 3, "only the three non-protected entries may enter the set, got \(hostile.acceptedEntryCount)")
        for refused in ["127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "255.255.255.255",
                        "10.1.2.3", "172.16.9.9", "192.168.1.4", "169.254.1.1",
                        "224.0.0.251", "ff02::fb", "fe80::1", "fd00::1",
                        "100.90.249.60", "100.100.100.100", "100.127.255.254", "198.18.0.5", "198.19.255.1",
                        "fd7a:115c:a1e0::53"] {
            checks.expect(!hostile.contains(refused), "a feed must never be able to block \(refused)")
        }
        checks.expect(hostile.contains("203.0.113.9"), "an ordinary public address from the feed must match")
        let neighbours = IPBlocklistSet(entries: ["100.63.255.255", "100.128.0.1", "198.17.255.255", "198.20.0.1"])
        checks.expect(neighbours.acceptedEntryCount == 4,
                      "the addresses just outside the shared and benchmarking ranges must stay blockable, got \(neighbours.acceptedEntryCount)")
        checks.expect(hostile.contains("9.9.9.9"), "a public resolver address is in the set; the bypass, not the set, must protect it")

        let resolvers = ["9.9.9.9", "192.168.1.1", "2606:4700:4700::1111"]
        let policy = IPBlocklistPolicy(
            enforcementEnabled: true,
            blocked: hostile,
            resolverAddresses: resolvers,
            feeds: [IPBlocklistFeed(name: "harness", url: "https://example.invalid/feed", enabled: true, entryCount: 3)]
        )
        checks.expect(policy.verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) == .blocked,
                      "an enforced feed entry must block")
        checks.expect(policy.verdict(remoteIP: "2606:4700::1", remotePort: 443, isOwnTraffic: false) == .blocked,
                      "an enforced IPv6 feed entry must block")
        checks.expect(policy.verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: true) == .exemptOwnTraffic,
                      "FreeFirewall's own traffic must never be blocked by a feed")
        checks.expect(policy.verdict(remoteIP: "127.0.0.1", remotePort: 443, isOwnTraffic: false) == .exemptLoopback,
                      "loopback must never be blocked by a feed")
        checks.expect(policy.verdict(remoteIP: "::1", remotePort: 443, isOwnTraffic: false) == .exemptLoopback,
                      "IPv6 loopback must never be blocked by a feed")
        checks.expect(policy.verdict(remoteIP: "0:0:0:0:0:0:0:1", remotePort: 443, isOwnTraffic: false) == .exemptLoopback,
                      "expanded IPv6 loopback must never be blocked by a feed")
        // An IPv4-mapped loopback address is loopback in every spelling, and
        // only 127.0.0.0/8 maps to it (#636).
        for mapped in ["::ffff:127.0.0.1", "::ffff:127.255.255.254", "::ffff:7f00:1", "0:0:0:0:0:ffff:127.0.0.1",
                       "::FFFF:127.1.2.3", "::ffff:127.0.0.1%lo0"] {
            checks.expect(IPBlocklistPolicy.isLoopback(mapped), "\(mapped) must be loopback")
            checks.expect(policy.verdict(remoteIP: mapped, remotePort: 443, isOwnTraffic: false) == .exemptLoopback,
                          "\(mapped) must never be blocked by a feed")
        }
        for notLoopback in ["::ffff:128.0.0.1", "::ffff:126.255.255.255", "::ffff:203.0.113.9", "::127.0.0.1",
                            "::2", "::ffff:0:127.0.0.1", "1::ffff:127.0.0.1", "localhost.example", "127.0.0.1.example"] {
            checks.expect(!IPBlocklistPolicy.isLoopback(notLoopback), "\(notLoopback) must not be loopback")
        }
        checks.expect(IPBlocklistPolicy.isLoopback("localhost"), "localhost must stay loopback")
        for dnsOrDHCPPort in [53, 67, 68, 546, 547] {
            checks.expect(policy.verdict(remoteIP: "203.0.113.9", remotePort: dnsOrDHCPPort, isOwnTraffic: false) == .exemptInfrastructurePort,
                          "port \(dnsOrDHCPPort) carries DNS or DHCP and must never be blocked by a feed")
        }
        checks.expect(policy.verdict(remoteIP: "9.9.9.9", remotePort: 443, isOwnTraffic: false) == .exemptResolver,
                      "a configured resolver must never be blocked by a feed, on any port")
        checks.expect(policy.verdict(remoteIP: "2606:4700:4700::1111", remotePort: 443, isOwnTraffic: false) == .exemptResolver,
                      "a configured IPv6 resolver must never be blocked by a feed")
        checks.expect(policy.verdict(remoteIP: "198.51.100.1", remotePort: 443, isOwnTraffic: false) == .allowed,
                      "an address no feed lists must be allowed")
        if let parsed = IPBlocklistAddress.parse("203.0.113.9") {
            checks.expect(policy.verdict(address: parsed, remotePort: 443, isOwnTraffic: false) == .blocked,
                          "the pre-parsed verdict path must block without reparsing")
        } else {
            checks.expect(false, "the test address must be parseable for the allocation-free verdict path")
        }

        // 5. Honest state. Enforcement off means blocking nothing.
        let observing = policy.withEnforcement(false)
        checks.expect(observing.verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) == .notEnforced,
                      "with enforcement off a listed address must not be reported as blocked")
        checks.expect(observing.status.blockingEntryCount == 0,
                      "with enforcement off the blocking count must be zero, got \(observing.status.blockingEntryCount)")
        checks.expect(observing.status.loadedEntryCount == 3,
                      "with enforcement off the loaded count must still be honest, got \(observing.status.loadedEntryCount)")
        checks.expect(observing.status.summary.contains("blocking nothing"),
                      "the disabled summary must say the list is blocking nothing, got '\(observing.status.summary)'")
        checks.expect(policy.status.blockingEntryCount == 3,
                      "with enforcement on the blocking count must equal the loaded count")

        // 6. The pf anchor. The bypasses are rendered ahead of the block, and
        //    nothing protected is ever emitted.
        let pf = PFManager()
        let anchor = pf.renderAnchor(rules: [], ipBlocklist: hostile, resolverAddresses: resolvers)
        checkPFSyntax("feed", anchor, checks)
        checks.expect(anchor.contains("set skip on lo0"), "the anchor must keep skipping loopback")
        checks.expect(anchor.contains("table <freesnitch_ipblock> persist {"), "the anchor must render the feed as one pf table")
        checks.expect(anchor.contains("block out quick proto { tcp udp } to <freesnitch_ipblock>"),
                      "the anchor must block traffic to the feed table")
        checks.expect(anchor.contains("pass out quick proto { tcp udp } to any port 53"), "the anchor must pass DNS ahead of the feed")
        checks.expect(anchor.contains("pass out quick proto { tcp udp } to any port { 67 68 }"), "the anchor must pass DHCP ahead of the feed")
        checks.expect(anchor.contains("pass out quick to 9.9.9.9"), "the anchor must pass the configured resolver ahead of the feed")
        checks.expect(anchor.contains("203.0.113.9"), "the anchor table must carry the feed entry")
        for refused in ["127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "224.0.0.4", "255.255.255.255", "fe80::/10"] {
            checks.expect(!anchor.contains(refused), "the anchor must never carry \(refused)")
        }
        let passIndex = anchor.range(of: "pass out quick proto { tcp udp } to any port 53")?.lowerBound
        let blockIndex = anchor.range(of: "block out quick proto { tcp udp } to <freesnitch_ipblock>")?.lowerBound
        checks.expect(passIndex != nil && blockIndex != nil && passIndex! < blockIndex!,
                      "the DNS and DHCP passes must precede the feed block, since they and the feed block are quick")
        let plain = pf.renderAnchor(rules: [])
        checkPFSyntax("plain", plain, checks)
        checks.expect(!plain.contains("freesnitch_ipblock"),
                      "an anchor with no feed loaded must not mention the feed table at all")

        // Deny rules that name an app never reach pf, which cannot tell
        // processes apart (issue #155). Allow rules still do, so a feed can
        // never block what the user allowed for an app. Which rules name an
        // app is decided exactly as the matcher decides it.
        let appScoped = pf.renderAnchor(rules: [
            Rule(processBundleId: "com.hnc.Discord", remoteIP: "162.159.128.233", action: .deny, scope: .ip),
            Rule(processPath: "/Applications/Firefox.app/", remotePort: 443, action: .deny, scope: .port),
            Rule(processPath: "/usr/bin/curl", remoteIP: "198.51.100.21", action: .allow, scope: .ip),
            Rule(processName: "Discord", remoteIP: "198.51.100.20", action: .deny, scope: .ip),
            Rule(processBundleId: "  ", remoteIP: "198.51.100.30", action: .deny, scope: .ip),
            Rule(processBundleId: "", processPath: "", remoteIP: "198.51.100.31", action: .deny, scope: .ip),
            Rule(remotePort: 8443, action: .deny, scope: .port)
        ], ipBlocklist: hostile, resolverAddresses: resolvers)
        checkPFSyntax("app-scoped", appScoped, checks)
        for leaked in ["162.159.128.233", "port 443", "198.51.100.30"] {
            checks.expect(!appScoped.contains(leaked),
                          "a deny rule that names an app must not be written to pf, but the anchor carries \(leaked)")
        }
        checks.expect(appScoped.contains("pass out proto { tcp udp } to 198.51.100.21 tag freesnitch_app_allow\n"),
                      "an app's allow rule must still reach pf, so the feed cannot block what the user allowed")
        checks.expect(blocks(appScoped, "to 198.51.100.20"),
                      "a name alone identifies no app for the matcher, so pf must treat the rule as every app's too")
        checks.expect(blocks(appScoped, "to 198.51.100.31"),
                      "empty app fields are no app, as in the matcher")
        checks.expect(blocks(appScoped, "to any port 8443"),
                      "a rule with no app must still be written to pf")
        let allowIndex = appScoped.range(of: "to 198.51.100.21")?.lowerBound
        let feedIndex = appScoped.range(of: "to <freesnitch_ipblock>")?.lowerBound
        checks.expect(allowIndex != nil && feedIndex != nil && allowIndex! < feedIndex!,
                      "the user's allow must come before the feed's block")

        // A rule that names a hostname and an address matches only when both
        // fit, but pf sees only the address (issue #302). A deny written as
        // the address would block every name on it, so it stays out of pf and
        // the refusal is reported. An allow still goes out as the address,
        // without quick like an app's allow (#183), so the feed cannot block
        // what the user allowed.
        var hostAndAddressRefusals: [String] = []
        let hostAndAddress = pf.renderAnchor(rules: [
            Rule(remoteHost: "tracker.example.com", remoteIP: "198.51.100.40", action: .deny, scope: .ip),
            Rule(remoteHost: "*.example.net", remoteIP: "198.51.100.0/24", remotePort: 443, action: .deny, scope: .ip),
            Rule(remoteHost: "api.example.org", remoteIP: "198.51.100.41", action: .allow, scope: .ip),
            Rule(remoteIP: "198.51.100.42", action: .deny, scope: .ip)
        ], ipBlocklist: hostile, resolverAddresses: resolvers) { _, reason in
            hostAndAddressRefusals.append(reason)
        }
        for leaked in ["198.51.100.40", "198.51.100.0/24"] {
            checks.expect(!hostAndAddress.contains(leaked),
                          "a deny that names a hostname and an address must not reach pf as the address alone, but the anchor carries \(leaked)")
        }
        checks.expect(hostAndAddressRefusals.count == 2
                      && hostAndAddressRefusals.allSatisfy { $0.contains("names hostname") },
                      "both skipped hostname-and-address denies must be reported, got \(hostAndAddressRefusals)")
        checks.expect(hostAndAddress.contains("pass out proto { tcp udp } to 198.51.100.41 tag"),
                      "an allow that names a hostname and an address must still reach pf as the address")
        checks.expect(blocks(hostAndAddress, "to 198.51.100.42"),
                      "a deny with an address and no hostname must still be written to pf")
        let hostAllowIndex = hostAndAddress.range(of: "to 198.51.100.41")?.lowerBound
        let hostFeedIndex = hostAndAddress.range(of: "to <freesnitch_ipblock>")?.lowerBound
        checks.expect(hostAllowIndex != nil && hostFeedIndex != nil && hostAllowIndex! < hostFeedIndex!,
                      "the hostname-and-address allow must come before the feed's block")

        // pf stops at the first quick line that matches, so the lines must
        // come in the matcher's order. A lower-priority deny must never
        // override a higher-priority allow (issue #181), and equal priorities
        // keep the order the snapshot delivered them in, as in the matcher.
        func position(_ needle: String, in text: String) -> String.Index? {
            text.range(of: needle)?.lowerBound
        }
        let wideDeny = Rule(remoteIP: "203.0.113.0/24", action: .deny, scope: .ip, priority: 50)
        let firefoxAllow = Rule(processPath: "/Applications/Firefox.app/", remoteIP: "203.0.113.7",
                                action: .allow, scope: .ip, priority: 100)
        let everyAppAllow = Rule(remoteIP: "203.0.113.8", action: .allow, scope: .ip, priority: 100)
        let ranked = pf.renderAnchor(rules: [wideDeny, firefoxAllow, everyAppAllow])
        checkPFSyntax("ranked", ranked, checks)
        let wideIndex = position("block out quick proto { tcp udp } to 203.0.113.0/24", in: ranked)
        let everyAppPass = position("pass out quick proto { tcp udp } to 203.0.113.8", in: ranked)
        checks.expect(everyAppPass != nil && wideIndex != nil && everyAppPass! < wideIndex!,
                      "a higher-priority allow for every app must come before a lower-priority deny that covers it")
        // An app's allow has no quick (#313, #328): pf would apply it to every
        // app, so a later block still wins. The order must not turn it into a
        // quick pass that beats the deny for every app.
        checks.expect(!ranked.contains("pass out quick proto { tcp udp } to 203.0.113.7"),
                      "an app's allow must stay without quick, whatever its priority")
        checks.expect(ranked.contains("pass out proto { tcp udp } to 203.0.113.7 tag"),
                      "an app's allow is still written, tagged for the address feed")
        // An allow with both a hostname and an address reaches pf as the
        // address alone, wider than the matcher, which needs both. Hoisted
        // as a quick pass it would let other names on that address past a
        // lower-priority deny, so it is written like an app's allow.
        let namedAllow = Rule(remoteHost: "allowed.example", remoteIP: "203.0.113.9",
                              action: .allow, scope: .ip, priority: 100)
        let namedRanked = pf.renderAnchor(rules: [wideDeny, namedAllow])
        checkPFSyntax("named-ranked", namedRanked, checks)
        checks.expect(!namedRanked.contains("pass out quick proto { tcp udp } to 203.0.113.9"),
                      "an allow with a hostname and an address must not become a quick pass ahead of the deny")
        checks.expect(namedRanked.contains("pass out proto { tcp udp } to 203.0.113.9 tag"),
                      "an allow with a hostname and an address is still written, tagged for the address feed")
        var outranked = wideDeny
        outranked.priority = 200
        let denyFirst = pf.renderAnchor(rules: [everyAppAllow, outranked])
        checkPFSyntax("deny-first", denyFirst, checks)
        let outrankedIndex = position("block out quick proto { tcp udp } to 203.0.113.0/24", in: denyFirst)
        let lowerAllowIndex = position("pass out quick proto { tcp udp } to 203.0.113.8", in: denyFirst)
        checks.expect(outrankedIndex != nil && lowerAllowIndex != nil && outrankedIndex! < lowerAllowIndex!,
                      "a higher-priority deny must still come before a lower-priority allow")
        let tiedDeny = Rule(remoteIP: "198.51.100.0/24", action: .deny, scope: .ip)
        let tiedAllow = Rule(remoteIP: "198.51.100.4", action: .allow, scope: .ip)
        let tieProbe = Connection(pid: 501, processName: "curl", processPath: "/usr/bin/curl", remoteHost: "198.51.100.4",
                                  remoteIP: "198.51.100.4", remotePort: 443, direction: .outgoing)
        for order in [[tiedDeny, tiedAllow], [tiedAllow, tiedDeny]] {
            let tied = pf.renderAnchor(rules: order)
            let blockAt = position("block out quick proto { tcp udp } to 198.51.100.0/24", in: tied)
            let passAt = position("pass out quick proto { tcp udp } to 198.51.100.4", in: tied)
            let pfFirst: RuleAction? = (blockAt != nil && passAt != nil) ? (blockAt! < passAt! ? .deny : .allow) : nil
            let matcherSays = RuleMatcher().decision(for: tieProbe, rules: order, defaultMode: .alert)
            checks.expect(pfFirst == matcherSays,
                          "with equal priorities pf must pick what the matcher picks, got pf \(String(describing: pfFirst)) and matcher \(matcherSays)")
        }
        // Ask rules stay out of pf. The address feeds live only in pf, after
        // the user's rules, so an ask written as a pass would turn the feeds
        // off for its whole address or port, for every app (issue #181).
        // A disabled allow stays out too, and the deny is still written.
        let askAndDisabled = pf.renderAnchor(rules: [
            Rule(remoteIP: "198.51.100.9", action: .allow, scope: .ip, priority: 900, enabled: false),
            Rule(remoteIP: "198.51.100.9", action: .ask, scope: .ip, priority: 800),
            Rule(remotePort: 8444, action: .ask, scope: .port),
            Rule(remoteIP: "198.51.100.9", action: .deny, scope: .ip)
        ])
        checks.expect(!askAndDisabled.contains("pass out quick proto { tcp udp } to 198.51.100.9"),
                      "neither an ask rule nor a disabled allow may pass 198.51.100.9 in pf")
        checks.expect(!askAndDisabled.contains("8444"),
                      "a port-only ask rule must not reach pf, where it would pass the whole port past the feeds")
        checks.expect(askAndDisabled.contains("block out quick proto { tcp udp } to 198.51.100.9"),
                      "the deny behind the ask rule is still written")
        let feedSet = IPBlocklistSet(entries: ["198.51.100.0/24"])
        let askedFeed = pf.renderAnchor(rules: [Rule(remotePort: 443, action: .ask, scope: .port)], ipBlocklist: feedSet)
        checks.expect(!askedFeed.contains("port 443") && askedFeed.contains("<freesnitch_ipblock>"),
                      "an ask rule on a port must leave the address feed blocking that port")

        // An address typed into the hostname field (no remoteIP) is written
        // to pf as that address, so the matcher must apply it to every flow
        // to that address, including one macOS reports under a name. Then pf
        // and the Network Extension agree on what the rule covers (#307).
        let addressInHost = [
            Rule(remoteHost: "203.0.113.70", action: .deny, scope: .domain),
            Rule(remoteHost: "198.51.100.0/24", remotePort: 8443, action: .deny, scope: .domain),
            Rule(remoteHost: "2001:db8::70", action: .deny, scope: .domain),
            Rule(remoteHost: "203.0.113.71", action: .allow, scope: .domain),
            Rule(remoteHost: "tracker.example.com", action: .deny, scope: .domain)
        ]
        let addressInHostAnchor = pf.renderAnchor(rules: addressInHost)
        checks.expect(addressInHostAnchor.contains("block out quick proto { tcp udp } to 203.0.113.70"),
                      "an address in the hostname field of a deny is written to pf as that address")
        checks.expect(addressInHostAnchor.contains("block out quick proto { tcp udp } to 198.51.100.0/24 port 8443"),
                      "a range in the hostname field of a deny is written to pf as that range")
        checks.expect(addressInHostAnchor.contains("pass out quick proto { tcp udp } to 203.0.113.71"),
                      "an address in the hostname field of an allow is written to pf as that address")
        checks.expect(!addressInHostAnchor.contains("tracker.example.com"),
                      "a real hostname must still stay out of pf")
        let matcher = RuleMatcher()
        let preparedAddressInHost = PreparedRuleSet(rules: addressInHost)
        func verdict(host: String, ip: String, port: Int = 443) -> (RuleAction, RuleAction) {
            let flow = Connection(pid: 1, processName: "curl", processPath: "/usr/bin/curl",
                                  remoteHost: host, remoteIP: ip, remotePort: port)
            return (matcher.decision(for: flow, prepared: preparedAddressInHost, defaultMode: .silentAllow),
                    matcher.decision(for: flow, rules: addressInHost, defaultMode: .silentAllow))
        }
        func expectVerdict(_ expected: RuleAction, host: String, ip: String, port: Int = 443, _ why: String) {
            let (prepared, unprepared) = verdict(host: host, ip: ip, port: port)
            checks.expect(prepared == expected && unprepared == expected,
                          "\(why): expected \(expected), prepared \(prepared), unprepared \(unprepared)")
            let flow = Connection(pid: 1, processName: "curl", processPath: "/usr/bin/curl",
                                  remoteHost: host, remoteIP: ip, remotePort: port)
            let single = addressInHost.first { matcher.matches(rule: $0, connection: flow) }?.action ?? .allow
            checks.expect(single == expected,
                          "\(why): matches(rule:connection:) gave \(single)")
        }
        expectVerdict(.deny, host: "cdn.example.com", ip: "203.0.113.70",
                      "a flow to the address that arrives under a name must match the deny, as pf blocks it")
        expectVerdict(.deny, host: "203.0.113.70", ip: "203.0.113.70",
                      "a flow to the address with no name must still match the deny")
        expectVerdict(.deny, host: "api.example.net", ip: "198.51.100.9", port: 8443,
                      "a named flow inside the range on the rule's port must match the deny")
        expectVerdict(.allow, host: "api.example.net", ip: "198.51.100.9", port: 443,
                      "a flow inside the range on another port must not match the deny")
        expectVerdict(.deny, host: "v6.example.com", ip: "2001:0db8:0000:0000:0000:0000:0000:0070",
                      "an IPv6 address in the hostname field must match the flow's address in any spelling")
        expectVerdict(.allow, host: "cdn.example.com", ip: "203.0.113.72",
                      "a named flow to another address must not match the address deny")
        expectVerdict(.deny, host: "tracker.example.com", ip: "203.0.113.99",
                      "a hostname rule must still match by name")
        expectVerdict(.allow, host: "other.example.com", ip: "203.0.113.99",
                      "a hostname rule must not match by address")
        let allowFirst = [
            Rule(remoteHost: "203.0.113.71", action: .allow, scope: .domain, priority: 200),
            Rule(remoteIP: "203.0.113.0/24", action: .deny, scope: .ip)
        ]
        let namedToAllowed = Connection(pid: 1, processName: "curl", processPath: "/usr/bin/curl",
                                        remoteHost: "cdn.example.com", remoteIP: "203.0.113.71", remotePort: 443)
        checks.expect(matcher.decision(for: namedToAllowed, rules: allowFirst, defaultMode: .silentDeny) == .allow,
                      "an address in the hostname field of an allow must match a named flow, as pf passes it")
        checks.expect(Rule(remoteHost: "203.0.113.70", remoteIP: "203.0.113.80", action: .deny).addressInHostField == nil,
                      "a rule with its own address keeps the hostname field as a name")

        // A user's deny can never take DHCP or DHCPv6 away, whatever the
        // direction (issue #186). The refusal is reported, not silent.
        var refusedPorts: [String] = []
        let infrastructure = pf.renderAnchor(rules: [
            Rule(remotePort: 67, action: .deny, scope: .port),
            Rule(remotePort: 68, direction: .incoming, action: .deny, scope: .port),
            Rule(remotePort: 546, action: .deny, scope: .port),
            Rule(remotePort: 546, direction: .incoming, action: .deny, scope: .port),
            Rule(remoteIP: "203.0.113.40", remotePort: 547, direction: .outgoing, action: .deny, scope: .ip),
            Rule(remotePort: 547, action: .allow, scope: .port),
            Rule(remotePort: 548, action: .deny, scope: .port),
            Rule(remotePort: 549, direction: .incoming, action: .deny, scope: .port),
            Rule(remotePort: 550, direction: .any, action: .allow, scope: .port)
        ]) { _, reason in refusedPorts.append(reason) }
        checkPFSyntax("infrastructure", infrastructure, checks)
        let blockLines = infrastructure.split(separator: "\n").filter { $0.hasPrefix("block") }
        for port in [67, 68, 546] {
            checks.expect(!blockLines.contains { $0.split(separator: " ").map(String.init).contains("\(port)") },
                          "a deny on port \(port) must never be written to pf")
        }
        checks.expect(!infrastructure.contains("203.0.113.40"),
                      "a deny on port 547 must never be written to pf, even with an address")
        checks.expect(infrastructure.contains("pass out quick proto { tcp udp } to any port 547"),
                      "an allow on a DHCPv6 port must still be written, since a pass can only block less")
        checks.expect(blocks(infrastructure, "to any port 548"),
                      "a deny on an ordinary port next to DHCPv6 must still be written")
        // A rule with only a port matches any host (issue #298).
        checks.expect(infrastructure.contains("pass out quick proto { tcp udp } to any port 550\n")
                        && !infrastructure.contains("from any port 550"),
                      "a port-only allow in both directions must be written as its outgoing half only")
        checks.expect(refusedPorts.contains { $0.contains("incoming half of an allow with only a port") },
                      "a port-only allow in both directions must report that its incoming half stays out of pf, got \(refusedPorts)")
        // An incoming deny names the remote side, so pf gets `from`, never
        // `in ... to`, which would be this Mac's own port. Its TCP half only
        // stops new connections, and its UDP half is left to the extension,
        // since pf cannot tell a new incoming datagram from a reply.
        checks.expect(infrastructure.contains("block in quick proto tcp from any port 549 flags S/SA\n"),
                      "an incoming port-only deny must be written as from any port, SYN only")
        checks.expect(!infrastructure.contains("udp from any port 549") && !infrastructure.contains("to any port 549"),
                      "an incoming-only deny must not block UDP replies or this Mac's own port")
        checks.expect(!blockLines.contains { $0.hasPrefix("block quick") || ($0.hasPrefix("block in") && $0.contains(" to ")) },
                      "a deny must never be written as a block on this Mac's own address or port")
        checks.expect(refusedPorts.filter { $0.contains("could disable DHCP") && !$0.contains("DHCPv6") }.count == 2,
                      "every DHCP refusal must be reported with a reason, got \(refusedPorts)")
        let bothWays = pf.renderAnchor(rules: [
            Rule(remoteIP: "203.0.113.41", remotePort: 8080, direction: .any, action: .deny, scope: .ip),
            Rule(remotePort: 8081, direction: .any, action: .deny, scope: .port)
        ])
        checkPFSyntax("both-ways", bothWays, checks)
        checks.expect(blocks(bothWays, "to 203.0.113.41 port 8080")
                        && blocks(bothWays, "to any port 8081"),
                      "a deny in both directions must block going out")
        // Both ways means new incoming connections from the remote side too,
        // blocked by their own line rather than only by dropped replies.
        for remote in ["from 203.0.113.41 port 8080", "from any port 8081"] {
            checks.expect(bothWays.contains("block in quick proto tcp \(remote) flags S/SA\n")
                            && bothWays.contains("block in quick proto udp \(remote)\n"),
                          "a deny in both directions must block coming in from the remote side: \(remote)")
        }
        // A block keeps no state in pf, so an incoming TCP line without
        // `flags S/SA` would drop the replies to this Mac's own connections.
        for anchorText in [appScoped, infrastructure, bothWays] {
            for line in anchorText.split(separator: "\n") where line.hasPrefix("block in") {
                checks.expect(line.hasPrefix("block in quick proto tcp from ") && line.hasSuffix(" flags S/SA")
                                || line.hasPrefix("block in quick proto udp from "),
                              "an incoming deny must only block new TCP connections from the remote side, got '\(line)'")
            }
        }
        checks.expect(!infrastructure.contains("block in quick proto udp"),
                      "only a deny in both directions may block incoming UDP, which pf cannot tell from a reply")
        checks.expect(refusedPorts.filter { $0.contains("could disable DHCPv6") }.count == 3,
                      "every DHCPv6 refusal must be reported with a reason, got \(refusedPorts)")

        // An allow names the remote peer, as the matcher and the Network
        // Extension read remoteIP and remotePort. For an incoming connection
        // that peer is where the packet comes from, so pf must get `from`;
        // `pass in ... to X port N` would name this Mac's own address and
        // port, letting anything in on that local port past the system's own
        // pf.conf (#301). The peer is also in a feed: the pass keeps state,
        // so this Mac's replies to it are not dropped by the feed's block.
        let peerFeed = IPBlocklistSet(entries: ["203.0.113.50"])
        var incomingRefusals: [String] = []
        let incomingAllows = pf.renderAnchor(rules: [
            Rule(remoteIP: "203.0.113.50", remotePort: 51000, direction: .incoming, action: .allow, scope: .ip),
            Rule(remotePort: 51001, direction: .incoming, action: .allow, scope: .port),
            Rule(remoteIP: "203.0.113.51", direction: .any, action: .allow, scope: .ip),
            Rule(remoteIP: "203.0.113.52", remotePort: 51002, direction: .outgoing, action: .allow, scope: .ip)
        ], ipBlocklist: peerFeed, resolverAddresses: resolvers) { _, reason in incomingRefusals.append(reason) }
        checkPFSyntax("incoming-allows", incomingAllows, checks)
        let passLines = incomingAllows.split(separator: "\n").map(String.init).filter { $0.hasPrefix("pass") }
        checks.expect(passLines.contains("pass in quick proto { tcp udp } from 203.0.113.50 port 51000"),
                      "an incoming allow with an address and port must be written as from the remote peer")
        // `pass in ... from any port N` would let anyone using source port N
        // reach every local port, so a port-only incoming allow stays with
        // the extension, and says so.
        checks.expect(!incomingAllows.contains("51001"),
                      "a port-only incoming allow must never be written to pf")
        checks.expect(incomingRefusals.contains { $0.contains("incoming allow with only a port") },
                      "a port-only incoming allow left out of pf must be reported with a reason, got \(incomingRefusals)")
        checks.expect(!passLines.contains { $0.hasPrefix("pass in") && $0.contains("from any") },
                      "an incoming pass must always name the peer's address")
        checks.expect(passLines.contains("pass out quick proto { tcp udp } to 203.0.113.51")
                        && passLines.contains("pass in quick proto { tcp udp } from 203.0.113.51"),
                      "an allow in both directions must be written as both halves")
        checks.expect(passLines.contains("pass out quick proto { tcp udp } to 203.0.113.52 port 51002")
                        && !incomingAllows.contains("from 203.0.113.52"),
                      "an outgoing allow must stay to the remote peer and nothing else")
        checks.expect(!passLines.contains { $0.hasPrefix("pass in") && $0.contains(" to ") },
                      "an incoming allow must never name this Mac's own side with to")
        checks.expect(!passLines.contains { $0.hasPrefix("pass quick") },
                      "an allow must always name its direction, so to and from mean the remote peer")

        // pf can't tell apps apart, so an app's incoming allow written with
        // quick would let that peer reach every app on any local port, past
        // later blocks in /etc/pf.conf (#313). It stays in pf only for the
        // feed: without quick any later block wins, and when nothing blocks
        // the peer, the state it keeps lets this Mac's replies past the feed.
        // An app's outgoing allow drops quick too (#328) and tags its packets
        // instead, so the feed's quick block lets them by; see the pf walk
        // below.
        let appAllows = pf.renderAnchor(rules: [
            Rule(processBundleId: "com.example.server", remoteIP: "203.0.113.60", remotePort: 51010,
                 direction: .incoming, action: .allow, scope: .ip),
            Rule(processPath: "/Applications/Example.app/Contents/MacOS/Example", remoteIP: "203.0.113.61",
                 direction: .any, action: .allow, scope: .ip),
            Rule(processBundleId: "", processPath: "", remoteIP: "203.0.113.62", direction: .incoming, action: .allow, scope: .ip)
        ], ipBlocklist: IPBlocklistSet(entries: ["203.0.113.60", "203.0.113.61"]), resolverAddresses: resolvers)
        checkPFSyntax("app-incoming-allows", appAllows, checks)
        let appPasses = appAllows.split(separator: "\n").map(String.init).filter { $0.hasPrefix("pass") }
        checks.expect(appPasses.contains("pass in proto { tcp udp } from 203.0.113.60 port 51010")
                        && !appPasses.contains { $0.hasPrefix("pass in quick") && $0.contains("203.0.113.60") },
                      "an app's incoming allow must be written without quick, got \(appPasses)")
        checks.expect(appPasses.contains("pass in proto { tcp udp } from 203.0.113.61")
                        && !appPasses.contains { $0.hasPrefix("pass in quick") && $0.contains("203.0.113.61") }
                        && appPasses.contains("pass out proto { tcp udp } to 203.0.113.61 tag freesnitch_app_allow")
                        && !appPasses.contains { $0.contains("quick") && $0.contains("203.0.113.61") },
                      "an app's allow both ways must be written without quick on both halves, got \(appPasses)")
        checks.expect(appPasses.contains("pass in quick proto { tcp udp } from 203.0.113.62"),
                      "empty app fields are no app, so that incoming allow keeps quick, got \(appPasses)")
        checks.expect(appAllows.contains("block out quick proto { tcp udp } to <freesnitch_ipblock>"),
                      "the feed must still be in the anchor next to an app's incoming allow")

        // #328: what pf decides for an outgoing packet. The anchor is walked
        // the way pf walks it (last match wins, quick stops, a tag stays on
        // the packet even when a later rule decides), followed by a block in
        // /etc/pf.conf after the anchor.
        let outgoing = pf.renderAnchor(rules: [
            Rule(processBundleId: "com.example.client", remoteIP: "203.0.113.70", remotePort: 443,
                 direction: .outgoing, action: .allow, scope: .ip),
            Rule(remoteIP: "203.0.113.71", remotePort: 443, direction: .outgoing, action: .allow, scope: .ip)
        ], ipBlocklist: IPBlocklistSet(entries: ["203.0.113.0/24"]), resolverAddresses: resolvers)
        checkPFSyntax("app-outgoing-allows", outgoing, checks)
        checks.expect(outgoing.contains("pass out proto { tcp udp } to 203.0.113.70 port 443 tag freesnitch_app_allow\n"),
                      "an app's outgoing allow must be written without quick and tag its packets, got \(outgoing)")
        checks.expect(outgoing.contains("pass out quick proto { tcp udp } to 203.0.113.71 port 443\n"),
                      "an allow for every app keeps quick, as the user asked for every app")
        checks.expect(outgoing.contains("block out quick proto { tcp udp } to <freesnitch_ipblock> ! tagged freesnitch_app_allow\n"),
                      "the feed's block must let an app allow's tagged packets by")
        let laterBlock = "block out quick proto { tcp udp } to 203.0.113.70"
        checks.expect(pfDecidesOut(outgoing, to: "203.0.113.70", port: 443, feed: ["203.0.113.0/24"]) == "pass",
                      "the feed must not block what an app's allow lets out")
        checks.expect(pfDecidesOut(outgoing, to: "203.0.113.70", port: 443, feed: ["203.0.113.0/24"], after: [laterBlock]) == "block",
                      "a block after the anchor in /etc/pf.conf must still win over an app's outgoing allow")
        checks.expect(pfDecidesOut(outgoing, to: "203.0.113.70", port: 80, feed: ["203.0.113.0/24"]) == "block",
                      "the feed must still block the same address on a port the allow doesn't name")
        checks.expect(pfDecidesOut(outgoing, to: "203.0.113.72", port: 443, feed: ["203.0.113.0/24"]) == "block",
                      "the feed must still block every other address in it")
        checks.expect(pfDecidesOut(outgoing, to: "203.0.113.71", port: 443, feed: ["203.0.113.0/24"],
                                   after: ["block out quick proto { tcp udp } to 203.0.113.71"]) == "pass",
                      "an allow for every app keeps quick, so it still decides before /etc/pf.conf")

        // #935: a TCP connection that was open before the anchor was loaded
        // has no state, so an allow must also take its packets, or a
        // lower-priority deny cuts it. It may take nothing the allow doesn't
        // cover, and may not open a connection.
        let openFeed = ["198.51.100.0/24"]
        let openDeny = Rule(remoteIP: "203.0.113.0/24", direction: .any, action: .deny, scope: .ip, priority: 50)
        func openAllow(_ address: String, port: Int? = nil, app: String? = nil, host: String? = nil,
                       _ direction: RuleDirection) -> Rule {
            Rule(processBundleId: app, remoteHost: host, remoteIP: address, remotePort: port,
                 direction: direction, action: .allow, scope: .ip, priority: 100)
        }
        let openAnchor = pf.renderAnchor(rules: [
            openDeny,
            openAllow("203.0.113.7", .outgoing),
            openAllow("203.0.113.8", port: 443, .outgoing),
            openAllow("203.0.113.9", .any),
            openAllow("203.0.113.10", .incoming),
            openAllow("203.0.113.11", app: "com.example.client", .outgoing),
            openAllow("198.51.100.11", app: "com.example.client", .outgoing),
            openAllow("198.51.100.12", app: "com.example.server", .incoming),
            openAllow("198.51.100.13", host: "api.example.org", .outgoing)
        ], ipBlocklist: IPBlocklistSet(entries: openFeed), resolverAddresses: ["198.51.100.53"])
        checkPFSyntax("open-connections", openAnchor, checks)
        func openPacket(_ address: String, _ port: Int = 443, from localPort: Int = 50000, in anchor: String? = nil,
                        after: [String] = []) -> String? {
            pfDecidesOut(anchor ?? openAnchor, to: address, port: port, feed: openFeed, after: after,
                         open: true, localPort: localPort)
        }
        for (address, port, localPort, expected, why) in [
            ("203.0.113.7", 443, 50000, "pass", "an open connection to an allowed address must survive a lower-priority deny"),
            ("203.0.113.8", 443, 50000, "pass", "an allow with a port must keep an open connection to that port"),
            ("203.0.113.8", 80, 50000, "block", "an allow with a port must not keep an open connection to another port"),
            ("203.0.113.9", 443, 50000, "pass", "an allow both ways must keep an open connection"),
            ("203.0.113.6", 443, 50000, "block", "the deny must still cut an open connection to every other address"),
            ("203.0.113.10", 51000, 22, "pass", "an incoming allow must keep a connection the peer has open to a service here"),
            ("203.0.113.10", 443, 50000, "block", "an incoming allow must not keep this Mac's own connection to the peer"),
            ("203.0.113.11", 443, 50000, "block", "an app's allow must not beat an every-app deny for an open connection either"),
            ("198.51.100.11", 443, 50000, "pass", "an app's allow must keep an open connection past the feed"),
            ("198.51.100.12", 51000, 22, "pass", "an app's incoming allow must keep an open connection past the feed"),
            ("198.51.100.12", 443, 50000, "block", "an app's incoming allow must not let this Mac's own connection past the feed"),
            ("198.51.100.13", 443, 50000, "pass", "an allow with a hostname and an address must keep an open connection past the feed"),
            ("198.51.100.14", 443, 50000, "block", "the feed must still cut an open connection to every other address in it"),
            ("198.51.100.53", 443, 50000, "pass", "an open connection to the configured resolver must survive the feed"),
            ("198.51.100.14", 53, 50000, "pass", "an open DNS connection must survive the feed")
        ] {
            let got = openPacket(address, port, from: localPort)
            checks.expect(got == expected, "\(why), got \(got ?? "an unreadable line")")
        }
        checks.expect(openPacket("198.51.100.11", after: ["block out quick proto { tcp udp } to 198.51.100.11"]) == "block",
                      "a block after the anchor must still win over an app's allow for an open connection")
        checks.expect(pfDecidesOut(openAnchor, to: "203.0.113.10", port: 443, feed: openFeed, localPort: 22) == "block",
                      "an incoming allow must not let this Mac open a connection to the peer")
        var higherDeny = openDeny
        higherDeny.priority = 200
        let cutAnchor = pf.renderAnchor(rules: [openAllow("203.0.113.7", .any), higherDeny])
        checks.expect(openPacket("203.0.113.7", in: cutAnchor) == "block",
                      "a higher-priority deny must still cut an open connection")
        // The exact lines: every pass that skips state is for TCP without SYN,
        // going out. A state made midway would lack the window scale, and one
        // that took a SYN would open connections pf doesn't track.
        let openLines = openAnchor.split(separator: "\n").map(String.init).filter { !$0.hasPrefix("#") && ($0.contains("flags /S") || $0.contains("no state")) }
        checks.expect(openLines == [
            "pass out quick proto tcp to 203.0.113.7 flags /S no state",
            "pass out quick proto tcp to 203.0.113.8 port 443 flags /S no state",
            "pass out quick proto tcp to 203.0.113.9 flags /S no state",
            "pass out quick proto tcp from any port < 49152 to 203.0.113.10 flags /S no state",
            "pass out proto tcp to 203.0.113.11 flags /S no state tag freesnitch_app_allow",
            "pass out proto tcp to 198.51.100.11 flags /S no state tag freesnitch_app_allow",
            "pass out proto tcp from any port < 49152 to 198.51.100.12 flags /S no state tag freesnitch_app_allow",
            "pass out proto tcp to 198.51.100.13 flags /S no state tag freesnitch_app_allow",
            "pass out quick proto tcp to any port 53 flags /S no state",
            "pass out quick proto tcp to 198.51.100.53 flags /S no state"
        ], "the passes for open connections must be exactly these, got \(openLines)")

        // A temporary rule leaves pf when it expires, as it leaves the matcher,
        // and the next expiry is when the anchor must be rendered again
        // (issue #180).
        let clock = Date(timeIntervalSince1970: 1_800_000_000)
        let temporary = [
            Rule(remoteIP: "203.0.113.5", action: .deny, scope: .ip, temporary: true,
                 expiresAt: clock.addingTimeInterval(-1)),
            Rule(remoteIP: "203.0.113.6", action: .allow, scope: .ip, temporary: true,
                 expiresAt: clock.addingTimeInterval(-3600)),
            Rule(remoteIP: "203.0.113.7", action: .deny, scope: .ip, temporary: true,
                 expiresAt: clock.addingTimeInterval(3600)),
            Rule(remoteIP: "203.0.113.8", action: .deny, scope: .ip, temporary: true,
                 expiresAt: clock),
            Rule(remoteIP: "203.0.113.9", action: .deny, scope: .ip, enabled: false, temporary: true,
                 expiresAt: clock.addingTimeInterval(60)),
            Rule(remoteIP: "203.0.113.10", action: .deny, scope: .ip)
        ]
        let expiring = pf.renderAnchor(rules: temporary, now: clock)
        checkPFSyntax("expiring", expiring, checks)
        checks.expect(!expiring.contains("203.0.113.5"), "an expired temporary deny must leave the pf anchor")
        checks.expect(!expiring.contains("203.0.113.6"), "an expired temporary allow must leave the pf anchor")
        checks.expect(blocks(expiring, "to 203.0.113.7"),
                      "a temporary deny that has not expired must stay in the anchor")
        checks.expect(expiring.contains("to 203.0.113.8"),
                      "a rule still applies at the instant it expires, as in the matcher")
        checks.expect(expiring.contains("to 203.0.113.10"), "a rule without an expiry must stay in the anchor")
        checks.expect(PFManager.nextExpiry(of: temporary, after: clock) == clock,
                      "the next render must come at the earliest expiry the anchor still carries")
        checks.expect(PFManager.nextExpiry(of: temporary, after: clock.addingTimeInterval(1)) == clock.addingTimeInterval(3600),
                      "after one rule runs out, the next render must come at the following expiry")
        checks.expect(PFManager.nextExpiry(of: temporary, after: clock.addingTimeInterval(7200)) == nil,
                      "with every temporary rule expired no render may be scheduled")
        checks.expect(PFManager.nextExpiry(of: [temporary[4], temporary[5]], after: clock) == nil,
                      "a disabled or permanent rule must never schedule a render")
        let appOnlyTemporary = Rule(processBundleId: "com.hnc.Discord", remoteIP: "203.0.113.11", action: .deny,
                                    scope: .ip, temporary: true, expiresAt: clock.addingTimeInterval(60))
        checks.expect(PFManager.nextExpiry(of: [appOnlyTemporary, temporary[2]], after: clock) == clock.addingTimeInterval(3600),
                      "a temporary rule pf never carries, such as an app's deny, must not schedule a render")

        // 7. Feed handling: unreachable, malformed, then usable. All fail open.
        let storePath = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("freesnitch-ipbl-\(UUID().uuidString).sqlite")
        guard let store = try? RuleStore(path: storePath) else {
            FileHandle.standardError.write(Data("ip blocklist harness: FAIL: could not open a temporary RuleStore\n".utf8))
            exit(1)
        }
        defer { try? FileManager.default.removeItem(atPath: storePath) }

        let manager = BlocklistManager(store: store)
        let feedID = IPBlocklistCatalog.defaults[0].id.uuidString
        checks.expect(IPBlocklistCatalog.defaults.allSatisfy { !$0.enabled },
                      "every catalog address feed must ship disabled")
        checks.expect(manager.setIPFeedEnabled(idString: feedID, enabled: true),
                      "enabling a known address feed must succeed")
        checks.expect(!manager.setIPFeedEnabled(idString: UUID().uuidString, enabled: true),
                      "enabling an unknown address feed must report failure rather than do nothing quietly")

        var updates = 0
        manager.onIPBlocklistUpdate = { _, _ in updates += 1 }

        manager.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        await manager.refreshIPBlocklists()
        checks.expect(manager.currentIPBlocklist().isEmpty, "an unreachable feed must leave the set empty")
        checks.expect(manager.ipBlocklistPolicy(enforcementEnabled: true)
                        .verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) == .allowed,
                      "an unreachable feed must fail open, not block")
        checks.expect(manager.ipFeeds().first(where: { $0.id.uuidString == feedID })?.lastError != nil,
                      "an unreachable feed must record why it is enforcing nothing")
        checks.expect(manager.domains.isEmpty, "an address feed must never reach the domain blocklist")

        manager.ipFeedFetcher = { _ in
            .body("<html><head><title>404</title></head><body>Not Found</body></html>\nnot-an-ip\n999.1.1.1/24\nexample.com\n203.0.113.0/33\n")
        }
        await manager.refreshIPBlocklists()
        checks.expect(manager.currentIPBlocklist().isEmpty, "a malformed feed body must produce no entries")
        checks.expect(manager.ipBlocklistPolicy(enforcementEnabled: true)
                        .verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) == .allowed,
                      "a malformed feed must fail open, not block")
        let malformedFeed = manager.ipFeeds().first(where: { $0.id.uuidString == feedID })
        checks.expect(malformedFeed?.entryCount == 0, "a malformed feed must report zero usable entries")
        checks.expect((malformedFeed?.rejectedCount ?? 0) > 0, "a malformed feed must report what it rejected")
        checks.expect(manager.domains.isEmpty, "a malformed address feed must never reach the domain blocklist")

        manager.ipFeedFetcher = { _ in
            .body("""
            # a comment
            ; another comment
            203.0.113.0/24 ; SBL0000
            9.9.9.9
            127.0.0.1
            192.168.1.0/24
            2001:db8::/32\r
            """)
        }
        await manager.refreshIPBlocklists()
        let loaded = manager.currentIPBlocklist()
        checks.expect(loaded.acceptedEntryCount == 3,
                      "a usable feed must accept exactly its non-protected entries, got \(loaded.acceptedEntryCount)")
        checks.expect(loaded.contains("203.0.113.7"), "a usable feed entry must match")
        checks.expect(loaded.contains("2001:db8::dead"), "a usable IPv6 feed entry must match")
        checks.expect(!loaded.contains("127.0.0.1") && !loaded.contains("192.168.1.4"),
                      "a usable feed must still not be able to block loopback or a local network")
        let live = manager.ipBlocklistPolicy(enforcementEnabled: true, resolverAddresses: ["9.9.9.9"])
        checks.expect(live.verdict(remoteIP: "203.0.113.7", remotePort: 443, isOwnTraffic: false) == .blocked,
                      "with enforcement on, a loaded feed entry must block")
        checks.expect(live.verdict(remoteIP: "9.9.9.9", remotePort: 443, isOwnTraffic: false) == .exemptResolver,
                      "the configured resolver must stay reachable even though the feed lists it")
        checks.expect(manager.ipBlocklistPolicy(enforcementEnabled: false)
                        .verdict(remoteIP: "203.0.113.7", remotePort: 443, isOwnTraffic: false) == .notEnforced,
                      "with enforcement off, a loaded feed entry must block nothing")
        checks.expect(updates == 3, "every refresh must publish exactly one set, got \(updates)")
        checks.expect(manager.domains.isEmpty, "a usable address feed must never reach the domain blocklist")

        // Feed metadata survives a restart, and it is stored under its own key.
        let reopened = BlocklistManager(store: store)
        checks.expect(reopened.ipFeeds().first(where: { $0.id.uuidString == feedID })?.enabled == true,
                      "address feed state must persist under its own settings key")
        checks.expect(store.allBlocklists().allSatisfy { $0.url != IPBlocklistCatalog.defaults[0].url },
                      "an address feed must never appear in the domain blocklist table")

        // 7b. The supported controls (#209): a feed turned on through the
        // helper's report path ends up in the pf table, and a download that
        // began before a newer toggle can neither undo that toggle nor publish
        // its older set after the newer one.
        let report = manager.ipFeedsReport(enforcementEnabled: true, resolverAddresses: ["9.9.9.9"])
        checks.expect(report.feeds.count == IPBlocklistCatalog.defaults.count,
                      "the report must list every feed, got \(report.feeds.count)")
        checks.expect(report.status.enabledFeedCount == 1 && report.status.blockingEntryCount == 3,
                      "the report must say one feed blocks 3 entries, got \(report.status)")
        checks.expect(manager.ipFeedsReport(enforcementEnabled: false).status.blockingEntryCount == 0,
                      "with enforcement off the report must say the feeds block nothing")
        checks.expect(report.feed(named: IPBlocklistCatalog.defaults[0].name.uppercased())?.id.uuidString == feedID,
                      "a feed must be found by its name, ignoring case")
        checks.expect(report.feed(named: feedID.lowercased())?.id.uuidString == feedID,
                      "a feed must be found by its id, ignoring case")
        checks.expect(report.feed(named: "no such feed") == nil, "an unknown feed name must find nothing")
        let refused = manager.ipFeedsReport(enforcementEnabled: true, addressTableRefused: true)
        checks.expect(refused.addressTableRefused && refused.status.blockingEntryCount == 0,
                      "when pf refused the address table the report must say the feeds block nothing")
        checks.expect(!manager.ipFeedsReport(enforcementEnabled: false, addressTableRefused: true).addressTableRefused,
                      "with enforcement off a refused table is not the reason nothing is blocked")
        if let encoded = try? FreeSnitchWireCodec.encode(report),
           let decoded = try? FreeSnitchWireCodec.decode(IPFeedsReport.self, from: encoded) {
            checks.expect(decoded == report, "the report must survive the XPC encoding unchanged")
        } else {
            checks.expect(false, "the report must encode and decode for XPC")
        }

        let pf7b = PFManager()
        var publishedAnchor = ""
        var publishedSets: [IPBlocklistSet] = []
        manager.onIPBlocklistUpdate = { set, _ in
            publishedSets.append(set)
            publishedAnchor = pf7b.renderAnchor(rules: [], ipBlocklist: set, resolverAddresses: ["9.9.9.9"])
        }
        let secondID = IPBlocklistCatalog.defaults[1].id.uuidString
        checks.expect(manager.setIPFeedEnabled(idString: secondID.lowercased(), enabled: false),
                      "a feed id must be accepted in any letter case")

        final class Gate: @unchecked Sendable {
            let lock = NSLock()
            var started = false
            var released = false
            func markStarted() { lock.lock(); started = true; lock.unlock() }
            func isStarted() -> Bool { lock.lock(); defer { lock.unlock() }; return started }
            func release() { lock.lock(); released = true; lock.unlock() }
            func isReleased() -> Bool { lock.lock(); defer { lock.unlock() }; return released }
        }
        /// Waits for a signal from the other side, but never forever: a
        /// regression where a download never starts fails the harness
        /// instead of hanging it.
        @Sendable func waitFor(_ what: String, _ condition: @escaping @Sendable () -> Bool) async {
            let deadline = Date().addingTimeInterval(30)
            while !condition() {
                if Date() > deadline {
                    FileHandle.standardError.write(Data("ip blocklist harness: FAIL: gave up waiting for \(what)\n".utf8))
                    exit(1)
                }
                try? await Task.sleep(nanoseconds: 1_000_000)
            }
        }
        let gate = Gate()
        let slowFirstFeed = IPBlocklistCatalog.defaults[0].id
        manager.ipFeedFetcher = { feed in
            if feed.id == slowFirstFeed && !gate.isStarted() {
                gate.markStarted()
                await waitFor("the slow download to be released") { gate.isReleased() }
                return .body("198.51.100.0/24\n")
            }
            return feed.id == slowFirstFeed ? .body("203.0.113.0/24\n") : .body("192.0.2.0/24\n")
        }
        let slow = Task { await manager.refreshIPBlocklists() }
        await waitFor("the slow download to start") { gate.isStarted() }
        checks.expect(manager.setIPFeedEnabled(idString: secondID, enabled: true),
                      "turning the second feed on must succeed while a download is running")
        await manager.refreshIPBlocklists()
        gate.release()
        _ = await slow.value
        checks.expect(publishedSets.count == 1,
                      "only the newer refresh may publish, got \(publishedSets.count) publishes")
        checks.expect(manager.ipFeeds().first(where: { $0.id.uuidString == secondID })?.enabled == true,
                      "a download that began before a toggle must not undo it")
        checks.expect(BlocklistManager(store: store).ipFeeds().first(where: { $0.id.uuidString == secondID })?.enabled == true,
                      "the toggle must still be stored after the older download finished")
        let current = manager.currentIPBlocklist()
        checks.expect(current.contains("192.0.2.7") && current.contains("203.0.113.7") && !current.contains("198.51.100.7"),
                      "the matcher must hold the newer refresh's set, not the older one's")
        checks.expect(publishedAnchor.contains("192.0.2.0/24") && publishedAnchor.contains("203.0.113.0/24"),
                      "an enabled feed's entries must reach the pf table")
        checks.expect(!publishedAnchor.contains("198.51.100.0/24"),
                      "the older download's entries must not reach the pf table")

        checks.expect(manager.ipFeeds().first(where: { $0.id.uuidString == secondID })?.loadedEntryCount == 1,
                      "a loaded feed must record how many of its entries are enforced")

        // #493: a refresh that starts while a toggle's own download runs
        // overtakes it. The toggle must still come back with counts from a
        // download that started after it, not from before.
        let thirdFeed = IPBlocklistCatalog.defaults[2]
        final class Counter: @unchecked Sendable {
            let lock = NSLock()
            var value = 0
            func bump() -> Int { lock.lock(); defer { lock.unlock() }; value += 1; return value }
            func read() -> Int { lock.lock(); defer { lock.unlock() }; return value }
        }
        let thirdFetches = Counter()
        let toggleGate = Gate()
        let overtakerGate = Gate()
        let toggleDownloadReturned = Gate()
        manager.ipFeedFetcher = { feed in
            if feed.id == thirdFeed.id {
                let call = thirdFetches.bump()
                let gate: Gate? = call == 1 ? toggleGate : (call == 2 ? overtakerGate : nil)
                if let gate {
                    gate.markStarted()
                    await waitFor("download \(call) to be released") { gate.isReleased() }
                }
                if call == 1 { toggleDownloadReturned.markStarted() }
                return .body("198.18.0.0/15\n100.24.0.0/16\n")
            }
            return feed.id == slowFirstFeed ? .body("203.0.113.0/24\n") : .body("192.0.2.0/24\n")
        }
        // The toggle's download starts, then a newer refresh starts and is
        // still downloading when the toggle's download finishes and is
        // dropped. The toggle must answer only once that newer refresh, which
        // already carries the change, is published, and must not download
        // again: two switches flipped together used to keep cancelling each
        // other's downloads that way.
        let toggle = Task { () -> IPBlocklistFeed? in
            let ok = await manager.setIPFeedEnabledAndRefresh(idString: thirdFeed.id.uuidString, enabled: true)
            checks.expect(ok, "a toggle overtaken by another refresh must still succeed")
            return manager.ipFeedsReport(enforcementEnabled: true).feeds.first(where: { $0.id == thirdFeed.id })
        }
        await waitFor("the toggle's download to start") { toggleGate.isStarted() }
        let overtaker = Task { await manager.refreshIPBlocklists() }
        await waitFor("the newer refresh's download to start") { overtakerGate.isStarted() }
        toggleGate.release()
        await waitFor("the toggle's download to finish") { toggleDownloadReturned.isStarted() }
        for _ in 0..<50 { await Task.yield() }
        overtakerGate.release()
        let afterToggle = await toggle.value
        checks.expect(afterToggle?.enabled == true && afterToggle?.lastUpdated != nil && afterToggle?.entryCount == 1,
                      "the toggle's answer must carry the counts of a download after it, got \(String(describing: afterToggle))")
        checks.expect(await overtaker.value, "the newer refresh that carries the toggle must publish")
        checks.expect(thirdFetches.read() == 2,
                      "an overtaken toggle must wait for the newer refresh, not download again, got \(thirdFetches.read()) downloads")
        checks.expect(publishedAnchor.contains("100.24.0.0/16"), "the toggled feed's entries must reach the pf table")
        checks.expect(!publishedAnchor.contains("198.18.0.0/15"), "a proxy fake-IP range must never reach the pf table")
        checks.expect(await manager.setIPFeedEnabledAndRefresh(idString: thirdFeed.id.uuidString, enabled: false),
                      "turning the third feed off must succeed")
        checks.expect(!(await manager.setIPFeedEnabledAndRefresh(idString: UUID().uuidString, enabled: true)),
                      "a toggle of an unknown feed must fail without refreshing")

        // #492: a feed whose tail went over the range limit still blocks its
        // head, and must not be described as blocking nothing.
        var partial = IPBlocklistCatalog.defaults[0]
        partial.enabled = true
        partial.entryCount = 500_000
        partial.loadedEntryCount = 200_000
        partial.lastError = "combined IP blocklist range limit reached; feed tail was not loaded"
        checks.expect(partial.isPartlyLoaded, "a feed cut off at the limit must count as partly loaded")
        partial.loadedEntryCount = 0
        checks.expect(!partial.isPartlyLoaded, "a feed that loaded nothing must not count as partly loaded")
        partial.loadedEntryCount = 500_000
        partial.lastError = nil
        checks.expect(!partial.isPartlyLoaded, "a fully loaded feed must not count as partly loaded")
        let storedBefore = #"[{"id":"5B3B2F52-1F3C-4C2E-9E1E-2C0E0B6A0001","name":"x","url":"https://x","enabled":true,"entryCount":3,"rejectedCount":0}]"#
        checks.expect((try? JSONDecoder().decode([IPBlocklistFeed].self, from: Data(storedBefore.utf8)))?.first?.loadedEntryCount == nil,
                      "feeds stored before the loaded count existed must still decode")

        checks.expect(manager.setIPFeedEnabled(idString: secondID, enabled: false),
                      "turning the second feed off must succeed")
        await manager.refreshIPBlocklists()
        checks.expect(!publishedAnchor.contains("192.0.2.0/24") && publishedAnchor.contains("203.0.113.0/24"),
                      "turning a feed off must take its entries out of the pf table")
        checks.expect(manager.setIPFeedEnabled(idString: feedID, enabled: false),
                      "turning the last feed off must succeed")
        await manager.refreshIPBlocklists()
        checks.expect(manager.currentIPBlocklist().isEmpty && !publishedAnchor.contains("203.0.113.0/24"),
                      "with every feed off nothing may be left in the pf table")

        // 7c. Feeds are downloaded again after start (#491): "Refresh Lists"
        // and `freefirewall blocklists refresh` reach the address feeds, and a
        // schedule does so by itself, a day after a clean download and an
        // hour after a failed one. A failure on any of them still fails open.
        final class DownloadCounter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func bump() { lock.lock(); value += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return value }
        }
        final class TestClock: @unchecked Sendable {
            private let lock = NSLock()
            private var current = Date(timeIntervalSince1970: 1_800_000_000)
            func advance(_ seconds: TimeInterval) { lock.lock(); current = current.addingTimeInterval(seconds); lock.unlock() }
            var now: Date { lock.lock(); defer { lock.unlock() }; return current }
        }
        let scheduled = BlocklistManager(store: store)
        scheduled.setIPFeedEnabled(idString: feedID, enabled: true)
        let testClock = TestClock()
        scheduled.clock = { testClock.now }
        func advance(_ seconds: TimeInterval) { testClock.advance(seconds) }
        let domainDownloads = DownloadCounter()
        // Only one domain list is on, so what it blocks is easy to see.
        for list in store.allBlocklists() {
            var only = list
            only.enabled = list.id == store.allBlocklists()[0].id
            try? store.updateBlocklist(only)
        }
        scheduled.domainListFetcher = { _ in domainDownloads.bump(); return ["ads.example"] }
        func serve(_ body: String?) {
            scheduled.ipFeedFetcher = { _ in body.map { .body($0) } ?? .failure("simulated network unreachable") }
        }
        serve("198.51.100.0/24\n")

        checks.expect(await scheduled.refreshIfDue(), "the first scheduled check at helper start must download")
        checks.expect(scheduled.currentIPBlocklist().contains("198.51.100.9"), "the start download must load the feed")
        checks.expect(domainDownloads.count > 0, "the start download must also fetch the domain lists")
        checks.expect(scheduled.domains.contains("ads.example"), "the start download must load the domain list")

        // A domain list whose download fails keeps blocking from its last
        // good copy instead of dropping out until the next download.
        scheduled.domainListFetcher = { _ in nil }
        checks.expect(!(await scheduled.refreshAll()).isComplete, "a failed domain download must be reported as a failure")
        checks.expect(scheduled.domains.contains("ads.example"),
                      "a domain list that fails to download must keep its last downloaded entries")
        scheduled.domainListFetcher = { _ in domainDownloads.bump(); return ["ads.example"] }

        // The last good copy only stands for what the user still asks for.
        // After the list's source changes, a failed download blocks nothing
        // of the old source; after a reset, nothing they had added by hand.
        let urlList = store.allBlocklists().first(where: { $0.enabled })!
        _ = try? store.addBlocklistEntries(id: urlList.id, domains: ["mine.example"])
        await scheduled.refreshAll()
        checks.expect(scheduled.domains.contains("ads.example") && scheduled.domains.contains("mine.example"),
                      "a good download must hold the source's names and the hand-added one")
        _ = try? store.updateBlocklistURL(id: urlList.id, url: "https://lists.example.org/other.txt")
        scheduled.domainListFetcher = { _ in nil }
        await scheduled.refreshAll()
        checks.expect(!scheduled.domains.contains("ads.example"),
                      "after its source changed, a failed download must not keep blocking the old source's names")
        checks.expect(scheduled.domains.contains("mine.example"),
                      "after its source changed, a hand-added name must still be blocked")
        let beforeReset = store.allBlocklists().first(where: { $0.id == urlList.id })?.lastUpdated
        try? store.clearBlocklistEdits(id: urlList.id)
        checks.expect(store.allBlocklists().first(where: { $0.id == urlList.id })?.lastUpdated == beforeReset,
                      "a reset downloads nothing and must not claim the list was just updated")
        await scheduled.refreshAll()
        checks.expect(!scheduled.domains.contains("mine.example"),
                      "after a reset, a failed download must not keep blocking a name that was added by hand")
        _ = try? store.updateBlocklistURL(id: urlList.id, url: urlList.url)
        scheduled.domainListFetcher = { _ in domainDownloads.bump(); return ["ads.example"] }
        await scheduled.refreshAll()
        checks.expect(scheduled.domains.contains("ads.example"), "the list must load again once its download works")

        // The feed's source moves on. "Refresh Lists" must pick it up.
        serve("192.0.2.0/24\n")
        await scheduled.refreshAll()
        checks.expect(scheduled.currentIPBlocklist().contains("192.0.2.9"),
                      "Refresh Lists must download the address feeds again, not only the domain lists")
        checks.expect(!scheduled.currentIPBlocklist().contains("198.51.100.9"),
                      "an entry the feed dropped must be gone after Refresh Lists")

        // Nothing is downloaded again before a day has passed.
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.scheduledRefreshInterval - 60)
        checks.expect(!(await scheduled.refreshIfDue()), "the schedule must not download again within a day")
        checks.expect(scheduled.currentIPBlocklist().contains("192.0.2.9"), "an early tick must leave the set alone")

        // A day later it does, by itself.
        advance(120)
        checks.expect(await scheduled.refreshIfDue(), "the schedule must download again after a day")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"),
                      "the scheduled download must load what the feed serves now")

        // A scheduled download that fails keeps blocking what the feed's last
        // good download carried, says so, and is retried within the hour (#525).
        serve(nil)
        advance(BlocklistManager.scheduledRefreshInterval)
        let goodBefore = scheduled.ipFeeds().first(where: { $0.id.uuidString == feedID })
        checks.expect(await scheduled.refreshIfDue(), "the schedule must try again after another day")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"),
                      "a failed re-download must keep blocking the feed's last good download")
        checks.expect(scheduled.ipBlocklistPolicy(enforcementEnabled: true)
                        .verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) != .allowed,
                      "a failed re-download must still block an address from the last good download")
        checks.expect(!scheduled.currentIPBlocklist().contains("198.51.100.9"),
                      "a failed re-download must keep only the last good download, not anything older")
        let keptFeed = scheduled.ipFeeds().first(where: { $0.id.uuidString == feedID })
        checks.expect(keptFeed?.lastError != nil && keptFeed?.keptLastDownload == true && keptFeed?.isBlockingFromLastDownload == true,
                      "a failed re-download must say why, and that the feed blocks from its last download")
        checks.expect(keptFeed?.loadedEntryCount == 1 && keptFeed?.entryCount == goodBefore?.entryCount
                        && keptFeed?.lastUpdated == goodBefore?.lastUpdated,
                      "a failed re-download must keep the counts and date of the copy that still blocks")
        let keptReport = scheduled.ipFeedsReport(enforcementEnabled: true)
        checks.expect(keptReport.status.failedFeedCount == 0 && keptReport.status.keptFeedCount == 1,
                      "a feed blocking from its last download must not be reported as enforcing nothing")
        checks.expect(keptReport.status.summary.contains("could not be downloaded again"),
                      "the summary must say a feed blocks from its last download: \(keptReport.status.summary)")
        advance(BlocklistManager.failedRefreshRetryInterval - 60)
        checks.expect(!(await scheduled.refreshIfDue()), "a failed download must not be retried in a tight loop")
        serve("203.0.113.0/24\n")
        advance(120)
        checks.expect(await scheduled.refreshIfDue(), "a failed download must be retried after an hour, not a day")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"), "the retry must restore the feed")

        // The copy outlives the helper (#650): a helper started again whose
        // first download fails keeps blocking the last good download, and
        // says so with that download's count and date.
        let goodStored = scheduled.ipFeeds().first(where: { $0.id.uuidString == feedID })
        let restarted = BlocklistManager(store: store)
        restarted.ipFeedFetcher = { _ in .failure("simulated network not up yet") }
        await restarted.refreshIPBlocklists()
        checks.expect(restarted.currentIPBlocklist().contains("203.0.113.9"),
                      "after a restart, a failed first download must keep blocking the last good download")
        checks.expect(restarted.ipBlocklistPolicy(enforcementEnabled: true)
                        .verdict(remoteIP: "203.0.113.9", remotePort: 443, isOwnTraffic: false) != .allowed,
                      "after a restart, an address from the last good download must still be blocked")
        let restartedFeed = restarted.ipFeeds().first(where: { $0.id.uuidString == feedID })
        checks.expect(restartedFeed?.keptLastDownload == true && restartedFeed?.lastError != nil,
                      "after a restart, a failed first download must say the feed blocks from its last download")
        checks.expect(restartedFeed?.entryCount == goodStored?.entryCount && restartedFeed?.lastUpdated == goodStored?.lastUpdated
                        && restartedFeed?.loadedEntryCount == 1,
                      "after a restart, the feed must show the count and date of the copy that blocks")
        checks.expect(restarted.ipFeedsReport(enforcementEnabled: true).status.keptFeedCount == 1,
                      "after a restart, the feed must count as blocking from its last download")
        // Failing again across another restart still keeps the same copy.
        let restartedAgain = BlocklistManager(store: store)
        restartedAgain.ipFeedFetcher = { _ in .failure("simulated network not up yet") }
        await restartedAgain.refreshIPBlocklists()
        checks.expect(restartedAgain.currentIPBlocklist().contains("203.0.113.9"),
                      "a kept copy must survive a second restart that also fails")

        // A saved copy from another address is never used: the feed's
        // address changed, so the old addresses are not what it asks for.
        if let real = store.ipFeedCopies()[UUID(uuidString: feedID)!] {
            store.setIPFeedCopy(id: UUID(uuidString: feedID)!, url: "https://moved.example/feed.txt", entries: real.entries)
            let moved = BlocklistManager(store: store)
            moved.ipFeedFetcher = { _ in .failure("simulated network not up yet") }
            await moved.refreshIPBlocklists()
            checks.expect(moved.currentIPBlocklist().isEmpty,
                          "after a restart, a copy saved from another feed address must block nothing")
            checks.expect(store.ipFeedCopies()[UUID(uuidString: feedID)!] == nil,
                          "a copy from another feed address must be dropped from the store")
            store.setIPFeedCopy(id: UUID(uuidString: feedID)!, url: real.url, entries: real.entries)
        } else {
            checks.expect(false, "a good download must be saved to the store")
        }

        // What is saved per feed is bounded, and a copy over the bound is not
        // saved at all rather than cut short.
        let boundID = UUID()
        let wide = (0..<300_000).map { "2001:db8:\(String($0, radix: 16)):0:0:0:0:0/112" }
        checks.expect(wide.joined(separator: "\n").utf8.count > IPBlocklistLimits.maxStoredCopyBytes,
                      "the oversized copy must really be over the bound")
        checks.expect(store.setIPFeedCopy(id: boundID, url: "https://example.com/wide.txt", entries: wide) == .tooLarge,
                      "a copy over the size bound must be refused")
        checks.expect(store.ipFeedCopies()[boundID] == nil, "a copy over the size bound must not be saved")
        checks.expect(store.setIPFeedCopy(id: boundID, url: "https://example.com/wide.txt", entries: Array(wide.prefix(10))) == .saved,
                      "a copy under the size bound must be saved")
        checks.expect(store.setIPFeedCopy(id: boundID, url: "https://example.com/wide.txt", entries: wide) == .tooLarge
                        && store.ipFeedCopies()[boundID] == nil,
                      "a copy over the bound must not leave an older copy of that feed behind")
        try? store.removeIPFeedCopies([boundID])

        // A feed that never downloaded blocks nothing when its download
        // fails, and a feed switched off loses its copy: switched back on
        // during an outage, or after a restart, it blocks nothing rather than
        // old addresses.
        let freshPath = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("freesnitch-ipbl-fresh-\(UUID().uuidString).sqlite")
        guard let freshStore = try? RuleStore(path: freshPath) else {
            FileHandle.standardError.write(Data("ip blocklist harness: FAIL: could not open a second RuleStore\n".utf8))
            exit(1)
        }
        defer { try? FileManager.default.removeItem(atPath: freshPath) }
        let fresh = BlocklistManager(store: freshStore)
        fresh.setIPFeedEnabled(idString: feedID, enabled: true)
        fresh.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().isEmpty,
                      "a feed that has never downloaded must block nothing when its download fails")
        let neverFeed = fresh.ipFeeds().first(where: { $0.id.uuidString == feedID })
        checks.expect(neverFeed?.keptLastDownload != true && neverFeed?.lastError != nil,
                      "a feed that has never downloaded must say it is enforcing nothing")
        checks.expect(fresh.ipFeedsReport(enforcementEnabled: true).status.failedFeedCount == 1,
                      "a feed that has never downloaded must count as enforcing nothing")
        fresh.ipFeedFetcher = { _ in .body("203.0.113.0/24\n") }
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().contains("203.0.113.9"), "the feed must load once it downloads")
        checks.expect(fresh.ipFeeds().first(where: { $0.id.uuidString == feedID })?.keptLastDownload == nil,
                      "a good download must clear the kept-copy flag")
        fresh.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        await fresh.refreshIPBlocklists()
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().contains("203.0.113.9"),
                      "failing again and again must keep the same last good download, not drop it")
        checks.expect(await fresh.setIPFeedEnabledAndRefresh(idString: feedID, enabled: false), "switching the feed off must succeed")
        checks.expect(fresh.currentIPBlocklist().isEmpty, "a feed switched off must block nothing")
        checks.expect(await fresh.setIPFeedEnabledAndRefresh(idString: feedID, enabled: true),
                      "switching the feed back on during an outage must succeed")
        checks.expect(fresh.currentIPBlocklist().isEmpty,
                      "a feed switched off and on again must not bring back addresses from before it was off")
        checks.expect(fresh.ipFeeds().first(where: { $0.id.uuidString == feedID })?.keptLastDownload != true,
                      "a feed switched off and on again must not claim to block from an old download")

        // The same across a restart: switched off, the saved copy is gone.
        fresh.ipFeedFetcher = { _ in .body("203.0.113.0/24\n") }
        await fresh.refreshIPBlocklists()
        checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] != nil, "a good download must be saved")

        // A switch-off the database refuses changes nothing and says so,
        // instead of holding only until the next restart.
        var locker: OpaquePointer?
        if sqlite3_open(freshPath, &locker) == SQLITE_OK, sqlite3_exec(locker, "BEGIN EXCLUSIVE;", nil, nil, nil) == SQLITE_OK {
            let refused = fresh.toggleIPFeed(idString: feedID, enabled: false)
            if case .notSaved = refused {} else {
                checks.expect(false, "a switch-off the database refuses must report that it was not saved, got \(refused)")
            }
            checks.expect(fresh.ipFeeds().first(where: { $0.id.uuidString == feedID })?.enabled == true
                            && fresh.currentIPBlocklist().contains("203.0.113.9"),
                          "a switch-off that was not saved must leave the feed as it was, not half off")
            sqlite3_exec(locker, "ROLLBACK;", nil, nil, nil)
        } else {
            checks.expect(false, "the harness must be able to lock the store to refuse a write")
        }
        sqlite3_close(locker)
        checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] != nil
                        && BlocklistManager(store: freshStore).ipFeeds().first(where: { $0.id.uuidString == feedID })?.enabled == true,
                      "a refused switch-off must leave the saved state as it was")

        // A new download too large to save must not leave the older saved
        // copy behind. When removing that older copy fails, it is tried again
        // on the next publish even though the download did not change.
        // Every group non-zero, so the normalised entries stay long: over
        // 8 MB in all, though well under the entry limits.
        let oversized = (0..<300_000).map { "2001:db8:\(String($0 / 4096 + 0x1000, radix: 16)):\(String($0 % 4096 + 0x1000, radix: 16)):2222:3333:4444:5555/128" }.joined(separator: "\n")
        fresh.ipFeedFetcher = { _ in .body(oversized) }
        var cleanupLocker: OpaquePointer?
        if sqlite3_open(freshPath, &cleanupLocker) == SQLITE_OK,
           sqlite3_exec(cleanupLocker, "BEGIN EXCLUSIVE;", nil, nil, nil) == SQLITE_OK {
            await fresh.refreshIPBlocklists()
            sqlite3_exec(cleanupLocker, "ROLLBACK;", nil, nil, nil)
            let heldEntries = fresh.ipFeeds().first(where: { $0.id.uuidString == feedID })?.loadedEntryCount ?? 0
            checks.expect(heldEntries == 300_000, "the oversized download must load in full, got \(heldEntries)")
            checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!]?.entries == ["203.0.113.0/24"],
                          "with the store locked, the older copy must still be there (the removal really failed)")
            await fresh.refreshIPBlocklists()
            checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] == nil,
                          "a failed removal of an older copy must be retried on the next publish, and succeed")
        } else {
            checks.expect(false, "the harness must be able to lock the store to refuse a removal")
        }
        sqlite3_close(cleanupLocker)

        // Feed settings that cannot be saved are reported, not dropped
        // silently (#628): Refresh Lists and `freefirewall blocklists refresh`
        // (both refreshAll) say so, the feed schedule retries after an hour
        // like a failed download, and what is enforced is still the new
        // download. Domain lists are off here so only the feeds can fail.
        for list in freshStore.allBlocklists() {
            var off = list
            off.enabled = false
            try? freshStore.updateBlocklist(off)
        }
        fresh.domainListFetcher = { _ in [] }
        let freshClock = TestClock()
        fresh.clock = { freshClock.now }
        let feedDownloads = DownloadCounter()
        fresh.ipFeedFetcher = { _ in feedDownloads.bump(); return .body("198.51.100.0/24\n") }
        let cleanRefresh = await fresh.refreshAll()
        checks.expect(cleanRefresh.isComplete && cleanRefresh.failureMessage == nil,
                      "a refresh whose feed settings are saved must be reported as clean")
        fresh.ipFeedFetcher = { _ in feedDownloads.bump(); return .body("198.51.100.0/24\n203.0.113.0/24\n") }
        var settingsLocker: OpaquePointer?
        if sqlite3_open(freshPath, &settingsLocker) == SQLITE_OK,
           sqlite3_exec(settingsLocker, "BEGIN EXCLUSIVE;", nil, nil, nil) == SQLITE_OK {
            let lockedRefresh = await fresh.refreshAll()
            sqlite3_exec(settingsLocker, "ROLLBACK;", nil, nil, nil)
            checks.expect(!lockedRefresh.isComplete,
                          "a refresh whose feed settings could not be saved must not be reported as clean")
            checks.expect(lockedRefresh.failureMessage?.contains("address feed settings could not be saved") == true,
                          "a refresh whose feed settings could not be saved must say so: \(lockedRefresh.failureMessage ?? "nil")")
            checks.expect(fresh.currentIPBlocklist().contains("203.0.113.9"),
                          "feed settings that could not be saved must not stop the download from being enforced")
            let downloadsBefore = feedDownloads.count
            freshClock.advance(BlocklistManager.failedRefreshRetryInterval - 60)
            await fresh.refreshIfDue()
            checks.expect(feedDownloads.count == downloadsBefore,
                          "feed settings that could not be saved must not be retried in a tight loop")
            freshClock.advance(120)
            await fresh.refreshIfDue()
            checks.expect(feedDownloads.count == downloadsBefore + 1,
                          "feed settings that could not be saved must be retried after an hour, not a day")
        } else {
            checks.expect(false, "the harness must be able to lock the store to refuse the feed settings")
        }
        sqlite3_close(settingsLocker)
        var bothFailed = BlocklistManager.DomainRefreshResult(failedLists: ["Example List"])
        bothFailed.feedsNotSaved = true
        checks.expect(bothFailed.failureMessage == "Could not download Example List. Its last saved entries are still blocked. "
                        + "The address feed settings could not be saved, so after a restart the feeds come back as they were last saved.",
                      "a failed list and unsaved feed settings must each get their own sentence: \(bothFailed.failureMessage ?? "nil")")

        // A feed that could not be downloaded is named in the refresh's
        // answer (#497), not only on the feed: Refresh Lists and
        // `freefirewall blocklists refresh` both show this message. One feed
        // downloaded before and keeps blocking its copy; the other never
        // downloaded and blocks nothing, and the message tells them apart.
        let neverID = IPBlocklistCatalog.defaults[1].id.uuidString
        let keptName = fresh.ipFeeds().first { $0.id.uuidString == feedID }!.name
        let neverName = IPBlocklistCatalog.defaults[1].name
        fresh.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        checks.expect(fresh.setIPFeedEnabled(idString: neverID, enabled: true),
                      "the second feed must switch on for the failed-feed refresh")
        let feedsDown = await fresh.refreshAll()
        checks.expect(!feedsDown.isComplete,
                      "a refresh where an address feed failed must not be reported as clean (#497)")
        checks.expect(feedsDown.failedFeeds.sorted { $0.name < $1.name }
                        == [BlocklistManager.FailedFeed(name: keptName, keptLastDownload: true),
                            BlocklistManager.FailedFeed(name: neverName, keptLastDownload: false)]
                        .sorted { $0.name < $1.name },
                      "every failed feed must be named with whether it still blocks: \(feedsDown.failedFeeds)")
        checks.expect(feedsDown.failureMessage
                        == "Could not download the address feed \(keptName). It still blocks the addresses from its last download. "
                        + "Could not download the address feed \(neverName). It blocks nothing until it downloads.",
                      "the refresh message must name each failed feed: \(feedsDown.failureMessage ?? "nil")")
        checks.expect(fresh.currentIPBlocklist().contains("203.0.113.9"),
                      "reporting a failed feed must not stop its last download from blocking")
        checks.expect(BlocklistManager.DomainRefreshResult(failedLists: [], failedFeeds: [
                          .init(name: "Beta", keptLastDownload: false), .init(name: "Alpha", keptLastDownload: false)]).failureMessage
                        == "Could not download the address feeds Alpha, Beta. They block nothing until they download.",
                      "several failed feeds must share one sentence")
        fresh.ipFeedFetcher = { _ in .body("198.51.100.0/24\n203.0.113.0/24\n") }
        let feedsBack = await fresh.refreshAll()
        checks.expect(feedsBack.isComplete && feedsBack.failureMessage == nil,
                      "a refresh where every feed downloaded must read as clean again: \(feedsBack.failureMessage ?? "nil")")
        fresh.setIPFeedEnabled(idString: neverID, enabled: false)

        // A refresh another one overtook answers with what was published,
        // not with its own dropped result (#497): the first download fails
        // slowly, a newer one downloads the feed meanwhile and publishes, so
        // Refresh Lists must not say the feed failed.
        final class SlowFirstFetch: @unchecked Sendable {
            private let lock = NSLock()
            private var calls = 0
            let started = DispatchSemaphore(value: 0)
            let release = DispatchSemaphore(value: 0)
            func next() -> Int { lock.lock(); defer { lock.unlock() }; calls += 1; return calls }
        }
        let slowFirst = SlowFirstFetch()
        fresh.ipFeedFetcher = { _ in
            guard slowFirst.next() == 1 else { return .body("198.51.100.0/24\n203.0.113.0/24\n") }
            slowFirst.started.signal()
            await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
                DispatchQueue.global().async { slowFirst.release.wait(); done.resume() }
            }
            return .failure("simulated network unreachable")
        }
        let overtakenRefresh = Task { await fresh.refreshAll() }
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            DispatchQueue.global().async { slowFirst.started.wait(); done.resume() }
        }
        let newerPublished = await fresh.refreshIPBlocklists()
        slowFirst.release.signal()
        let overtaken = await overtakenRefresh.value
        checks.expect(newerPublished, "the newer feed download must publish")
        checks.expect(overtaken.failedFeeds.isEmpty && overtaken.isComplete,
                      "an overtaken refresh must answer with the published download, not its dropped failure: \(overtaken.failureMessage ?? "nil")")
        // Overtaken by a switch that no download follows, the refresh
        // downloads again instead of waiting for one that never comes.
        let bareToggleCalls = DownloadCounter()
        fresh.ipFeedFetcher = { _ in
            bareToggleCalls.bump()
            guard bareToggleCalls.count == 1 else { return .body("198.51.100.0/24\n203.0.113.0/24\n") }
            _ = fresh.toggleIPFeed(idString: feedID, enabled: true)
            return .failure("simulated network unreachable")
        }
        let afterBareToggle = await fresh.refreshAll()
        checks.expect(afterBareToggle.isComplete && bareToggleCalls.count == 2,
                      "a refresh a bare switch overtook must download again and answer with that: \(afterBareToggle.failureMessage ?? "nil"), \(bareToggleCalls.count) downloads")
        // The download again publishes but its feed settings can't be
        // saved: that is reported (#628), not lost with the dropped one.
        let unsavedRetryCalls = DownloadCounter()
        final class Locker: @unchecked Sendable { var db: OpaquePointer? }
        let retryLocker = Locker()
        fresh.ipFeedFetcher = { _ in
            unsavedRetryCalls.bump()
            if unsavedRetryCalls.count == 1 {
                _ = fresh.toggleIPFeed(idString: feedID, enabled: true)
                return .failure("simulated network unreachable")
            }
            if sqlite3_open(freshPath, &retryLocker.db) == SQLITE_OK {
                sqlite3_exec(retryLocker.db, "BEGIN EXCLUSIVE;", nil, nil, nil)
            }
            return .body("198.51.100.0/24\n203.0.113.0/24\n")
        }
        let unsavedRetry = await fresh.refreshAll()
        sqlite3_exec(retryLocker.db, "ROLLBACK;", nil, nil, nil)
        sqlite3_close(retryLocker.db)
        checks.expect(unsavedRetry.feedsNotSaved && unsavedRetry.failedFeeds.isEmpty && unsavedRetryCalls.count == 2,
                      "a retry whose feed settings could not be saved must say so: \(unsavedRetry.failureMessage ?? "nil"), \(unsavedRetryCalls.count) downloads")
        fresh.ipFeedFetcher = { _ in .body("198.51.100.0/24\n203.0.113.0/24\n") }
        let savedAgain = await fresh.refreshAll()
        checks.expect(savedAgain.isComplete, "once the lock is gone the feeds must save again: \(savedAgain.failureMessage ?? "nil")")
        // When the downloads again are overtaken too, the answer is the
        // download that is enforced, not the dropped attempts: here the
        // enforced one had only the second feed failing, while every dropped
        // attempt failed both.
        fresh.ipFeedFetcher = { feed in
            feed.id.uuidString == feedID ? .body("198.51.100.0/24\n203.0.113.0/24\n") : .failure("simulated network unreachable")
        }
        checks.expect(fresh.setIPFeedEnabled(idString: neverID, enabled: true), "the second feed must switch on for the run-out case")
        let enforcedFirst = await fresh.refreshAll()
        checks.expect(enforcedFirst.failedFeeds == [BlocklistManager.FailedFeed(name: neverName, keptLastDownload: false)],
                      "the enforced download must have only the second feed failing: \(enforcedFirst.failedFeeds)")
        let runOutCalls = DownloadCounter()
        fresh.ipFeedFetcher = { feed in
            if feed.id.uuidString == feedID {
                runOutCalls.bump()
                _ = fresh.toggleIPFeed(idString: feedID, enabled: true)
            }
            return .failure("simulated network unreachable")
        }
        let runOut = await fresh.refreshAll()
        checks.expect(runOutCalls.count == 3, "an overtaken refresh must download again at most twice, got \(runOutCalls.count) downloads")
        checks.expect(runOut.failedFeeds == [BlocklistManager.FailedFeed(name: neverName, keptLastDownload: false)] && !runOut.feedsNotSaved,
                      "with the retries used up the answer must be the enforced download: \(runOut.failureMessage ?? "nil")")
        fresh.setIPFeedEnabled(idString: neverID, enabled: false)
        fresh.ipFeedFetcher = { _ in .body("198.51.100.0/24\n203.0.113.0/24\n") }
        _ = await fresh.refreshAll()
        fresh.ipFeedFetcher = { _ in .body("203.0.113.0/24\n") }
        await fresh.refreshIPBlocklists()
        fresh.setIPFeedEnabled(idString: feedID, enabled: false)
        checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] == nil,
                      "switching a feed off must drop its saved copy at once")
        let afterRestart = BlocklistManager(store: freshStore)
        afterRestart.setIPFeedEnabled(idString: feedID, enabled: true)
        afterRestart.ipFeedFetcher = { _ in .failure("simulated network not up yet") }
        await afterRestart.refreshIPBlocklists()
        checks.expect(afterRestart.currentIPBlocklist().isEmpty,
                      "a feed switched off, then on after a restart, must not bring back its old addresses")

        // A copy whose removal at switch-off never reached the disk (a crash,
        // a failed write) is not loaded while its feed is off, and so can't
        // come back when the feed is switched on before any download works.
        afterRestart.setIPFeedEnabled(idString: feedID, enabled: false)
        freshStore.setIPFeedCopy(id: UUID(uuidString: feedID)!, url: IPBlocklistCatalog.defaults[0].url,
                                 entries: ["203.0.113.0/24"])
        let offAtStart = BlocklistManager(store: freshStore)
        offAtStart.setIPFeedEnabled(idString: feedID, enabled: true)
        offAtStart.ipFeedFetcher = { _ in .failure("simulated network not up yet") }
        await offAtStart.refreshIPBlocklists()
        checks.expect(offAtStart.currentIPBlocklist().isEmpty,
                      "a saved copy of a feed that was off when the helper started must never block")
        checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] == nil,
                      "a saved copy of a feed that was off must be dropped from the store")

        // A feed switched off while its failing download is in flight keeps
        // nothing either, even though that download would have kept a copy.
        fresh.setIPFeedEnabled(idString: feedID, enabled: true)
        var inFlightFetches = 0
        fresh.ipFeedFetcher = { _ in .body("203.0.113.0/24\n") }
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().contains("203.0.113.9") && freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] != nil,
                      "the feed must have downloaded and saved a copy before the in-flight switch-off is tried")
        fresh.ipFeedFetcher = { [fresh] feed in
            fresh.setIPFeedEnabled(idString: feed.id.uuidString, enabled: false)
            return .failure("simulated network unreachable")
        }
        let fetchCounter = DownloadCounter()
        let switchOff = fresh.ipFeedFetcher!
        fresh.ipFeedFetcher = { feed in fetchCounter.bump(); return await switchOff(feed) }
        await fresh.refreshIPBlocklists()
        inFlightFetches = fetchCounter.count
        checks.expect(inFlightFetches == 1, "the switch-off must happen while the feed's download is in flight")
        checks.expect(freshStore.ipFeedCopies()[UUID(uuidString: feedID)!] == nil,
                      "a feed switched off during its download must lose its saved copy")
        fresh.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().isEmpty,
                      "a feed switched off during a failing download must block nothing")
        fresh.setIPFeedEnabled(idString: feedID, enabled: true)
        await fresh.refreshIPBlocklists()
        checks.expect(fresh.currentIPBlocklist().isEmpty,
                      "a feed switched off during a failing download must not keep its old copy when switched on again")

        // A source that stays gone backs off instead of costing a full
        // download every hour: 1 h, 2 h, 4 h ... and never longer than a day.
        serve(nil)
        advance(BlocklistManager.scheduledRefreshInterval)
        checks.expect(await scheduled.refreshIfDue(), "the next day's download must run")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(await scheduled.refreshIfDue(), "the first retry must come after an hour")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(!(await scheduled.refreshIfDue()), "the second retry must wait two hours, not one")
        advance(BlocklistManager.failedRefreshRetryInterval)
        checks.expect(await scheduled.refreshIfDue(), "the second retry must come after two hours")
        checks.expect(BlocklistManager.scheduledWait(afterFailuresInARow: 3) == 4 * BlocklistManager.failedRefreshRetryInterval,
                      "the third retry must wait four hours")
        checks.expect(BlocklistManager.scheduledWait(afterFailuresInARow: 40) == BlocklistManager.scheduledRefreshInterval,
                      "a source gone for good must be tried once a day, not less")
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.scheduledRefreshInterval)
        checks.expect(await scheduled.refreshIfDue(), "the source coming back must be picked up")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(!(await scheduled.refreshIfDue()), "after a clean download the wait must be a day again")

        // A domain list whose source is gone for good keeps its own backoff:
        // it never stretches the retry of an address feed that failed once.
        scheduled.domainListFetcher = { _ in nil }
        for _ in 0..<6 {
            advance(BlocklistManager.scheduledRefreshInterval)
            await scheduled.refreshIfDue()
        }
        serve(nil)
        advance(BlocklistManager.scheduledRefreshInterval)
        checks.expect(await scheduled.refreshIfDue(), "the next day's download must run")
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(await scheduled.refreshIfDue(),
                      "a feed that failed once must be retried after an hour even while a domain list keeps failing")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"), "the feed's retry must restore it")
        scheduled.domainListFetcher = { _ in ["ads.example"] }
        await scheduled.refreshAll()

        // Switched off while its download is in flight: it stays off and
        // blocks nothing once the download lands, for a domain list and for
        // an address feed alike. A stale copy must never switch it back on.
        let onlyList = store.allBlocklists().first(where: { $0.enabled })!
        scheduled.domainListFetcher = { list in
            var off = store.allBlocklists().first(where: { $0.id == list.id })!
            off.enabled = false
            try? store.updateBlocklist(off)
            return ["late.example"]
        }
        scheduled.ipFeedFetcher = { [scheduled] feed in
            scheduled.setIPFeedEnabled(idString: feed.id.uuidString, enabled: false)
            return .body("100.64.0.0/10\n")
        }
        await scheduled.refreshAll()
        checks.expect(store.allBlocklists().first(where: { $0.id == onlyList.id })?.enabled == false,
                      "a domain list switched off during its download must stay off")
        checks.expect(!scheduled.domains.contains("late.example") && !scheduled.domains.contains("ads.example"),
                      "a domain list switched off during its download must block nothing")
        checks.expect(scheduled.ipFeeds().first(where: { $0.id.uuidString == feedID })?.enabled == false,
                      "an address feed switched off during its download must stay off")
        checks.expect(!scheduled.currentIPBlocklist().contains("100.64.1.1"),
                      "an address feed switched off during its download must not publish what it downloaded")
        // The toggle's own refresh, which the app always sends after a switch,
        // then takes the feed's old entries out as well.
        await scheduled.refreshIPBlocklists()
        checks.expect(scheduled.currentIPBlocklist().isEmpty,
                      "an address feed switched off during its download must block nothing after the toggle's refresh")
        try? store.updateBlocklist(onlyList)
        scheduled.setIPFeedEnabled(idString: feedID, enabled: true)
        scheduled.domainListFetcher = { _ in ["ads.example"] }
        serve("203.0.113.0/24\n")

        // The feed schedule follows the result that is enforced, whichever
        // path downloaded it.
        final class DownloadGate: @unchecked Sendable {
            private let lock = NSLock()
            private var waiter: CheckedContinuation<Void, Never>?
            private var isOpen = false
            private(set) var entered = false
            func wait() async {
                await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                    lock.lock()
                    entered = true
                    if isOpen { lock.unlock(); c.resume() } else { waiter = c; lock.unlock() }
                }
            }
            func open() {
                lock.lock(); isOpen = true; let w = waiter; waiter = nil; lock.unlock()
                w?.resume()
            }
            var hasEntered: Bool { lock.lock(); defer { lock.unlock() }; return entered }
        }
        let secondFeedID = IPBlocklistCatalog.defaults[1].id.uuidString
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.scheduledRefreshInterval)
        checks.expect(await scheduled.refreshIfDue(), "a clean daily download must run before the toggle cases")

        // A feed switched on during an outage: its own download fails, so
        // the retry comes after an hour, not at the old daily deadline.
        serve(nil)
        checks.expect(await scheduled.setIPFeedEnabledAndRefresh(idString: secondFeedID, enabled: true),
                      "switching a feed on must succeed even while its download fails")
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(await scheduled.refreshIfDue(),
                      "a toggle's failed download must bring the feed retry forward to an hour")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"), "that retry must restore the feeds")
        checks.expect(await scheduled.setIPFeedEnabledAndRefresh(idString: secondFeedID, enabled: false),
                      "switching the second feed off again must succeed")

        // An older clean download that finishes after a newer failed one is
        // dropped, and it must not push the retry back out to a day.
        advance(BlocklistManager.scheduledRefreshInterval)
        let olderGate = DownloadGate()
        let calls = DownloadCounter()
        scheduled.ipFeedFetcher = { _ in
            calls.bump()
            if calls.count == 1 { await olderGate.wait(); return .body("203.0.113.0/24\n") }
            return .failure("simulated network unreachable")
        }
        async let older = scheduled.refreshIfDue()
        for _ in 0..<10_000 where !olderGate.hasEntered { await Task.yield() }
        checks.expect(olderGate.hasEntered, "the older download must be in flight before the toggle")
        _ = await scheduled.setIPFeedEnabledAndRefresh(idString: feedID, enabled: true)
        olderGate.open()
        _ = await older
        checks.expect(scheduled.ipFeeds().first(where: { $0.id.uuidString == feedID })?.keptLastDownload == true,
                      "the newer failed download is what is enforced, not the older clean one")
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(await scheduled.refreshIfDue(),
                      "an older clean download that was dropped must not push the retry out to a day")
        checks.expect(scheduled.currentIPBlocklist().contains("203.0.113.9"), "the retry must restore the feed")

        // A feed switched on while the others have been failing for a while
        // starts with a fresh backoff: an hour, not the inherited wait.
        serve(nil)
        for _ in 0..<5 {
            advance(BlocklistManager.scheduledRefreshInterval)
            await scheduled.refreshIfDue()
        }
        checks.expect(BlocklistManager.scheduledWait(afterFailuresInARow: 5) > BlocklistManager.failedRefreshRetryInterval,
                      "five failures in a row must have backed the feeds off past an hour")
        checks.expect(await scheduled.setIPFeedEnabledAndRefresh(idString: secondFeedID, enabled: true),
                      "switching a feed on during a long outage must succeed")
        serve("203.0.113.0/24\n")
        advance(BlocklistManager.failedRefreshRetryInterval + 60)
        checks.expect(await scheduled.refreshIfDue(),
                      "a feed switched on during a long outage must be retried after an hour")
        checks.expect(await scheduled.setIPFeedEnabledAndRefresh(idString: secondFeedID, enabled: false),
                      "switching the second feed off again must succeed")

        // A list whose address changes while its old address downloads keeps
        // nothing of that download.
        let movingList = store.allBlocklists().first(where: { $0.enabled })!
        scheduled.domainListFetcher = { list in
            _ = try? store.updateBlocklistURL(id: list.id, url: "https://lists.example.org/moved.txt")
            return ["oldsource.example"]
        }
        await scheduled.refreshAll()
        checks.expect(!scheduled.domains.contains("oldsource.example"),
                      "a download of a list's old address must not block anything once the address changed")
        _ = try? store.updateBlocklistURL(id: movingList.id, url: movingList.url)
        scheduled.domainListFetcher = { _ in ["ads.example"] }
        await scheduled.refreshAll()

        // Two lists, one held back: list A finishes, its address changes and
        // a newer refresh loads the new source, then the older refresh ends.
        // It must not bring back A's old names, nor undo a hand edit made
        // while it ran.
        let listA = store.allBlocklists().first(where: { $0.enabled })!
        var listB = store.allBlocklists().first(where: { !$0.enabled })!
        listB.enabled = true
        try? store.updateBlocklist(listB)
        let heldB = DownloadGate()
        let bCalls = DownloadCounter()
        scheduled.domainListFetcher = { list in
            if list.id == listA.id {
                return list.url == listA.url ? ["a-old.example"] : ["a-new.example"]
            }
            bCalls.bump()
            if bCalls.count == 1 { await heldB.wait() }
            return ["b.example"]
        }
        async let olderRefresh = scheduled.refreshAll()
        for _ in 0..<10_000 where !heldB.hasEntered { await Task.yield() }
        func aOldStored() -> Bool {
            store.blocklistEntries(blocklistID: listA.id, search: "a-old", offset: 0, limit: 10).total > 0
        }
        for _ in 0..<100_000 where !aOldStored() { await Task.yield() }
        checks.expect(heldB.hasEntered && aOldStored(),
                      "list A's old source must be stored while list B's download is held")
        _ = try? store.updateBlocklistURL(id: listA.id, url: "https://lists.example.org/a-new.txt")
        _ = try? store.addBlocklistEntries(id: listA.id, domains: ["hand.example"])
        await scheduled.refreshAll()
        checks.expect(scheduled.domains.contains("a-new.example"), "the newer refresh must load A's new source")
        heldB.open()
        _ = await olderRefresh
        checks.expect(!scheduled.domains.contains("a-old.example"),
                      "an older refresh that ends last must not bring back a replaced source's names")
        checks.expect(scheduled.domains.contains("a-new.example") && scheduled.domains.contains("b.example"),
                      "an older refresh that ends last must keep the newer source and its own lists")
        checks.expect(scheduled.domains.contains("hand.example"),
                      "an older refresh that ends last must not undo a hand edit made while it ran")
        try? store.clearBlocklistEdits(id: listA.id)
        _ = try? store.updateBlocklistURL(id: listA.id, url: listA.url)
        listB.enabled = false
        try? store.updateBlocklist(listB)
        scheduled.domainListFetcher = { _ in ["ads.example"] }
        await scheduled.refreshAll()

        // A clock set back is treated as due, not as "wait until it catches up".
        advance(-7 * BlocklistManager.scheduledRefreshInterval)
        checks.expect(await scheduled.refreshIfDue(), "a clock set back must not stall the schedule")

        // The user picks how often (#869). Each interval downloads when it is
        // over and not before, and the time the app shows is that moment.
        checks.expect(scheduled.schedule.everyHours == 24, "without a choice the lists must update once a day")
        for hours in BlocklistSchedule.choices {
            try? scheduled.setRefreshInterval(hours: hours)
            await scheduled.refreshAll()
            let interval = TimeInterval(hours) * 60 * 60
            checks.expect(scheduled.schedule == BlocklistSchedule(everyHours: hours, next: scheduled.clock().addingTimeInterval(interval)),
                          "every \(hours) h: the next update must be one interval after a clean download")
            advance(interval - 60)
            checks.expect(!(await scheduled.refreshIfDue()), "every \(hours) h: nothing must download before the interval is over")
            advance(60)
            checks.expect(await scheduled.refreshIfDue(), "every \(hours) h: the lists must download once the interval is over")
        }
        // A shorter interval counts from the last download, so it can be due.
        advance(3 * 60 * 60)
        checks.expect(!(await scheduled.refreshIfDue()), "three hours into a week nothing is due")
        try? scheduled.setRefreshInterval(hours: 2)
        checks.expect(scheduled.schedule.next == scheduled.clock(), "a shorter interval that is already over must read as due now")
        checks.expect(await scheduled.refreshIfDue(), "a shorter interval that is already over must download at once")
        // Switching a feed on whose download fails brings the retry forward,
        // and the app is told so it can show the new time.
        try? scheduled.setRefreshInterval(hours: 24)
        await scheduled.refreshAll()
        let workingFetcher = scheduled.ipFeedFetcher
        scheduled.ipFeedFetcher = { _ in .failure("simulated network unreachable") }
        let scheduleSignals = DownloadCounter()
        scheduled.onScheduleChanged = { scheduleSignals.bump() }
        _ = await scheduled.toggleIPFeedAndRefresh(idString: feedID, enabled: true)
        checks.expect(scheduled.schedule.next == scheduled.clock().addingTimeInterval(BlocklistManager.failedRefreshRetryInterval),
                      "a switched feed that fails to download must show its retry in an hour")
        checks.expect(scheduleSignals.count > 0, "switching a feed must tell the app that the next update moved")
        scheduled.onScheduleChanged = nil
        scheduled.ipFeedFetcher = workingFetcher
        try? scheduled.setRefreshInterval(hours: 2)
        // After a sleep the first tick waits for the network, the next downloads.
        await scheduled.refreshAll()
        await scheduled.scheduledTick()
        advance(8 * 60 * 60)
        checks.expect(!(await scheduled.scheduledTick()), "the first tick after a sleep must not download before the network is back")
        advance(BlocklistManager.tickInterval)
        checks.expect(await scheduled.scheduledTick(), "the second tick after a sleep must download what is due")
        // The choice outlives the helper; a stored value that is no choice doesn't count.
        checks.expect(BlocklistManager(store: store).schedule.everyHours == 2, "a restarted helper must keep the chosen interval")
        try? store.setSetting(BlocklistManager.refreshHoursSettingKey, "0")
        checks.expect(BlocklistManager(store: store).schedule.everyHours == 24, "an unusable saved interval must fall back to a day")
        // Failures are retried on a weekly schedule too, at least once a day,
        // and never later than a short interval would download anyway.
        let hour = BlocklistManager.failedRefreshRetryInterval
        checks.expect(BlocklistManager.scheduledWait(afterFailuresInARow: 1, interval: 168 * hour) == hour
                        && BlocklistManager.scheduledWait(afterFailuresInARow: 40, interval: 168 * hour) == 24 * hour,
                      "a weekly schedule must retry a failure after an hour and at least daily")
        checks.expect(BlocklistManager.scheduledWait(afterFailuresInARow: 40, interval: 2 * hour) == 2 * hour,
                      "a failure must not stretch a two hour schedule")
        try? scheduled.setRefreshInterval(hours: 24)
        await scheduled.refreshAll()

        // 8. Size and time. A feed of this size is ordinary for this data.
        // Wall-clock limits only apply in the opt-in benchmark (issue #356):
        // timing depends on the machine's load, not on the code.
        let benchmark = ProcessInfo.processInfo.environment["FREESNITCH_BENCH"] == "1"
        let bigEntries = generatedEntries(120_000)
        let buildStart = Date()
        let big = IPBlocklistSet(entries: bigEntries)
        let buildSeconds = Date().timeIntervalSince(buildStart)
        checks.expect(big.acceptedEntryCount == 120_000, "the large feed must load fully, got \(big.acceptedEntryCount)")
        checks.expect(big.rangeCount == 120_000, "non-adjacent networks must stay distinct ranges, got \(big.rangeCount)")
        checks.expect(!big.truncated, "120k entries is below the bound and must not be truncated")
        if benchmark {
            checks.expect(buildSeconds < 20, "loading 120k entries took \(buildSeconds)s, which is not a sane load time")
        }
        checks.note(String(format: "loaded 120000 entries in %.3fs", buildSeconds))

        var hits = 0
        var misses = 0
        let lookupStart = Date()
        for index in 0..<200_000 {
            let sourceIndex = index % 120_000
            let probe = index % 2 == 0
                ? "\(33 + sourceIndex / 65_536).\((sourceIndex / 256) % 256).\(sourceIndex % 256).5"
                : "\(33 + sourceIndex / 65_536).\((sourceIndex / 256) % 256).\(sourceIndex % 256).200"
            if big.contains(probe) { hits += 1 } else { misses += 1 }
        }
        let lookupSeconds = Date().timeIntervalSince(lookupStart)
        checks.expect(hits == 100_000, "every address inside a /25 must hit, got \(hits)")
        checks.expect(misses == 100_000, "every address outside a /25 must miss, got \(misses)")
        if benchmark {
            checks.expect(lookupSeconds < 5, "200k lookups took \(lookupSeconds)s, which is not a sane lookup time")
        }
        checks.note(String(format: "200000 string lookups in %.3fs", lookupSeconds))

        // Bounded: the ceiling truncates instead of growing without limit.
        let bounded = IPBlocklistSet(entries: generatedEntries(5_000), limit: 1_000)
        checks.expect(bounded.rangeCount == 1_000, "the range ceiling must be enforced, got \(bounded.rangeCount)")
        checks.expect(bounded.truncated, "hitting the ceiling must be reported, not hidden")
        checks.expect(big.pfTableEntries().count == 120_000,
                      "a 120k feed must not be silently truncated in the pf anchor")
        checks.expect(big.pfTableEntries(limit: 50_000).count == 50_000,
                      "the pf table renderer must honor an explicit smaller bound")

        // No per-lookup allocation of the set. The typed path is the verdict
        // path's shape: parse once, then binary search.
        let addresses: [UInt32] = (0..<50_000).map { index in
            let a = UInt32(33 + index / 65_536)
            let b = UInt32((index / 256) % 256)
            let c = UInt32(index % 256)
            return (a << 24) | (b << 16) | (c << 8) | 5
        }
        var typedHits = 0
        let beforeTyped = mstats()
        for address in addresses where big.contains(ipv4: address) { typedHits += 1 }
        let afterTyped = mstats()
        let typedGrowth = Int(afterTyped.bytes_used) - Int(beforeTyped.bytes_used)
        checks.expect(typedHits == 50_000, "the typed lookup must agree with the textual one, got \(typedHits)")
        checks.expect(typedGrowth < 64 * 1024,
                      "50k typed lookups grew the heap by \(typedGrowth) bytes, so the lookup path is allocating")

        // Lookup cost must not scale with the set. Counted in binary-search
        // steps, not wall-clock time, so a busy machine cannot fail it
        // (issue #326). A bounded search over n ranges takes at most
        // floor(log2(n)) + 1 steps, whatever the probe.
        func maxSteps(_ count: Int) -> Int {
            count <= 0 ? 0 : (Int.bitWidth - count.leadingZeroBitCount)
        }
        let tiny = IPBlocklistSet(entries: generatedEntries(12))
        let missesV4: [UInt32] = [0, 1, 0x2100_0000 - 1, UInt32.max, 0x2100_0080, 0x2300_0000]
        var tinyWorst = 0
        var bigWorst = 0
        var bigTotal = 0
        var stepHits = 0
        for address in addresses + missesV4 {
            tinyWorst = max(tinyWorst, tiny.lookupProbes(ipv4: address).probes)
            let result = big.lookupProbes(ipv4: address)
            bigWorst = max(bigWorst, result.probes)
            bigTotal += result.probes
            if result.found { stepHits += 1 }
        }
        checks.expect(stepHits == 50_000, "the counting lookup must agree with the plain one, got \(stepHits)")
        checks.expect(tinyWorst <= maxSteps(tiny.rangeCount),
                      "a lookup over \(tiny.rangeCount) ranges took \(tinyWorst) steps, more than \(maxSteps(tiny.rangeCount))")
        checks.expect(bigWorst <= maxSteps(big.rangeCount),
                      "a lookup over \(big.rangeCount) ranges took \(bigWorst) steps, more than \(maxSteps(big.rangeCount)), which is not a bounded search")
        checks.expect(bigWorst >= maxSteps(big.rangeCount) - 1,
                      "a lookup over \(big.rangeCount) ranges took only \(bigWorst) steps, so the step counter is not counting")

        let v6Big = IPBlocklistSet(entries: (0..<4_096).map { String(format: "2001:db8:%x::/48", $0 * 2) })
        var v6Worst = 0
        var v6Hits = 0
        let v6Probes = ["::1", "2001:db7:ffff::1", "ffff::1"] + (0..<8_192).map { String(format: "2001:db8:%x::1", $0) }
        for text in v6Probes {
            if let probe = IPBlocklistAddress.ipv6(text) {
                let result = v6Big.lookupProbes(ipv6: probe)
                v6Worst = max(v6Worst, result.probes)
                if result.found { v6Hits += 1 }
            } else {
                checks.expect(false, "the IPv6 probe \(text) must parse")
            }
        }
        checks.expect(v6Big.rangeCount == 4_096, "distinct IPv6 /48s must stay distinct ranges, got \(v6Big.rangeCount)")
        checks.expect(v6Hits == 4_096, "every even IPv6 /48 probe must hit and every odd one miss, got \(v6Hits) hits")
        checks.expect(v6Worst >= maxSteps(v6Big.rangeCount) - 1,
                      "an IPv6 lookup over \(v6Big.rangeCount) ranges took only \(v6Worst) steps, so the step counter is not counting")
        checks.expect(v6Worst <= maxSteps(v6Big.rangeCount),
                      "an IPv6 lookup over \(v6Big.rangeCount) ranges took \(v6Worst) steps, more than \(maxSteps(v6Big.rangeCount))")
        checks.note("lookup steps: at most \(tinyWorst) over \(tiny.rangeCount) ranges, at most \(bigWorst) over \(big.rangeCount) ranges (\(String(format: "%.2f", Double(bigTotal) / Double(addresses.count + missesV4.count))) average), at most \(v6Worst) over \(v6Big.rangeCount) IPv6 ranges")

        checks.finish("real sources")
    }
}
SWIFT

printf 'ip blocklist harness: building from the real helper and shared sources\n'
# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

mkdir -p "$TMP/pf-syntax"
PF_SYNTAX_DIR="$TMP/pf-syntax" "$TMP/run"
"$TMP/run" --parser-memory

# Parse every rendered anchor with pf's own parser. `-n` loads nothing; it
# needs no root on macOS. Where pfctl cannot run at all (no pfctl, a sandbox
# without /dev/pf), the grammar checks above still ran.
PFCTL="${PFCTL:-/sbin/pfctl}"
printf 'pass out all\n' > "$TMP/pf-probe.conf"
if [[ -x "$PFCTL" ]] && "$PFCTL" -n -f "$TMP/pf-probe.conf" >/dev/null 2>&1; then
  parsed=0
  for conf in "$TMP"/pf-syntax/*.conf; do
    if ! out="$("$PFCTL" -n -f "$conf" 2>&1)"; then
      printf 'ip blocklist harness: FAIL: pfctl refuses the %s anchor:\n%s\n' "$(basename "$conf" .conf)" "$out" >&2
      exit 1
    fi
    parsed=$((parsed + 1))
  done
  # A failed write is an assertion failure above, so every anchor is here.
  [[ "$parsed" -gt 0 ]] || { printf 'ip blocklist harness: FAIL: no rendered anchor reached pfctl\n' >&2; exit 1; }
  printf 'ip blocklist harness: pfctl -n parsed all %d rendered anchors\n' "$parsed"
elif [[ "${CI:-}" == "true" ]]; then
  # CI runs on macOS, where pfctl -n must work: a runner that cannot run it
  # must not turn the parse check into a silent pass.
  printf 'ip blocklist harness: FAIL: pfctl -n cannot run on this CI runner, so no anchor was parsed\n' >&2
  exit 1
else
  printf 'ip blocklist harness: pfctl -n cannot run here; the grammar checks stand in for it\n'
fi

printf 'ip blocklist verification: PASS\n'
