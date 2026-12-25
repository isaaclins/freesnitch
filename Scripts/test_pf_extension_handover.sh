#!/usr/bin/env bash
# Harness for the denies pf leaves to the network extension (issue #181).
#
# pf can't tell apps, hostnames or questions apart, so a deny for every app
# behind such a rule blocks what the user allowed. Compiled from the real
# helper and shared sources, this checks that:
#
#   1. A deny the extension enforces is left out of the anchor when an allow
#      or ask rule ahead of it, which pf can't follow, may cover the same
#      traffic, and only then. Any other deny stays in.
#   2. Over many generated rule sets, the rendered anchor never blocks a new
#      connection that the matcher allows or asks about, and a deny pf leaves
#      out is enforced by the extension even when that holds older rules.
#   3. A change of what the app reports reloads a loaded anchor, only when it
#      changes the anchor, and never loads one while enforcement is off.
#   4. The app reports a dropped link as nothing, not as "not filtering", tells
#      a restarted helper what it knows before enforcement goes on, and says the
#      extension is not filtering wherever it finds the filter off.
#
# pfctl is a stub that logs its arguments and every path is a scratch file, so
# nothing here touches the real pf or /etc.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-pf-handover.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/pfctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PF_STUB_LOG"
STUB
chmod +x "$TMP/pfctl"
printf 'anchor "puresnitch"\nload anchor "puresnitch" from "%s"\n' "$TMP/puresnitch" > "$TMP/pf.conf"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

var failures = 0
var passed = 0
func expect(_ condition: Bool, _ message: @autoclosure () -> String) {
    if condition { passed += 1; return }
    failures += 1
    if failures <= 10 { FileHandle.standardError.write(Data("pf handover harness: FAIL: \(message())\n".utf8)) }
}

struct Packet {
    var incoming: Bool
    var address: String
    var port: Int
}

/// What pf does with the first packet of a TCP connection: the last matching
/// line decides, a quick one at once, and no match passes. An unknown line
/// stops the harness, so it can't silently ignore one.
func pfBlocks(_ anchor: String, _ packet: Packet) -> Bool {
    var blocked = false
    for line in anchor.split(separator: "\n") where !line.hasPrefix("#") && !line.hasPrefix("set ") {
        var words = line.replacingOccurrences(of: "{ tcp udp }", with: "both").split(separator: " ").map(String.init)
        let block = words.removeFirst() == "block"
        let incoming = words.removeFirst() == "in"
        // Written for connections already open (#935): `flags /S` never matches
        // the SYN that opens one, so only a pass out for TCP may carry it.
        if line.contains(" flags /S ") {
            let tail = line.components(separatedBy: " flags /S ").last!
            precondition(!block && !incoming && line.contains(" proto tcp ")
                         && ["no state", "no state tag freesnitch_app_allow"].contains(tail), "unknown pf line: \(line)")
            continue
        }
        let quick = words.first == "quick"
        if quick { words.removeFirst() }
        precondition(words.removeFirst() == "proto", "unknown pf line: \(line)")
        let proto = words.removeFirst()
        precondition(words.removeFirst() == (incoming ? "from" : "to"), "unknown pf line: \(line)")
        let host = words.removeFirst()
        var port: Int?
        if words.first == "port" { port = Int(words[1])!; words.removeFirst(2) }
        precondition(words.isEmpty || words == ["flags", "S/SA"] || words.first == "tag", "unknown pf line: \(line)")
        guard incoming == packet.incoming, proto != "udp",
              host == "any" || PFHostValidator.Network(host)!.overlaps(PFHostValidator.Network(packet.address)!),
              port == nil || port == packet.port else { continue }
        blocked = block
        if quick { break }
    }
    return blocked
}

func held(_ rules: [Rule]) -> [Rule] { ExtensionHeldRules.accepted(rules) }

struct Seeded: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

@main
struct Verify {
    static func main() throws {
        let env = ProcessInfo.processInfo.environment
        let pf = PFManager(anchorPath: env["PF_ANCHOR"]!, pfctl: env["PF_STUB"]!, pfConfPath: env["PF_CONF"]!)
        let net = "203.0.113.0/24"
        let deny = Rule(remoteIP: net, direction: .any, action: .deny, scope: .ip, priority: 50)

        func blocks(_ rules: [Rule], filtering: Bool, _ text: String = net) -> Bool {
            pf.renderAnchor(rules: rules, extensionRules: filtering ? held(rules) : [])
                .split(separator: "\n").contains { $0.hasPrefix("block") && $0.contains(text) }
        }

        // 1. The cases the issue names, each ahead of the deny.
        let ahead: [(String, Rule)] = [
            ("an app's allow", Rule(processPath: "/Applications/Firefox.app", remoteIP: "203.0.113.7", action: .allow, scope: .ip)),
            ("an app's allow for anywhere", Rule(processBundleId: "org.mozilla.firefox", action: .allow, scope: .process)),
            ("an allow for everything", Rule(action: .allow, scope: .ip)),
            ("a hostname allow", Rule(remoteHost: "example.com", action: .allow, scope: .domain)),
            ("an allow with a hostname and an address", Rule(remoteHost: "example.com", remoteIP: "203.0.113.7", action: .allow, scope: .ip)),
            ("an octet wildcard allow", Rule(remoteIP: "203.0.*", action: .allow, scope: .ip)),
            ("an ask rule", Rule(remoteIP: "203.0.113.7", action: .ask, scope: .ip)),
            ("an incoming allow with only a port", Rule(remotePort: 443, direction: .incoming, action: .allow, scope: .port)),
        ]
        for (name, rule) in ahead {
            expect(!blocks([deny, rule], filtering: true), "\(name) is overridden by a lower-priority deny in pf")
            expect(blocks([deny, rule], filtering: false), "without the extension, \(name) takes a deny out of pf")
            var below = rule
            below.priority = 10
            expect(blocks([deny, below], filtering: true), "\(name) behind the deny takes it out of pf")
            var off = rule
            off.enabled = false
            expect(blocks([deny, off], filtering: true), "\(name), turned off, takes the deny out of pf")
            var expired = rule
            expired.expiresAt = Date(timeIntervalSinceNow: -60)
            expect(blocks([deny, expired], filtering: true), "\(name), expired, takes the deny out of pf")
        }

        // Denies nothing ahead of them can reach stay, as do the ones pf gets
        // right because the allow ahead is written exactly.
        let staying: [(String, Rule, Rule)] = [
            ("an every-app allow", Rule(remoteIP: "203.0.113.7", action: .allow, scope: .ip), deny),
            ("another address", Rule(processPath: "/Applications/A.app", remoteIP: "198.51.100.7", action: .allow, scope: .ip), deny),
            ("another wildcard", Rule(remoteIP: "198.51.*", action: .allow, scope: .ip), deny),
            ("the other address family", Rule(remoteIP: "2001:db8::/32", action: .ask, scope: .ip), deny),
            ("another port", Rule(processPath: "/Applications/A.app", remotePort: 443, action: .allow, scope: .port),
             Rule(remoteIP: net, remotePort: 80, action: .deny, scope: .ip, priority: 50)),
            ("the other direction", Rule(processPath: "/Applications/A.app", direction: .incoming, action: .allow, scope: .process),
             Rule(remoteIP: net, direction: .outgoing, action: .deny, scope: .ip, priority: 50)),
            ("an app's deny", Rule(processPath: "/Applications/A.app", action: .deny, scope: .process), deny),
        ]
        for (name, first, second) in staying {
            expect(blocks([first, second], filtering: true), "\(name) ahead takes an unrelated deny out of pf")
        }

        // 2. pf against the matcher.
        var random = Seeded(state: 181)
        let addresses = ["203.0.113.7", "203.0.113.90", "203.0.114.7", "198.51.100.7", "2001:db8::7"]
        let ruleAddresses = ["203.0.113.7", net, "203.0.0.0/16", "203.0.113.*", "203.*", "198.51.100.7", "2001:db8::/32", "0.0.0.0/0"]
        let hosts = ["example.com", "*.example.com", "203.0.113.7", net]
        let ports = [443, 80]
        let matcher = RuleMatcher()
        var blockedByPF = 0
        var leftToStale = 0
        for round in 0..<4000 {
            let rules = (0..<Int.random(in: 2...6, using: &random)).map { _ -> Rule in
                Rule(processPath: Int.random(in: 0..<3, using: &random) == 0 ? "/Applications/A.app" : nil,
                     remoteHost: Int.random(in: 0..<4, using: &random) == 0 ? hosts.randomElement(using: &random) : nil,
                     remoteIP: Bool.random(using: &random) ? ruleAddresses.randomElement(using: &random) : nil,
                     remotePort: Int.random(in: 0..<3, using: &random) == 0 ? (ports + [0]).randomElement(using: &random) : nil,
                     direction: [.any, .outgoing, .incoming].randomElement(using: &random)!,
                     action: [.deny, .deny, .allow, .ask].randomElement(using: &random)!,
                     scope: .ip, priority: [10, 50, 100].randomElement(using: &random)!)
            }
            let anchor = pf.renderAnchor(rules: rules, extensionRules: held(rules))
            // An extension on older rules: some are gone, some changed since.
            // What pf blocks on its own for an every-app deny must still be
            // blocked by pf or by the extension.
            let older = rules.compactMap { rule -> Rule? in
                var copy = rule
                switch Int.random(in: 0..<8, using: &random) {
                case 0: return nil
                case 1: copy.priority = 75
                case 2: copy.action = .allow
                default: break
                }
                return copy
            } + (Bool.random(using: &random) ? [Rule(remoteIP: ruleAddresses.randomElement(using: &random), direction: .any,
                                                     action: .allow, scope: .ip, priority: 100)] : [])
            let alone = pf.renderAnchor(rules: rules)
            let stale = pf.renderAnchor(rules: rules, extensionRules: held(older))
            let current = PreparedRuleSet(rules: rules)
            for incoming in [false, true] {
                for address in addresses {
                    for port in ports {
                        let packet = Packet(incoming: incoming, address: address, port: port)
                        if pfBlocks(alone, packet), !pfBlocks(stale, packet) {
                            for app in ["/Applications/A.app/Contents/MacOS/A", "/usr/bin/curl"] {
                                for host in ["", "example.com"] {
                                    let flow = Connection(pid: 1, processName: "p", processPath: app, remoteHost: host,
                                                          remoteIP: address, remotePort: port,
                                                          direction: incoming ? .incoming : .outgoing)
                                    let id = matcher.explainedDecision(for: flow, prepared: current, defaultMode: .silentAllow).matchedRuleID
                                    // Only a deny pf writes: one it never could (for an
                                    // app, a hostname or everything) was the extension's before.
                                    guard let rule = rules.first(where: { $0.id == id }), rule.action == .deny,
                                          pfBlocks(pf.renderAnchor(rules: [rule]), packet) else { continue }
                                    leftToStale += 1
                                    expect(matcher.decision(for: flow, rules: older, defaultMode: .silentAllow) == .deny,
                                           "round \(round): neither pf nor an extension on older rules blocks \(address):\(port) \(host) for \(app)\n\(stale)")
                                }
                            }
                        }
                        guard pfBlocks(anchor, packet) else { continue }
                        blockedByPF += 1
                        for app in ["/Applications/A.app/Contents/MacOS/A", "/usr/bin/curl"] {
                            for host in ["", "example.com", "api.example.com"] {
                                let flow = Connection(pid: 1, processName: "p", processPath: app, remoteHost: host,
                                                      remoteIP: address, remotePort: port,
                                                      direction: incoming ? .incoming : .outgoing)
                                expect(matcher.decision(for: flow, rules: rules, defaultMode: .silentAllow) == .deny,
                                       "round \(round): pf blocks \(address):\(port) \(host) for \(app), which the rules let through\n\(anchor)")
                            }
                        }
                    }
                }
            }
        }
        expect(blockedByPF > 1000, "the generated rules hardly block anything in pf (\(blockedByPF)), so they prove nothing")

        expect(leftToStale > 1000, "pf left hardly anything to an extension on older rules (\(leftToStale)), so that proves nothing")

        // 3. Loading.
        let log = env["PF_STUB_LOG"]!
        func loads() -> Int {
            ((try? String(contentsOfFile: log, encoding: .utf8)) ?? "").split(separator: "\n").filter { $0.hasPrefix("-a puresnitch -f") }.count
        }
        func fileBlocks(_ text: String = "") -> Bool {
            ((try? String(contentsOfFile: env["PF_ANCHOR"]!, encoding: .utf8)) ?? "")
                .split(separator: "\n").contains { $0.hasPrefix("block ") && (text.isEmpty || $0.contains(text)) }
        }
        let rules = [ahead[1].1, deny]
        try pf.applyRules(rules)
        expect(try !pf.setExtensionRules(held(rules)) && loads() == 0, "a report loaded the anchor while enforcement is off")
        try pf.install(rules: rules)
        expect(!fileBlocks(), "turning enforcement on forgot that the extension filters")
        expect(try !pf.setExtensionRules(held(rules)) && loads() == 1, "an unchanged report reloads the anchor")
        expect(try pf.setExtensionRules([]) && loads() == 2 && fileBlocks(),
               "once the extension stops filtering, the deny must come back to pf")
        expect(try pf.setExtensionRules(held(rules)) && loads() == 3 && !fileBlocks(),
               "once the extension filters, the deny must leave pf")
        // The app is closed and the network switches the profile, or the
        // extension refuses the new policy: it still holds the old rules, so
        // a deny it never accepted has to stay in pf.
        var other = Rule(remoteIP: "198.51.100.0/24", action: .deny, scope: .ip, priority: 50)
        try pf.applyRules([ahead[1].1, deny, other])
        expect(fileBlocks(other.remoteIP!) && !fileBlocks(net), "a deny the extension never accepted left pf")
        var edited = deny
        edited.remotePort = 443
        try pf.applyRules([ahead[1].1, edited])
        expect(fileBlocks(), "an edited deny left pf before the extension accepted the edit")
        // A deny of every profile, behind an allow only the old profile has:
        // the extension would still let that traffic through.
        let profileAllow = Rule(remoteIP: "203.0.113.9", action: .allow, scope: .ip)
        try pf.setExtensionRules(held([profileAllow, ahead[1].1, deny]))
        try pf.applyRules([profileAllow, ahead[1].1, deny])
        expect(!fileBlocks(), "a deny the extension enforces stayed in pf")
        try pf.applyRules([ahead[1].1, deny])
        expect(fileBlocks(), "a deny the extension overrides with an old profile's allow left pf")
        try pf.setExtensionRules(held(rules))
        // The report survives the trip between the two processes.
        other.expiresAt = Date(timeIntervalSince1970: 4_000_000_000.123456)
        let sent = held([deny, edited, other])
        expect(try FreeSnitchWireCodec.decode([Rule].self, from: FreeSnitchWireCodec.encode(sent)) == sent,
               "the report changes on its way to the helper")
        try pf.applyRules([deny])
        let before = loads()
        expect(fileBlocks(), "a deny with nothing ahead of it left pf")
        expect(try !pf.setExtensionRules([]) && loads() == before, "a report that changes nothing reloads the anchor")
        try pf.uninstall()

        // A temporary ask rule keeps a deny out only until it expires.
        let now = Date()
        let ask = Rule(remoteIP: "203.0.113.7", action: .ask, scope: .ip, expiresAt: now.addingTimeInterval(60))
        expect(PFManager.nextExpiry(of: [ask, deny], after: now, extensionFiltering: true) == ask.expiresAt,
               "the anchor is not rendered again when a temporary ask rule expires")

        // 4. What the app reports.
        func report(_ holds: Bool, _ answered: Bool, _ gaveUp: Bool) -> Bool? {
            ExtensionFilteringReport.decide(holdsRules: holds, answered: answered, gaveUpReconnecting: gaveUp)
        }
        expect(report(true, false, false) == true, "an extension with rules is not reported")
        expect(report(false, false, false) == nil, "a dropped link is reported as not filtering")
        expect(report(false, false, true) == false, "a link given up on is not reported")
        expect(report(false, true, false) == false, "an extension that refused its first rules is reported as filtering")

        guard failures == 0 else { exit(1) }
        print("pf handover harness: real sources: \(passed) assertions PASS")
    }
}
SWIFT

fail() { printf 'pf handover harness: FAIL: %s\n' "$1" >&2; exit 1; }
function_body() { awk -v sig="$2" 'index($0, sig) {a=1} a {print} a && /^    }$/ {exit}' "$1"; }
STATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
MANAGER="$ROOT/Sources/GUI/App/SystemExtensionManager.swift"
function_body "$STATE" 'func bootstrap()' \
  | awk '/helper.setExtensionRules\(extensionPolicy\)/ {seen=1} /setEnforcementEnabled\(true\)/ {ok=seen} END {exit !ok}' \
  || fail "a helper that restarted turns enforcement on without hearing that the extension filters"
grep -Fq 'private var extensionPolicy: [Rule]?' "$STATE" \
  || fail "a relaunched app claims to know what the extension holds"
function_body "$STATE" 'func syncSharedRules()' \
  | grep -F 'if status.isReady { self.acceptedRules = ExtensionHeldRules.accepted(snapshot.rules) }' >/dev/null \
  || fail "denies count as held without the extension having accepted them"
for fn in 'private func showNotFiltering(' 'private func apply(_ change'; do
  function_body "$MANAGER" "$fn" | grep -F 'state?.setExtensionFiltering(false)' >/dev/null \
    || fail "$fn finds the filter off without telling the helper"
done
function_body "$MANAGER" 'private func reportFiltering(' | grep -F 'guard filterConfigurationActive, ' >/dev/null \
  || fail "the app reports on the extension before it has seen the filter on"

printf 'pf handover harness: building from the real helper and shared sources\n'
# shellcheck disable=SC2046
xcrun swiftc -Onone -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

PF_ANCHOR="$TMP/puresnitch" PF_STUB="$TMP/pfctl" PF_STUB_LOG="$TMP/pfctl.log" PF_CONF="$TMP/pf.conf" "$TMP/run"

printf 'pf handover verification: PASS\n'
