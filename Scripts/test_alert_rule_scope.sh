#!/bin/bash
# Regression harness for #64, #223 and #224.
#
# A remembered alert decision for a destination with no host name must produce
# a rule that matches ONLY that address. The failure this guards against is
# silent: both destination tests in PreparedRule.matches are `if let`, so a rule
# carrying an empty host and no address loses both tests and degrades into
# "this process, any destination". An allow then grants far more than the user
# approved, and it looks like an ordinary per-destination rule in the UI.
#
# Compiled from the real Sources/Shared, so it fails if the matcher's treatment
# of an empty destination ever changes too.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("alert rule scope: PASS: \(what)")
    } else {
        print("alert rule scope: FAIL: \(what)")
        failures += 1
    }
}

func connection(host: String, ip: String, process: String = "/Applications/Demo.app/Contents/MacOS/Demo") -> Connection {
    Connection(pid: 501,
               processName: "Demo",
               processPath: process,
               processBundleId: "com.example.demo",
               remoteHost: host,
               remoteIP: ip,
               remotePort: 443,
               direction: .outgoing)
}

// The destination the user actually approved, and an unrelated one.
let approved = connection(host: "", ip: "203.0.113.10")
let unrelated = connection(host: "", ip: "198.51.100.77")

// The rule AppState.resolveAlert builds today for an address-only destination.
let fixed = Rule(processBundleId: approved.processBundleId,
                 processPath: approved.processPath,
                 processName: approved.processName,
                 remoteHost: nil,
                 remoteIP: approved.remoteIP,
                 remotePort: approved.remotePort,
                 direction: approved.direction,
                 action: .allow,
                 scope: .ip,
                 priority: 100)

let matcher = RuleMatcher()
check(matcher.matches(rule: fixed, connection: approved),
      "a remembered address-only decision matches the address it approved")
check(!matcher.matches(rule: fixed, connection: unrelated),
      "a remembered address-only decision does NOT match a different destination")
check(matcher.decision(for: approved, rules: [fixed], defaultMode: .alert) == .allow,
      "the approved destination is allowed by the remembered rule")
check(matcher.decision(for: unrelated, rules: [fixed], defaultMode: .alert) != .allow,
      "an unrelated destination is NOT allowed by the remembered rule")

// The exact shape of the bug: empty host, no address, address scope.
let broken = Rule(processBundleId: approved.processBundleId,
                  processPath: approved.processPath,
                  processName: approved.processName,
                  remoteHost: "",
                  remoteIP: nil,
                  remotePort: nil,
                  direction: approved.direction,
                  action: .allow,
                  scope: .ip,
                  priority: 100)
check(matcher.matches(rule: broken, connection: unrelated),
      "a rule with an empty destination really does match everything, which is why it must never be stored")

// #224: the extension reports an address-only flow with the address in BOTH
// fields. "This host" must store an address rule, and that rule must keep
// matching the address when a later flow to it carries a name.
func rememberedThisHost(_ c: Connection, action: RuleAction) -> Rule {
    let (host, ip) = c.rememberedHostDestination
    return Rule(processBundleId: c.processBundleId,
                processPath: c.processPath,
                processName: c.processName,
                remoteHost: host,
                remoteIP: ip,
                direction: c.direction,
                action: action,
                scope: host == nil ? .ip : .domain,
                priority: 100)
}
let numericFlow = connection(host: "203.0.113.10", ip: "203.0.113.10")
let numericDeny = rememberedThisHost(numericFlow, action: .deny)
check(numericDeny.remoteHost == nil && numericDeny.remoteIP == "203.0.113.10" && numericDeny.scope == .ip,
      "This host on an address-only flow stores an address rule (#224)")
let namedLater = connection(host: "api.example.com", ip: "203.0.113.10")
check(matcher.decision(for: namedLater, rules: [numericDeny], defaultMode: .silentAllow) == .deny,
      "the remembered address deny still blocks that address when a later flow carries a name (#224)")
check(matcher.decision(for: connection(host: "api.example.com", ip: "198.51.100.77"), rules: [numericDeny], defaultMode: .silentAllow) == .allow,
      "the remembered address deny does not block the same name at another address")
let v6Deny = rememberedThisHost(connection(host: "2001:db8::10", ip: "2001:db8::10"), action: .deny)
check(v6Deny.remoteHost == nil && v6Deny.remoteIP == "2001:db8::10" && v6Deny.scope == .ip,
      "an IPv6 address-only flow also stores an address rule")
let named = rememberedThisHost(connection(host: "api.example.com", ip: "203.0.113.10"), action: .allow)
check(named.remoteHost == "api.example.com" && named.remoteIP == nil && named.scope == .domain,
      "a flow with a real name still stores a host rule")
check(!matcher.matches(rule: named, connection: connection(host: "other.example.com", ip: "203.0.113.10")),
      "a host rule does not widen to every name sharing that address")
let ipOnlyIP = rememberedThisHost(connection(host: "", ip: "203.0.113.10"), action: .allow)
check(ipOnlyIP.remoteHost == nil && ipOnlyIP.remoteIP == "203.0.113.10",
      "a flow with an empty name still stores its address")

// And the guard that stops it being created at all.
let source = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
check(remembered(approved, .thisHost).map { $0.remoteIP == approved.remoteIP } == true,
      "the remembered rule carries the remote address")
check(remembered(connection(host: "", ip: ""), .thisHost) == nil,
      "a remembered rule with an empty destination is never stored")

// #223: "This address and port" needs both. A flow macOS reports with port 0
// (ICMP, or no port known) must not get it, because the rule it saved had no
// port and so covered the address on every port.
func flow(ip: String, port: Int) -> Connection {
    Connection(pid: 501, processName: "Demo",
               processPath: "/Applications/Demo.app/Contents/MacOS/Demo",
               processBundleId: "com.example.demo",
               remoteHost: "", remoteIP: ip, remotePort: port, direction: .outgoing)
}
// `rememberedRule` is what AppState.resolveAlert stores, so these run the real
// rule building rather than a copy of it.
func remembered(_ c: Connection, _ scope: AlertRememberScope, allow: Bool = false) -> Rule? {
    c.rememberedRule(scope: scope, allow: allow, profile: Profile.alwaysName, expiresAt: nil)
}

let withPort = flow(ip: "203.0.113.10", port: 443)
let portZero = flow(ip: "203.0.113.10", port: 0)
check(withPort.availableRememberScopes == [.anywhere, .thisHost, .thisAddressAndPort],
      "an address with a real port is offered all three scopes")
check(portZero.availableRememberScopes == [.anywhere, .thisHost],
      "an address with port 0 is NOT offered address and port")
check(!flow(ip: "203.0.113.10", port: 70000).availableRememberScopes.contains(.thisAddressAndPort),
      "a port outside 1...65535 is NOT offered address and port")
check(!flow(ip: "", port: 443).availableRememberScopes.contains(.thisAddressAndPort),
      "a port without an address is NOT offered address and port")
check(["0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0"].allSatisfy { !flow(ip: $0, port: 443).availableRememberScopes.contains(.thisAddressAndPort) },
      "the unspecified address, in any spelling, is NOT offered address and port")

// Port 0: no rule at all, where the old code saved the address with no port.
check(remembered(portZero, .thisAddressAndPort) == nil,
      "answering address and port for an alert with port 0 remembers nothing")
check(remembered(portZero, .thisAddressAndPort, allow: true) == nil,
      "the same holds for an allow")
let wideDeny = Rule(processBundleId: withPort.processBundleId,
                    processPath: withPort.processPath,
                    processName: withPort.processName,
                    remoteIP: withPort.remoteIP,
                    remotePort: nil,
                    direction: .outgoing, action: .deny, scope: .ip, priority: 100)
check(matcher.decision(for: withPort, rules: [wideDeny], defaultMode: .alert) == .deny,
      "a remembered address rule with no port really does deny every port, which is why port 0 must never produce one")
// A host-named flow with port 0 and an address: address and port has nothing
// to pin either, and it must not widen to the host.
let namedPortZero = Connection(pid: 501, processName: "Demo",
                               processPath: "/Applications/Demo.app/Contents/MacOS/Demo",
                               processBundleId: "com.example.demo",
                               remoteHost: "example.com", remoteIP: "203.0.113.10", remotePort: 0, direction: .outgoing)
check(remembered(namedPortZero, .thisAddressAndPort) == nil,
      "a named flow with port 0 does not widen address and port to the host")

// With a real pair, the rule is pinned to that address and port.
if let pinnedDeny = remembered(withPort, .thisAddressAndPort) {
    check(pinnedDeny.remoteIP == "203.0.113.10" && pinnedDeny.remotePort == 443 && pinnedDeny.remoteHost == nil,
          "an address-and-port answer stores that address and port")
    check(matcher.decision(for: withPort, rules: [pinnedDeny], defaultMode: .alert) == .deny,
          "an address-and-port deny blocks the port it was made for")
    check(matcher.decision(for: flow(ip: "203.0.113.10", port: 8443), rules: [pinnedDeny], defaultMode: .alert) != .deny,
          "an address-and-port deny does NOT block the same address on another port")
    check(matcher.decision(for: flow(ip: "203.0.113.11", port: 443), rules: [pinnedDeny], defaultMode: .alert) != .deny,
          "an address-and-port deny does NOT block another address on the same port")
} else {
    check(false, "an address with a real port produces an address-and-port rule")
}

// The other scopes keep their meaning.
check(remembered(portZero, .thisHost).map { $0.remoteIP == "203.0.113.10" && $0.remotePort == nil && $0.scope == .ip } == true,
      "This host for an address-only flow stores that address")
check(remembered(namedPortZero, .thisHost).map { $0.remoteHost == "example.com" && $0.remoteIP == nil && $0.scope == .domain } == true,
      "This host for a named flow stores the name")
check(remembered(withPort, .anywhere).map { $0.remoteHost == nil && $0.remoteIP == nil && $0.scope == .process } == true,
      "Anywhere stores the app with no destination")
let noApp = Connection(pid: 1, processName: "", processPath: "", remoteHost: "", remoteIP: "203.0.113.10", remotePort: 443, direction: .outgoing)
check(remembered(noApp, .anywhere).map { $0.remoteIP == "203.0.113.10" } == true,
      "Anywhere without an app identity narrows to the host")
check(remembered(flow(ip: "0.0.0.0", port: 443), .thisHost) == nil && remembered(flow(ip: "::", port: 443), .thisHost) == nil,
      "an unspecified destination remembers nothing")

// #880: allowing an app everywhere is Silent Allow for that app. It stops the
// questions and leaves every deny and ask rule the user made in force.
let browser = Connection(pid: 501, processName: "Demo",
                         processPath: "/Applications/Demo.app/Contents/MacOS/Demo",
                         processBundleId: "com.example.demo",
                         remoteHost: "new.example.com", remoteIP: "203.0.113.20", remotePort: 443, direction: .outgoing)
var tracker = browser
tracker.remoteHost = "ads.example.net"
let deniedBefore = remembered(tracker, .thisHost)!
let everywhere = browser.placingBelowOtherRules(remembered(browser, .anywhere, allow: true)!, stored: [deniedBefore])
// The store hands over the newest rule first at equal priority.
check(matcher.decision(for: browser, rules: [everywhere, deniedBefore], defaultMode: .alert) == .allow,
      "an app allowed everywhere is not asked about a new destination")
check(matcher.decision(for: tracker, rules: [everywhere, deniedBefore], defaultMode: .alert) == .deny,
      "a destination denied before stays denied when the app is allowed everywhere")
let askAlways = Rule(processBundleId: browser.processBundleId, processPath: browser.processPath,
                     processName: "Demo", direction: .outgoing, action: .ask, scope: .process, priority: 100)
let overAsk = browser.placingBelowOtherRules(remembered(browser, .anywhere, allow: true)!, stored: [askAlways])
check(matcher.decision(for: browser, rules: [overAsk, askAlways], defaultMode: .alert) == .allow,
      "an answer to an ask rule's own question still stops that question")
// A rule for the same destination stored while the question waited is not an ask.
for action in [true, false] {
    let meanwhile = remembered(browser, .thisHost, allow: action)!
    let after = browser.placingBelowOtherRules(remembered(browser, .anywhere, allow: true)!, stored: [meanwhile, deniedBefore])
    check(matcher.decision(for: tracker, rules: [after, meanwhile, deniedBefore], defaultMode: .alert) == .deny,
          "a stored \(action ? "allow" : "deny") for the same host does not make the new rule lift other denies")
}
// An ask rule that names only the bundle id the app claims raises a lower allow
// to a question, although the allow is the rule that matched (#351).
var claiming = browser
claiming.processBundleId = nil
claiming.claimedBundleId = "com.example.demo"
let askClaimed = Rule(processBundleId: "com.example.demo", processPath: nil, processName: "Demo",
                      direction: .outgoing, action: .ask, scope: .process, priority: 100)
check(matcher.decision(for: claiming, rules: [askClaimed], defaultMode: .silentAllow) == .ask,
      "the ask rule for the claimed bundle id asks")
let overClaimed = claiming.placingBelowOtherRules(remembered(claiming, .anywhere, allow: true)!, stored: [askClaimed])
check(matcher.decision(for: claiming, rules: [overClaimed, askClaimed], defaultMode: .alert) == .allow,
      "an answer stops the questions of an ask rule for a claimed bundle id")
let denyEverywhere = remembered(browser, .anywhere)!
check(browser.placingBelowOtherRules(denyEverywhere, stored: []).priority == denyEverywhere.priority
        && browser.placingBelowOtherRules(deniedBefore, stored: []).priority == deniedBefore.priority,
      "denies and narrower answers keep their priority")
let answeredInTerminal = try PendingAlertRuleFactory.rule(
    for: PendingAlertDescriptor(id: UUID(), connection: browser, expiresAt: Date().addingTimeInterval(60)),
    answer: PendingAlertAnswer(allow: true, scope: .process, remember: .forever),
    profile: Profile.alwaysName, stored: [deniedBefore])!
check(matcher.decision(for: browser, rules: [answeredInTerminal, deniedBefore], defaultMode: .alert) == .allow
        && matcher.decision(for: tracker, rules: [answeredInTerminal, deniedBefore], defaultMode: .alert) == .deny,
      "the same answer from the command line stops the questions and keeps the deny")
let claimedInTerminal = try PendingAlertRuleFactory.rule(
    for: PendingAlertDescriptor(id: UUID(), connection: claiming, expiresAt: Date().addingTimeInterval(60)),
    answer: PendingAlertAnswer(allow: true, scope: .process, remember: .forever),
    profile: Profile.alwaysName, stored: [askClaimed])!
check(matcher.decision(for: claiming, rules: [claimedInTerminal, askClaimed], defaultMode: .alert) == .allow,
      "the command line answer stops an ask rule for a claimed bundle id too")
check(source.contains("alert.connection.placingBelowOtherRules(remembered, stored: rules)"),
      "AppState stores the rule at that priority")

// The GUI is wired to it: AppState stores what rememberedRule returns and the
// dialog offers only availableRememberScopes, plus the host's domain levels
// when the bundled suffix list could be read.
check(source.contains("alert.connection.rememberedRule(scope: scope"),
      "AppState stores the rule rememberedRule builds")
let view = try String(contentsOfFile: CommandLine.arguments[2], encoding: .utf8)
check(view.contains("ForEach(availableScopes)") && view.contains("alert.connection.availableRememberScopes")
        && view.contains("alert.connection.rememberScopes(suffixes: suffixes)")
        && view.contains("scope: effectiveScope"),
      "the alert only offers and answers with the scopes the connection can have")
check(remembered(numericFlow, .thisHost).map { $0.remoteHost == nil && $0.remoteIP == "203.0.113.10" && $0.scope == .ip } == true,
      "the real This host answer for an address-only flow stores an address rule (#224)")
check(remembered(namedLater, .thisHost).map { $0.remoteHost == "api.example.com" && $0.remoteIP == nil && $0.scope == .domain } == true,
      "the real This host answer for a named flow stores the name (#224)")

if failures > 0 {
    print("alert rule scope verification: FAILED (\(failures))")
    exit(1)
}
print("alert rule scope verification: PASS")
SWIFT

SHARED=()
while IFS= read -r file; do SHARED+=("$file"); done < <(find "$ROOT/Sources/Shared" -name '*.swift' | sort)

xcrun swiftc -O \
    -sdk "$(xcrun --show-sdk-path)" \
    -target arm64-apple-macos13.0 \
    -o "$WORK/harness" \
    "$WORK/main.swift" "${SHARED[@]}" \
    -lsqlite3

"$WORK/harness" "$ROOT/Sources/GUI/ViewModels/AppState.swift" "$ROOT/Sources/GUI/Views/ConnectionAlert.swift"
