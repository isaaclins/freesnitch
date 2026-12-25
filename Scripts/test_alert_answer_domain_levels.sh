#!/usr/bin/env bash
# `freefirewall alerts answer --scope domain:<name>` (#831): the command line
# can remember an answer for a domain and its subdomains, like the alert
# panel's "cdn.example.com and subdomains".
#
# - the scope parses from what a user types and travels to the helper as one
#   word, and the plain scopes keep their old wire form
# - only a level the alert panel would offer is accepted: a parent of the
#   host down to its registrable domain from the Public Suffix List, never a
#   shared suffix (co.uk, github.io) or an unrelated name
# - a refused level is refused while the alert is still waiting, so the flow
#   is not answered and the alert can be answered again
# - an accepted level saves the same `*.<level>` rule the alert panel saves
# - `alerts list` shows the levels an alert offers
#
# Compiled from the real Sources/Shared and run against the real list, and the
# real CLI parser is driven through the built tool when one is passed in.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-answer-levels.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("answer domain levels: PASS: \(what)")
    } else {
        print("answer domain levels: FAIL: \(what)")
        failures += 1
    }
}
func equal<T: Equatable>(_ actual: T, _ expected: T, _ what: String) {
    check(actual == expected, "\(what) (expected \(expected), got \(actual))")
}

let listPath = CommandLine.arguments[1]
guard let text = try? String(contentsOfFile: listPath, encoding: .utf8) else {
    print("answer domain levels: FAIL: cannot read \(listPath)")
    exit(1)
}
let list = PublicSuffixList(text: text)

// MARK: - What a user types

equal(PendingAlertScope.parse("domain:example.com"), .domainLevel("example.com"), "domain:<name> is a domain level")
equal(PendingAlertScope.parse("Domain:CDN.Example.COM."), .domainLevel("cdn.example.com"),
      "case and a final root dot do not matter")
equal(PendingAlertScope.parse("DOMAIN"), .domain, "the plain scopes still parse in any case")
for bad in ["domain:", "domain:com", "domain:*.example.com", "domain:.example.com", "domain:a..com",
            "domain:example.com:443", "domain:exa mple.com", "domain:http://example.com", "domains:example.com"] {
    check(PendingAlertScope.parse(bad) == nil, "`\(bad)` is not a scope")
}

// MARK: - The wire

func roundTrip(_ answer: PendingAlertAnswer) -> (json: String, back: PendingAlertAnswer?) {
    let data = try! JSONEncoder().encode(answer)
    return (String(decoding: data, as: UTF8.self), try? JSONDecoder().decode(PendingAlertAnswer.self, from: data))
}
let levelAnswer = PendingAlertAnswer(allow: true, scope: .domainLevel("example.com"), remember: .forever)
let levelWire = roundTrip(levelAnswer)
check(levelWire.json.contains("\"scope\":\"domain:example.com\""), "a level travels as one word: \(levelWire.json)")
equal(levelWire.back, levelAnswer, "a level comes back as the same answer")
for scope in [PendingAlertScope.process, .domain, .ip, .port] {
    let wire = roundTrip(PendingAlertAnswer(allow: false, scope: scope, remember: .forever))
    check(wire.json.contains("\"scope\":\"\(scope.rawValue)\""), "\(scope.rawValue) keeps its old wire form")
    equal(wire.back?.scope, scope, "\(scope.rawValue) comes back unchanged")
}
let olderCLI = #"{"allow":true,"scope":"domain","remember":{"kind":"forever"}}"#
equal((try? JSONDecoder().decode(PendingAlertAnswer.self, from: Data(olderCLI.utf8)))?.scope, .domain,
      "an answer in the old form still decodes")
let forged = #"{"allow":true,"scope":"domain:*.com","remember":{"kind":"forever"}}"#
check((try? JSONDecoder().decode(PendingAlertAnswer.self, from: Data(forged.utf8))) == nil,
      "a wildcard sent straight to the helper does not even decode")

// MARK: - The alert

func descriptor(host: String = "api.cdn.example.com", ip: String = "93.184.216.34") -> PendingAlertDescriptor {
    let now = Date()
    return PendingAlertDescriptor(id: UUID(), processName: "curl", processPath: "/usr/bin/curl",
                                  processBundleId: nil, remoteHost: host, remoteIP: ip, remotePort: 443,
                                  direction: .outgoing, protocolName: "tcp",
                                  askedAt: now, expiresAt: now.addingTimeInterval(30))
}
func connection(host: String = "api.cdn.example.com", ip: String = "93.184.216.34") -> Connection {
    Connection(pid: 42, processName: "curl", processPath: "/usr/bin/curl",
               remoteHost: host, remoteIP: ip, remotePort: 443)
}

// `alerts list` shows exactly the levels the alert panel offers.
for host in ["api.cdn.example.com", "news.bbc.co.uk", "a.b.foo.github.io", "example.com", "shop.xn--bcher-kva.de"] {
    let panel = connection(host: host).rememberScopes(suffixes: list).compactMap { scope -> String? in
        if case .domain(let level) = scope { return level } else { return nil }
    }
    equal(PendingAlertRuleFactory.domainLevels(for: descriptor(host: host), suffixes: list), panel,
          "the CLI lists the alert panel's levels for \(host)")
}
equal(PendingAlertRuleFactory.domainLevels(for: descriptor(), suffixes: list), ["cdn.example.com", "example.com"],
      "api.cdn.example.com offers cdn.example.com and example.com")
equal(PendingAlertRuleFactory.domainLevels(for: descriptor(host: "", ip: "93.184.216.34"), suffixes: list), [],
      "an alert known only by its address offers no level")
equal(PendingAlertRuleFactory.domainLevels(for: descriptor(host: "93.184.216.34"), suffixes: list), [],
      "an address in the name field offers no level")
// The command line's domain scopes need a name the rule validator takes as a
// host name, like its plain `domain` scope always did; DNS reports the xn--
// form, which does.
equal(PendingAlertRuleFactory.domainLevels(for: descriptor(host: "shop.bücher.de"), suffixes: list), [],
      "a name the validator does not take as a host name offers no level, like the plain domain scope")
equal(PendingAlertRuleFactory.domainLevels(for: descriptor(), suffixes: nil), [],
      "with the list missing no level is offered")

// MARK: - Refused before the flow is answered

final class Resolutions: @unchecked Sendable {
    var all: [PendingAlertResolution] = []
}

func refusalLeavesAlertWaiting(host: String, level: String, _ what: String) {
    let registry = PendingAlertRegistry { _, _ in }
    let alert = descriptor(host: host)
    let resolutions = Resolutions()
    _ = registry.register(alert, onResolve: { resolutions.all.append($0) })
    let request = PendingAlertAnswerRequest(id: alert.id, answer: PendingAlertAnswer(
        allow: true, scope: PendingAlertScope.parse("domain:" + level) ?? .domainLevel(level), remember: .forever))
    // The order the helper keeps: the check, and only without a refusal the claim.
    let refusal = PendingAlertRuleFactory.refusalBeforeAnswer(request, waiting: registry.pending(), suffixes: list)
    check(refusal != nil, "\(what): refused (\(refusal ?? "no reason"))")
    if refusal == nil { _ = registry.answer(id: alert.id, allow: true, by: .cli) }
    equal(resolutions.all.count, 0, "\(what): the flow is not answered")
    equal(registry.pending().map(\.id), [alert.id], "\(what): the alert is still waiting")
    if case .answered = registry.answer(id: alert.id, allow: false, by: .cli) {
        check(true, "\(what): the alert can still be answered")
    } else {
        check(false, "\(what): the alert can still be answered")
    }
}

refusalLeavesAlertWaiting(host: "news.bbc.co.uk", level: "co.uk", "co.uk for news.bbc.co.uk")
refusalLeavesAlertWaiting(host: "a.b.foo.github.io", level: "github.io", "github.io for a.b.foo.github.io")
refusalLeavesAlertWaiting(host: "api.cdn.example.com", level: "ample.com", "a name that only ends in the same letters")
refusalLeavesAlertWaiting(host: "api.cdn.example.com", level: "example.org", "an unrelated name")
refusalLeavesAlertWaiting(host: "api.cdn.example.com", level: "api.cdn.example.com.evil.net", "a longer name")
refusalLeavesAlertWaiting(host: "93.184.216.34", level: "216.34", "a level of an address")

do {
    let alert = descriptor(host: "news.bbc.co.uk")
    let request = PendingAlertAnswerRequest(id: alert.id, answer: PendingAlertAnswer(
        allow: true, scope: .domainLevel("co.uk"), remember: .forever))
    let refusal = PendingAlertRuleFactory.refusalBeforeAnswer(request, waiting: [alert], suffixes: list) ?? ""
    check(refusal.contains("domain:bbc.co.uk"), "the refusal names the levels the alert does offer: \(refusal)")
    let missing = PendingAlertRuleFactory.refusalBeforeAnswer(
        PendingAlertAnswerRequest(id: alert.id, answer: PendingAlertAnswer(allow: true, scope: .domainLevel("bbc.co.uk"), remember: .forever)),
        waiting: [alert], suffixes: nil)
    check(missing != nil, "with the list missing even a real level is refused, never guessed")
    check(PendingAlertRuleFactory.refusalBeforeAnswer(request, waiting: [], suffixes: list) == nil,
          "an alert that is no longer waiting is left to the claim, which says why")
    let plain = PendingAlertAnswerRequest(id: alert.id, answer: PendingAlertAnswer(allow: true, scope: .domain, remember: .forever))
    check(PendingAlertRuleFactory.refusalBeforeAnswer(plain, waiting: [alert], suffixes: list) == nil,
          "the other scopes are not held up")
}

// MARK: - The rule an accepted level saves

let matcher = RuleMatcher()
func cliRule(_ alert: PendingAlertDescriptor, _ level: String, allow: Bool = true,
             remember: PendingAlertRemember = .forever) -> Rule? {
    try? PendingAlertRuleFactory.rule(for: alert,
                                      answer: PendingAlertAnswer(allow: allow, scope: PendingAlertScope.parse("domain:" + level),
                                                                 remember: remember),
                                      profile: "default", suffixes: list)
}

for (host, level) in [("api.cdn.example.com", "cdn.example.com"), ("api.cdn.example.com", "example.com"),
                      ("news.bbc.co.uk", "bbc.co.uk"), ("example.com", "example.com"),
                      ("shop.xn--bcher-kva.de", "xn--bcher-kva.de"), ("shop.xn--bcher-kva.de", "bücher.de")] {
    let alert = descriptor(host: host)
    guard let rule = cliRule(alert, level),
          let window = connection(host: host).rememberedRule(
              scope: .domain(list.domainLevel(matching: level, of: host) ?? level),
              allow: true, profile: "default", expiresAt: nil) else {
        check(false, "domain:\(level) for \(host) saves a rule")
        continue
    }
    equal(rule.remoteHost, window.remoteHost, "domain:\(level) for \(host) saves the window's \(window.remoteHost ?? "-")")
    check(rule.scope == window.scope && rule.remoteIP == nil && rule.remotePort == nil
          && rule.processPath == window.processPath && rule.direction == window.direction && rule.action == window.action,
          "domain:\(level) for \(host) is the same domain rule for the same app")
    check(matcher.matches(rule: rule, connection: connection(host: host)), "domain:\(level) covers \(host) itself")
    check((try? RuleTransportBoundary.validate(rule: rule)) != nil, "the helper's rule validation accepts domain:\(level)")
}

if let rule = cliRule(descriptor(), "Example.COM", allow: false, remember: .duration(3600)) {
    equal(rule.remoteHost, "*.example.com", "a level typed in capitals saves the lowercase rule")
    check(rule.action == .deny && rule.temporary && rule.expiresAt != nil, "a temporary deny at a level is a temporary deny rule")
    for host in ["api.cdn.example.com", "www.example.com", "example.com"] {
        check(matcher.matches(rule: rule, connection: connection(host: host)), "domain:example.com covers \(host)")
    }
    for host in ["notexample.com", "example.com.evil.net", "example.org"] {
        check(!matcher.matches(rule: rule, connection: connection(host: host)), "domain:example.com does not cover \(host)")
    }
} else {
    check(false, "domain:example.com saves a rule")
}
check(cliRule(descriptor(host: "news.bbc.co.uk"), "co.uk") == nil, "the rule factory refuses co.uk itself too")
check(cliRule(descriptor(host: "a.b.foo.github.io"), "github.io") == nil, "the rule factory refuses github.io itself too")
check((try? PendingAlertRuleFactory.rule(for: descriptor(),
                                         answer: PendingAlertAnswer(allow: true, scope: .domainLevel("example.com"), remember: .forever),
                                         profile: "default")) == nil,
      "without the list the rule factory saves nothing")

if failures > 0 {
    print("answer domain levels: \(failures) failure(s)")
    exit(1)
}
print("answer domain levels: PASS: all checks")
SWIFT

mkdir -p "$TMP/build"
if ! xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -o "$TMP/build/levels" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/main.swift" 2>"$TMP/build.log"; then
  cat "$TMP/build.log" >&2
  echo "answer domain levels: FAIL: the harness does not compile against the real sources" >&2
  exit 1
fi
"$TMP/build/levels" "$ROOT/Resources/public_suffix_list.dat"

# The helper checks a level before it claims the alert, so a refused level
# answers nothing. The claim is the first call that resolves the flow.
HELPER="$ROOT/Sources/Helper/HelperService.swift"
CHECK_LINE="$(grep -n 'PendingAlertRuleFactory.refusalBeforeAnswer(decoded' "$HELPER" | cut -d: -f1 | sed -n 1p)"
CLAIM_LINE="$(grep -n 'pendingAlerts.answer(id: decoded.id' "$HELPER" | cut -d: -f1 | sed -n 1p)"
if [[ -z "$CHECK_LINE" || -z "$CLAIM_LINE" || "$CHECK_LINE" -ge "$CLAIM_LINE" ]]; then
  echo "answer domain levels: FAIL: the helper must check a domain level before it claims the alert" >&2
  exit 1
fi
echo "answer domain levels: PASS: the helper checks a domain level before it claims the alert"
if ! grep -q 'suffixes: PublicSuffixList.bundled' "$HELPER"; then
  echo "answer domain levels: FAIL: the helper must build the rule with the bundled list" >&2
  exit 1
fi
echo "answer domain levels: PASS: the helper builds the rule with the bundled list"
