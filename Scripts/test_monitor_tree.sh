#!/usr/bin/env bash
# Live monitor tree verification (issue #62).
#
# The harness is compiled from the shipping Sources/GUI/Views/MonitorTree.swift
# and Sources/Shared, never from a copy, so the grouping, ordering, rollup and
# bounding properties are proven on the code that runs.
#
# What is proven here:
#   * ordering is by arrival and by nothing else: identical trees from shuffled
#     input, and no movement when traffic counts change
#   * rollups on a parent row equal the sum of every connection of that app,
#     including destinations that were bounded out of a row
#   * output is bounded per app and per snapshot, and says how much it hid
#   * a row's rule target round-trips through a drafted Rule, so a decision
#     made on a row is recognised as that row's decision afterwards
#   * compute for a few thousand connections is measured and printed
#
# Static checks cover the invariants that are about ABSENCE: the grouping model
# has no view layer, no ordering path may consult traffic, and no decision may
# be enforced from GUI state.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-monitor-tree.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

MODEL="$ROOT/Sources/GUI/Views/MonitorTree.swift"
PICKS="$ROOT/Sources/GUI/Views/MenubarActivityPicks.swift"
MENUBAR="$ROOT/Sources/GUI/Views/MenubarActivity.swift"
CONTROLLER="$ROOT/Sources/GUI/Views/MonitorTreeController.swift"
ROWS="$ROOT/Sources/GUI/Views/MonitorTreeRows.swift"
MONITOR="$ROOT/Sources/GUI/Views/NetworkMonitor.swift"

fail() {
  printf 'monitor tree verification: FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'monitor tree verification: PASS: %s\n' "$*"
}

for file in "$MODEL" "$PICKS" "$MENUBAR" "$CONTROLLER" "$ROWS" "$MONITOR"; do
  [[ -f "$file" ]] || fail "missing $file"
done

# 1. The grouping model must stay a plain value transformation. A view import
#    here would mean grouping could be done on the render path again.
model_imports="$(grep -E '^import ' "$MODEL" | sort | tr '\n' ' ' | sed 's/ $//')"
[[ "$model_imports" == "import Foundation" ]] \
  || fail "the grouping model imports more than Foundation ($model_imports); grouping must stay off the view layer"
for symbol in NSImage 'AppState\.' 'HelperClient\(' '@MainActor' ': View'; do
  if grep -nE "$symbol" "$MODEL" >/dev/null; then
    fail "the grouping model uses $symbol; grouping must stay off the view layer"
  fi
done
pass "the grouping model has no view layer and no reference to app or helper state"

# 2. Ordering may never consult traffic. Sorting rows by bytes is what moves a
#    row out from under the pointer between press and release.
if grep -nE 'sorted.*(traffic|bytes|total)' "$MODEL" >/dev/null; then
  fail "the grouping model sorts by traffic"
fi
if grep -nE 'sorted.*(traffic|bytes|total)' "$ROWS" >/dev/null; then
  fail "the monitor rows sort by traffic"
fi
pass "no row ordering path sorts by traffic"

# 3. A decision must travel the existing rule ingest path and come back from
#    the helper, never be applied from cached GUI state.
grep -Fq "state.helper.addRule(rule)" "$CONTROLLER" \
  || fail "the monitor does not send decisions through the existing HelperClient.addRule ingest path"
grep -Fq "state.refreshRules()" "$CONTROLLER" \
  || fail "the monitor does not re-read the helper snapshot after a decision"
grep -Fq "state.helper.removeRule(id: rule.id)" "$CONTROLLER" \
  || fail "a decision made in the monitor cannot be taken back through the helper"
for symbol in PreparedRuleSet RuleMatcher setEnforcementEnabled SharedRuleBridge; do
  if grep -Fq "$symbol" "$CONTROLLER" || grep -Fq "$symbol" "$ROWS"; then
    fail "the monitor evaluates or publishes policy itself via $symbol"
  fi
done
pass "decisions go through the helper ingest path and nothing is enforced from GUI state"

# 3b. The monitor decides when to rebuild its index from the whole rule, not a
#     few of its fields, so a rule moved to another profile or edited in Rules
#     is never saved back from a stale copy (#227).
grep -Fq "MonitorDecisionInputs(rules: rules, profile: profile)" "$CONTROLLER" \
  || fail "the monitor does not compare whole rules before reusing its decision index"
pass "the monitor rebuilds its decision index whenever a rule changes"

# 4. A decision must be explicit. The only callers of the apply path are the
#    row's own controls, never a tap on the row.
if grep -nE 'onTapGesture.*(apply|decide)' "$ROWS" "$MONITOR" "$MENUBAR" >/dev/null; then
  fail "a decision can be triggered by tapping a row"
fi
pass "no row tap can make a decision"

# 5. The menu bar panel decides through the same controller and controls (#867).
grep -Fq "tree.apply(action, to: target" "$MENUBAR" && grep -Fq "MonitorDecisionControls(" "$MENUBAR" \
  || fail "the menu bar panel does not decide through the monitor's controller and controls"
if grep -Eq "helper\.(addRule|removeRule)" "$MENUBAR"; then
  fail "the menu bar panel stores rules on a path of its own"
fi
grep -Fq "subtitle: destination.labelIsSeenName ? destination.remoteIP : nil" "$MENUBAR" \
  || fail "the menu bar panel does not show the address of a row named after a seen name"
pass "the menu bar panel decides the way the monitor does"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0

func check(_ condition: Bool, _ message: String) {
    if condition {
        print("monitor tree harness: PASS: \(message)")
    } else {
        failures += 1
        FileHandle.standardError.write(Data("monitor tree harness: FAIL: \(message)\n".utf8))
    }
}

func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
    check(actual == expected, "\(message) (expected \(expected), got \(actual))")
}

/// Deterministic shuffle, so a failure is reproducible.
struct LCG {
    var state: UInt64
    mutating func next(_ bound: Int) -> Int {
        state = state &* 6364136223846793005 &+ 1442695040888963407
        return Int((state >> 33) % UInt64(bound))
    }
}

func shuffled<T>(_ items: [T], seed: UInt64) -> [T] {
    var rng = LCG(state: seed)
    var copy = items
    var index = copy.count - 1
    while index > 0 {
        let swap = rng.next(index + 1)
        copy.swapAt(index, swap)
        index -= 1
    }
    return copy
}

func connection(app: String,
                bundle: String?,
                host: String,
                ip: String,
                bytesIn: Int64 = 100,
                bytesOut: Int64 = 50,
                port: Int = 443) -> Connection {
    Connection(pid: 501,
               processName: app,
               processPath: "/Applications/\(app).app/Contents/MacOS/\(app)",
               processBundleId: bundle,
               remoteHost: host,
               remoteIP: ip,
               remotePort: port,
               direction: .outgoing,
               status: .allowed,
               protocolName: "tcp",
               bytesIn: bytesIn,
               bytesOut: bytesOut)
}

// MARK: - Grouping and rollups

let base: [Connection] = [
    connection(app: "Beeper", bundle: "com.beeper.app", host: "api.beeper.com", ip: "203.0.113.10", bytesIn: 10, bytesOut: 5),
    connection(app: "Beeper", bundle: "com.beeper.app", host: "api.beeper.com", ip: "203.0.113.10", bytesIn: 20, bytesOut: 7),
    connection(app: "Beeper", bundle: "com.beeper.app", host: "api.segment.io", ip: "203.0.113.20", bytesIn: 1, bytesOut: 2),
    connection(app: "Beeper", bundle: "com.beeper.app", host: "", ip: "203.0.113.77", bytesIn: 4, bytesOut: 8),
    connection(app: "Safari", bundle: "com.apple.Safari", host: "apple.com", ip: "203.0.113.30", bytesIn: 1000, bytesOut: 2000),
    connection(app: "Safari", bundle: "com.apple.Safari", host: "icloud.com", ip: "203.0.113.31", bytesIn: 3, bytesOut: 4)
]

let first = MonitorTreeBuilder.build(connections: base, order: MonitorRowOrder())
equal(first.snapshot.apps.count, 2, "two apps are grouped from six connections")

guard let beeper = first.snapshot.apps.first(where: { $0.name == "Beeper" }),
      let safari = first.snapshot.apps.first(where: { $0.name == "Safari" }) else {
    FileHandle.standardError.write(Data("monitor tree harness: FAIL: both apps missing\n".utf8))
    exit(1)
}

equal(beeper.connectionCount, 4, "the Beeper row counts every one of its connections")
equal(beeper.destinationCount, 3, "the Beeper row counts its distinct destinations")
equal(beeper.traffic.bytesIn, 35, "the Beeper row rolls up received bytes")
equal(beeper.traffic.bytesOut, 22, "the Beeper row rolls up sent bytes")
equal(beeper.traffic.total, 57, "the Beeper row totals sent plus received")
equal(safari.traffic.total, 3007, "the Safari row totals sent plus received")

let beeperDestinationTotal = beeper.destinations.reduce(Int64(0)) { $0 + $1.traffic.total }
equal(beeperDestinationTotal, beeper.traffic.total, "an app total equals the sum of its destination rows")

if let apiRow = beeper.destinations.first(where: { $0.label == "api.beeper.com" }) {
    equal(apiRow.connectionCount, 2, "two flows to one domain collapse into one destination row")
    equal(apiRow.traffic.bytesIn, 30, "the destination row rolls up received bytes")
    equal(apiRow.traffic.bytesOut, 12, "the destination row rolls up sent bytes")
    equal(apiRow.remoteHost, "api.beeper.com", "a named destination keeps its domain for a rule")
    check(apiRow.remoteIP == "203.0.113.10", "a named destination also remembers the address it used")
    check(!apiRow.hasOtherAddresses, "a name that always used one address does not claim more")
} else {
    check(false, "api.beeper.com has a destination row")
}

let spread = MonitorTreeBuilder.build(connections: [
    connection(app: "Beeper", bundle: "com.beeper.app", host: "api.beeper.com", ip: "203.0.113.10"),
    connection(app: "Beeper", bundle: "com.beeper.app", host: "api.beeper.com", ip: "203.0.113.11")
], order: MonitorRowOrder())
if let spreadRow = spread.snapshot.apps.first?.destinations.first {
    equal(spreadRow.remoteIP, "203.0.113.10", "a name with several addresses keeps the first one")
    check(spreadRow.hasOtherAddresses, "a name with several addresses says so (#194)")
} else {
    check(false, "the two-address name has a destination row")
}

if let bareRow = beeper.destinations.first(where: { $0.label == "203.0.113.77" }) {
    check(bareRow.remoteHost == nil, "a destination with no DNS answer offers no domain to a rule")
    equal(bareRow.remoteIP, "203.0.113.77", "a destination with no DNS answer offers its address to a rule")
} else {
    check(false, "an address with no DNS answer has a destination row")
}

// The same domain under two apps is two rows with two independent decisions.
let shared = base + [connection(app: "Safari", bundle: "com.apple.Safari", host: "api.segment.io", ip: "203.0.113.20")]
let sharedTree = MonitorTreeBuilder.build(connections: shared, order: MonitorRowOrder())
let segmentRows = sharedTree.snapshot.apps.flatMap { $0.destinations }.filter { $0.label == "api.segment.io" }
equal(segmentRows.count, 2, "one domain contacted by two apps is two independent rows")
equal(Set(segmentRows.map(\.id)).count, 2, "those two rows have distinct identities")

// MARK: - Ordering

// A fresh ledger ranks by sorted key, so the tree does not depend on the order
// the helper happened to deliver connections in.
let shuffledOnce = MonitorTreeBuilder.build(connections: shuffled(base, seed: 0xDEADBEEF), order: MonitorRowOrder())
let shuffledTwice = MonitorTreeBuilder.build(connections: shuffled(base, seed: 0x0BADF00D), order: MonitorRowOrder())
equal(shuffledOnce.snapshot.apps.map(\.id), first.snapshot.apps.map(\.id),
      "shuffled input produces the same app order")
equal(shuffledTwice.snapshot.apps.map(\.id), first.snapshot.apps.map(\.id),
      "a second shuffle produces the same app order")
equal(shuffledOnce.snapshot.apps.flatMap { $0.destinations.map(\.id) },
      first.snapshot.apps.flatMap { $0.destinations.map(\.id) },
      "shuffled input produces the same destination order")

// Traffic may not move a row. This is the click-safety property: the row under
// the pointer when the button went down is the row the decision lands on.
let reweighted = shuffled(base, seed: 7).map { connection -> Connection in
    var copy = connection
    copy.bytesIn = connection.bytesIn * 1000 + 1
    copy.bytesOut = 5_000_000 - connection.bytesOut * 999
    return copy
}
let second = MonitorTreeBuilder.build(connections: reweighted, order: first.order)
equal(second.snapshot.apps.map(\.id), first.snapshot.apps.map(\.id),
      "changed traffic counts do not reorder app rows")
equal(second.snapshot.apps.flatMap { $0.destinations.map(\.id) },
      first.snapshot.apps.flatMap { $0.destinations.map(\.id) },
      "changed traffic counts do not reorder destination rows")
check(second.snapshot.apps.first(where: { $0.name == "Beeper" })?.traffic.total != beeper.traffic.total,
      "the rebuild really did change the traffic it did not reorder for")

// A new app arrives at the end, and everything already on screen stays put.
let withNewcomer = base + [connection(app: "Aardvark", bundle: "com.aardvark.app", host: "aardvark.example", ip: "203.0.113.44")]
let third = MonitorTreeBuilder.build(connections: withNewcomer, order: second.order)
equal(Array(third.snapshot.apps.map(\.id).prefix(first.snapshot.apps.count)), first.snapshot.apps.map(\.id),
      "an arriving app does not push existing rows around")
equal(third.snapshot.apps.last?.name, "Aardvark", "an arriving app is appended, alphabetically early name and all")

// A new destination under an existing app is appended under that app too.
let withNewDestination = withNewcomer + [connection(app: "Beeper", bundle: "com.beeper.app", host: "aaa.beeper.com", ip: "203.0.113.99")]
let fourth = MonitorTreeBuilder.build(connections: withNewDestination, order: third.order)
if let beeperAfter = fourth.snapshot.apps.first(where: { $0.name == "Beeper" }) {
    equal(Array(beeperAfter.destinations.map(\.label).prefix(3)), beeper.destinations.map(\.label),
          "existing destination rows keep their position when a new one arrives")
    equal(beeperAfter.destinations.last?.label, "aaa.beeper.com", "a new destination is appended")
} else {
    check(false, "Beeper is still present after a new destination arrives")
}

// MARK: - Bounds

var flood: [Connection] = []
let floodDestinations = MonitorTreeLimits.trackedDestinationsPerApp + 40
for index in 0..<floodDestinations {
    flood.append(connection(app: "Scanner",
                            bundle: "com.scanner.app",
                            host: "",
                            ip: "198.51.100.\(index % 250)-\(index)",
                            bytesIn: 2,
                            bytesOut: 3))
}
let bounded = MonitorTreeBuilder.build(connections: flood, order: MonitorRowOrder())
guard let scanner = bounded.snapshot.apps.first else {
    FileHandle.standardError.write(Data("monitor tree harness: FAIL: the flooded app is missing\n".utf8))
    exit(1)
}
equal(scanner.destinations.count, MonitorTreeLimits.maxDestinationsPerApp,
      "destination rows per app are bounded")
equal(scanner.destinationCount, MonitorTreeLimits.trackedDestinationsPerApp,
      "tracked destinations per app are bounded")
equal(scanner.ungroupedConnectionCount, 40,
      "connections past the tracking bound are counted rather than dropped silently")
equal(scanner.hiddenDestinationCount,
      MonitorTreeLimits.trackedDestinationsPerApp - MonitorTreeLimits.maxDestinationsPerApp,
      "the row says how many tracked destinations it did not show")
equal(scanner.connectionCount, floodDestinations, "the app row counts every connection it saw")
equal(scanner.traffic.total, Int64(floodDestinations) * 5,
      "the app rollup includes traffic from destinations that were bounded out of a row")

var manyApps: [Connection] = []
for index in 0..<(MonitorTreeLimits.maxApps + 25) {
    manyApps.append(connection(app: String(format: "App%04d", index),
                               bundle: String(format: "com.example.app%04d", index),
                               host: "example.com",
                               ip: "203.0.113.1"))
}
let boundedApps = MonitorTreeBuilder.build(connections: manyApps, order: MonitorRowOrder())
equal(boundedApps.snapshot.apps.count, MonitorTreeLimits.maxApps, "app rows are bounded")
equal(boundedApps.snapshot.hiddenAppCount, 25, "the snapshot says how many apps it did not show")

// MARK: - Rule targets

guard let appTarget = MonitorRuleTarget.app(beeper) else {
    FileHandle.standardError.write(Data("monitor tree harness: FAIL: no app target\n".utf8))
    exit(1)
}
let domainRow = beeper.destinations.first { $0.label == "api.beeper.com" }!
let addressRow = beeper.destinations.first { $0.label == "203.0.113.77" }!
let domainTarget = MonitorRuleTarget.destination(domainRow, in: beeper)!
let addressTarget = MonitorRuleTarget.destination(addressRow, in: beeper)!

check(appTarget != domainTarget, "an app row and one of its destinations are different targets")
check(domainTarget != addressTarget, "two destinations of one app are different targets")
check(appTarget.isAddressable && domainTarget.isAddressable && addressTarget.isAddressable,
      "app, domain and address rows can all be named by a rule")

let denyDomain = MonitorRuleDraft.rule(for: domainTarget, processName: "Beeper", action: .deny,
                                       profile: "default", existing: nil)!
equal(denyDomain.action, .deny, "the drafted rule carries the action the user pressed")
equal(denyDomain.scope, .domain, "a named destination drafts a domain rule")
equal(denyDomain.remoteHost, "api.beeper.com", "the drafted rule names the destination")
check(denyDomain.remoteIP == nil, "a domain rule does not also pin an address")
check(denyDomain.remotePort == nil, "a row decision is not narrowed to one port")
equal(denyDomain.profile, "default", "the drafted rule lands in the active profile")
equal(MonitorRuleTarget.of(denyDomain), domainTarget, "a drafted rule is recognised as that row's decision")

let allowAddress = MonitorRuleDraft.rule(for: addressTarget, processName: "Beeper", action: .allow,
                                         profile: "default", existing: nil)!
equal(allowAddress.scope, .ip, "an unnamed destination drafts an address rule")
equal(allowAddress.remoteIP, "203.0.113.77", "the address rule names the address")
check(allowAddress.remoteHost == nil, "the address rule leaves the domain field empty")
equal(MonitorRuleTarget.of(allowAddress), addressTarget, "a drafted address rule round-trips to its row")

// A name the helper saw an address under is only a label (#168): the row
// shows it, and Allow or Deny still writes the address rule it wrote before.
var seen = connection(app: "Beeper", bundle: "com.beeper.app", host: "185.199.110.153", ip: "185.199.110.153")
seen.resolvedName = "github.com"
let plainSeen = connection(app: "Beeper", bundle: "com.beeper.app", host: "185.199.110.153", ip: "185.199.110.153")
var asked = connection(app: "Beeper", bundle: "com.beeper.app", host: "api.beeper.com", ip: "203.0.113.10")
asked.resolvedName = "other.example"
let named = MonitorTreeBuilder.build(connections: [plainSeen, seen, asked], order: MonitorRowOrder())
    .snapshot.apps.first { $0.name == "Beeper" }!
let seenRow = named.destinations.first { $0.remoteIP == "185.199.110.153" }!
equal(seenRow.label, "github.com", "an address with a seen name shows the name, even if it arrived second")
check(seenRow.labelIsSeenName, "the row knows its label is a seen name, so it can show the address too")
equal(seenRow.decisionSubject, "github.com (185.199.110.153)", "buttons and prompts on a named row name its address")
equal(seenRow.connectionCount, 2, "connections to the address stay one row whether or not they carried the name")
let askedRow = named.destinations.first { $0.remoteIP == "203.0.113.10" }!
equal(askedRow.label, "api.beeper.com", "a name the app asked for wins over a seen name")
check(!askedRow.labelIsSeenName, "a name the app asked for is not marked as a seen name")
let seenTarget = MonitorRuleTarget.destination(seenRow, in: named)!
let denySeen = MonitorRuleDraft.rule(for: seenTarget, processName: "Beeper", action: .deny,
                                     profile: "default", existing: nil)!
equal(denySeen.scope, .ip, "a row labelled with a seen name still drafts an address rule")
equal(denySeen.remoteIP, "185.199.110.153", "the drafted rule names the address, not the seen name")
check(denySeen.remoteHost == nil, "the seen name never becomes a rule's domain")

let allowApp = MonitorRuleDraft.rule(for: appTarget, processName: "Beeper", action: .allow,
                                     profile: "default", existing: nil)!
equal(allowApp.scope, .process, "an app row drafts a process rule")
equal(MonitorRuleTarget.of(allowApp), appTarget, "a drafted app rule round-trips to its row")

let flipped = MonitorRuleDraft.rule(for: domainTarget, processName: "Beeper", action: .allow,
                                    profile: "default", existing: denyDomain)!
equal(flipped.id, denyDomain.id, "changing your mind edits the same rule instead of stacking a second one")
equal(flipped.action, .allow, "changing your mind changes the action")
check(flipped.enabled, "changing your mind re-enables a rule that was switched off")

// A reverse-DNS name is a query, not a destination; the helper rejects it, so
// the row must not offer a control that could not work.
let reverse = Connection(pid: 1, processName: "Beeper",
                         processPath: "/Applications/Beeper.app/Contents/MacOS/Beeper",
                         processBundleId: "com.beeper.app",
                         remoteHost: "10.113.0.203.in-addr.arpa", remoteIP: "203.0.113.10")
let reverseTree = MonitorTreeBuilder.build(connections: [reverse], order: MonitorRowOrder())
let reverseApp = reverseTree.snapshot.apps[0]
let reverseTarget = MonitorRuleTarget.destination(reverseApp.destinations[0], in: reverseApp)!
check(!reverseTarget.isAddressable, "a reverse-DNS name is not offered as a destination a rule can name")
check(MonitorRuleDraft.rule(for: reverseTarget, processName: "Beeper", action: .deny,
                            profile: "default", existing: nil) == nil,
      "no rule is drafted for a destination the helper would refuse")

// MARK: - Decision index

let otherProfile = Rule(processBundleId: "com.beeper.app", processPath: nil, processName: "Beeper",
                        remoteHost: "api.beeper.com", action: .allow, scope: .domain, profile: "work")
let wildcard = Rule(processBundleId: "com.beeper.app", processPath: nil, processName: "Beeper",
                    remoteHost: "*.beeper.com", action: .allow, scope: .domain, profile: "default")
let portScoped = Rule(processBundleId: "com.beeper.app", processPath: nil, processName: "Beeper",
                      remoteHost: "api.beeper.com", remotePort: 8443, action: .allow, scope: .domain, profile: "default")
let always = Rule(processBundleId: "com.apple.Safari", processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
                  processName: "Safari", action: .deny, scope: .process, profile: Profile.alwaysName)

let index = MonitorDecisionIndex(rules: [denyDomain, otherProfile, wildcard, portScoped, always], profile: "default")
equal(index.rule(for: domainTarget)?.id, denyDomain.id, "a row shows the rule that was made on that row")
equal(index.rule(for: appTarget)?.id, nil, "a destination rule is not shown as the app row's decision")
equal(index.rule(for: MonitorRuleTarget.app(safari))?.id, always.id,
      "a rule in the always layer is shown on the row it addresses")
let workOnly = MonitorDecisionIndex(rules: [otherProfile], profile: "default")
check(workOnly.rule(for: domainTarget) == nil, "a rule belonging to another profile is not shown as in force")
check(MonitorRuleTarget.of(wildcard) == nil, "a wildcard rule is broader than one row and is not claimed by one")
check(MonitorRuleTarget.of(portScoped) == nil, "a port-scoped rule is narrower than one row and is not claimed by one")

// The Monitor learns an app's main program from its Info.plist; the harness
// stands in for the apps it names.
func mainProgram(_ bundle: String) -> String? {
    ["/Applications/Beeper.app": "Beeper",
     "/Applications/Beeper.app/Contents/Frameworks/Beeper Helper.app": "Beeper Helper"][bundle]
}
func decide(_ rules: [Rule]) -> MonitorDecisionIndex {
    MonitorDecisionIndex(rules: rules, profile: "default", mainExecutable: mainProgram)
}

// #226: a rule chosen in the Rules editor names the app bundle with a trailing
// slash and no bundle id. The firewall applies it to the app's executable, so
// the app row shows it and a change from the row edits it instead of adding a
// second rule.
let editorApp = Rule(processBundleId: nil, processPath: "/Applications/Beeper.app/", processName: "Beeper",
                     action: .allow, scope: .process)
let beeperConnection = Connection(pid: 1, processName: "Beeper",
                                  processPath: "/Applications/Beeper.app/Contents/MacOS/Beeper",
                                  processBundleId: "com.beeper.app",
                                  remoteHost: "api.beeper.com", remoteIP: "203.0.113.10")
equal(RuleMatcher().explainedDecision(for: beeperConnection, prepared: PreparedRuleSet(rules: [editorApp]),
                                      defaultMode: .alert).matchedRuleID, editorApp.id,
      "the firewall applies the editor's app rule to the app's connections")
let editorIndex = decide([editorApp])
equal(editorIndex.rule(for: appTarget)?.id, editorApp.id, "a Rules editor app rule is shown on the app's row")
let editorFlip = MonitorRuleDraft.rule(for: appTarget, processName: "Beeper", action: .deny, profile: "default",
                                       existing: editorIndex.rule(for: appTarget))!
equal(editorFlip.id, editorApp.id, "Deny on the row changes the editor's rule instead of adding a second one")
equal(editorFlip.processPath, "/Applications/Beeper.app/", "changing the editor's rule keeps what it names")
equal(editorFlip.action, .deny, "the edited rule carries the new action")
equal(decide([editorFlip]).rule(for: appTarget)?.action, .deny,
      "after the change the row shows the edited rule")
check(editorIndex.rule(for: domainTarget) == nil, "an app-wide rule is not shown as one destination's decision")

let noSlash = Rule(processBundleId: nil, processPath: "/Applications/Beeper.app", processName: "Beeper",
                   action: .deny, scope: .process)
equal(decide([noSlash]).rule(for: appTarget)?.id, noSlash.id,
      "an app bundle path without the trailing slash is recognised too")
let bundleOnly = Rule(processBundleId: "com.beeper.app", processPath: nil, processName: "Beeper",
                      action: .deny, scope: .process)
equal(decide([bundleOnly]).rule(for: appTarget)?.id, bundleOnly.id,
      "a rule naming only the bundle id is shown on that app's row")
var teamBundleAllow = bundleOnly
teamBundleAllow.action = .allow
teamBundleAllow.processTeamId = "EQHXZ8M8AV"
check(decide([teamBundleAllow]).rule(for: appTarget) == nil,
      "an allow rule tied to a signing team by bundle id alone is not claimed by a row with no single signer")
func signedBeeper(_ team: String) -> MonitorAppNode {
    var c = beeperConnection
    c.processTeamId = team
    return MonitorTreeBuilder.build(connections: [c], order: MonitorRowOrder()).snapshot.apps.first!
}
let sameTeamTarget = MonitorRuleTarget.app(signedBeeper("EQHXZ8M8AV"))!
equal(decide([teamBundleAllow]).rule(for: sameTeamTarget)?.id, teamBundleAllow.id,
      "the team-bound allow rule is shown on a row that team signed")
equal(RuleMatcher().explainedDecision(for: { var c = beeperConnection; c.processTeamId = "EQHXZ8M8AV"; return c }(),
                                      prepared: PreparedRuleSet(rules: [teamBundleAllow]), defaultMode: .alert).matchedRuleID,
      teamBundleAllow.id, "the firewall applies it to that team's app too")
check(decide([teamBundleAllow]).rule(for: MonitorRuleTarget.app(signedBeeper("ATTACKER01"))!) == nil,
      "the team-bound allow rule is not shown on a row another team signed")
let teamFlip = MonitorRuleDraft.rule(for: sameTeamTarget, processName: "Beeper", action: .deny, profile: "default",
                                     existing: decide([teamBundleAllow]).rule(for: sameTeamTarget))!
equal(teamFlip.id, teamBundleAllow.id, "Deny on that row changes the team-bound rule instead of adding one")
var learnedDeny = bundleOnly
learnedDeny.processTeamId = "EQHXZ8M8AV"
equal(decide([learnedDeny]).rule(for: appTarget)?.id, learnedDeny.id,
      "a deny rule that learned a team still applies to every signer and stays claimed")
let editorDomain = Rule(processBundleId: nil, processPath: "/Applications/Beeper.app/", processName: "Beeper",
                        remoteHost: "api.beeper.com", action: .deny, scope: .domain)
equal(decide([editorDomain]).rule(for: domainTarget)?.id, editorDomain.id,
      "a Rules editor destination rule is shown on that destination's row")

let otherBundle = Rule(processBundleId: "com.other.app", processPath: nil, processName: "Other",
                       action: .deny, scope: .process)
let lookalike = Rule(processBundleId: nil, processPath: "/Applications/Beeper.app.old/", processName: "Beeper",
                     action: .deny, scope: .process)
let wrongPath = Rule(processBundleId: "com.beeper.app", processPath: "/Applications/Other.app/", processName: "Beeper",
                     action: .deny, scope: .process)
check(decide([otherBundle, lookalike, wrongPath]).rule(for: appTarget) == nil,
      "rules for another bundle id, another app bundle or a mismatched pair are not this row's")

// A rule for the whole bundle also covers its helpers, which are rows of their
// own. Seen from a helper row it is broader than the row and stays unclaimed,
// so Deny there writes a rule for the helper and never changes the whole app.
var bundledHelper = connection(app: "Beeper Helper", bundle: "com.beeper.app.helper", host: "example.com", ip: "203.0.113.21")
bundledHelper.processPath = "/Applications/Beeper.app/Contents/Frameworks/Beeper Helper.app/Contents/MacOS/Beeper Helper"
let bundledHelperRow = MonitorTreeBuilder.build(connections: [bundledHelper], order: MonitorRowOrder()).snapshot.apps.first!
check(editorIndex.rule(for: MonitorRuleTarget.app(bundledHelperRow)) == nil,
      "an app-wide rule is not claimed by a helper row inside the bundle")
let helperOwn = Rule(processBundleId: nil, processPath: "/Applications/Beeper.app/Contents/Frameworks/Beeper Helper.app/",
                     processName: "Beeper Helper", action: .deny, scope: .process)
equal(decide([editorApp, helperOwn])
        .rule(for: MonitorRuleTarget.app(bundledHelperRow))?.id, helperOwn.id,
      "a nested helper app's own bundle rule is shown on the helper's row")

// A second program next to the main one in Contents/MacOS (like Firefox's
// pingsender) is not the app: the app-wide rule is not claimed by its row.
var sideTool = connection(app: "pingsender", bundle: nil, host: "example.com", ip: "203.0.113.22")
sideTool.processPath = "/Applications/Beeper.app/Contents/MacOS/pingsender"
let sideToolRow = MonitorTreeBuilder.build(connections: [sideTool], order: MonitorRowOrder()).snapshot.apps.first!
check(editorIndex.rule(for: MonitorRuleTarget.app(sideToolRow)) == nil,
      "an app-wide rule is not claimed by a second program in Contents/MacOS")
let sideDeny = MonitorRuleDraft.rule(for: MonitorRuleTarget.app(sideToolRow)!, processName: "pingsender", action: .deny,
                                     profile: "default", existing: editorIndex.rule(for: MonitorRuleTarget.app(sideToolRow)))!
check(sideDeny.id != editorApp.id && sideDeny.processPath == sideTool.processPath,
      "Deny on that program's row writes a rule for that program and leaves the app's rule alone")
equal(MonitorDecisionIndex.bundleExecutable("/System/Applications/Calculator.app"), "Calculator",
      "the main program is read from a real app's Info.plist")
// An app whose Info.plist cannot be read: nothing is claimed by guesswork.
check(MonitorDecisionIndex(rules: [editorApp], profile: "default", mainExecutable: { _ in nil }).rule(for: appTarget) == nil,
      "an app bundle rule is not claimed when the app's main program is unknown")

// Rules stacked on one row by the old behaviour: the row shows the one the
// firewall applies. The helper hands the extension the always layer first,
// then the profile, each highest priority and newest first.
func enforcedOrder(_ rules: [Rule]) -> [Rule] {
    func ranked(_ layer: [Rule]) -> [Rule] {
        layer.sorted { $0.priority != $1.priority ? $0.priority > $1.priority : $0.createdAt > $1.createdAt }
    }
    return ranked(rules.filter { $0.profile == Profile.alwaysName }) + ranked(rules.filter { $0.profile != Profile.alwaysName })
}
var olderExact = MonitorRuleDraft.rule(for: appTarget, processName: "Beeper", action: .deny,
                                       profile: "default", existing: nil)!
olderExact.createdAt = Date(timeIntervalSince1970: 0)
var alwaysEditor = editorApp
alwaysEditor.id = UUID()
alwaysEditor.profile = Profile.alwaysName
alwaysEditor.createdAt = Date(timeIntervalSince1970: 0)
for stacked in [[olderExact, editorApp], [editorApp, olderExact], [olderExact, alwaysEditor], [alwaysEditor, editorApp]] {
    let applied = RuleMatcher().explainedDecision(for: beeperConnection,
                                                  prepared: PreparedRuleSet(rules: enforcedOrder(stacked)),
                                                  defaultMode: .alert).matchedRuleID
    check(applied != nil, "the firewall applies one of the stacked rules")
    equal(decide(stacked).rule(for: appTarget)?.id, applied,
          "with two rules for one row the row shows the one the firewall applies")
}
// MARK: - A rule moved to another profile (#227)

// Steps from the issue: allow an app from its row with Default active, then
// move that rule to Work in Rules. The move keeps the id, action and switch.
let allowedHere = MonitorRuleDraft.rule(for: appTarget, processName: "Beeper", action: .allow,
                                        profile: "default", existing: nil)!
var movedToWork = allowedHere
movedToWork.profile = "work"
let beforeMove = MonitorDecisionInputs(rules: [allowedHere], profile: "default")
let afterMove = MonitorDecisionInputs(rules: [movedToWork], profile: "default")
check(beforeMove != afterMove, "moving a rule to another profile counts as a change, so the monitor rebuilds")
let movedIndex = MonitorDecisionIndex(rules: [movedToWork], profile: "default")
check(movedIndex.rule(for: appTarget) == nil,
      "after the move the row no longer shows the rule as in force in Default")
let denyAfterMove = MonitorRuleDraft.rule(for: appTarget, processName: "Beeper", action: .deny,
                                          profile: "default", existing: movedIndex.rule(for: appTarget))!
check(denyAfterMove.id != movedToWork.id, "Deny after the move makes a new rule instead of reusing the Work rule's id")
equal(denyAfterMove.profile, "default", "Deny after the move writes into the active profile")
equal(movedToWork.profile, "work", "the Work rule is left where the user put it")
let workIndex = MonitorDecisionIndex(rules: [movedToWork], profile: "work")
equal(workIndex.rule(for: appTarget)?.id, movedToWork.id, "switching to Work shows the moved rule on the row")

// Any other edit in Rules has to reach the row too, or its buttons save the
// old copy back over it.
var renamed = allowedHere
renamed.notes = "edited in Rules"
check(MonitorDecisionInputs(rules: [renamed], profile: "default") != beforeMove,
      "an edit to any other field of a rule counts as a change")
var reprioritised = allowedHere
reprioritised.priority = 500
check(MonitorDecisionInputs(rules: [reprioritised], profile: "default") != beforeMove,
      "a priority change counts as a change")
var used = allowedHere
used.hitCount = 42
used.lastUsedAt = Date()
check(MonitorDecisionInputs(rules: [used], profile: "default") == beforeMove,
      "traffic hitting a rule does not rebuild the index")
check(MonitorDecisionInputs(rules: [allowedHere], profile: "work") != beforeMove,
      "switching profiles counts as a change")

// MARK: - Bounded compute, measured

var load: [Connection] = []
let loadApps = 40
let loadDestinations = 100
for appIndex in 0..<loadApps {
    for destinationIndex in 0..<loadDestinations {
        load.append(connection(app: String(format: "Load%03d", appIndex),
                               bundle: String(format: "com.load.app%03d", appIndex),
                               host: "host\(destinationIndex).load\(appIndex).example",
                               ip: "198.51.100.\(destinationIndex % 250)",
                               bytesIn: Int64(destinationIndex),
                               bytesOut: Int64(appIndex)))
    }
}
let loadShuffled = shuffled(load, seed: 0xC0FFEE)
var order = MonitorRowOrder()
var elapsed: [Double] = []
for round in 0..<5 {
    let started = Date()
    let build = MonitorTreeBuilder.build(connections: loadShuffled, order: order, revision: UInt64(round))
    elapsed.append(Date().timeIntervalSince(started) * 1000)
    order = build.order
    if round == 0 {
        equal(build.snapshot.apps.count, loadApps, "every app in the load is grouped")
        equal(build.snapshot.destinationCount, loadApps * loadDestinations, "every destination in the load is grouped")
        let rolled = build.snapshot.apps.reduce(Int64(0)) { $0 + $1.traffic.total }
        let expected = load.reduce(Int64(0)) { $0 + $1.bytesIn + $1.bytesOut }
        equal(rolled, expected, "the load's rollups add up to every byte that went in")
    }
}
let worst = elapsed.max() ?? 0
let mean = elapsed.reduce(0, +) / Double(elapsed.count)
print(String(format: "monitor tree harness: TIMING: %d connections, %d apps, %d destinations: mean %.1f ms, worst %.1f ms over %d rebuilds",
             load.count, loadApps, loadApps * loadDestinations, mean, worst, elapsed.count))
check(worst < 750, String(format: "grouping %d connections stays bounded (worst %.1f ms, budget 750 ms)", load.count, worst))

// The ordering ledger may not grow without bound as rows come and go.
var churnOrder = MonitorRowOrder()
for round in 0..<40 {
    var churn: [Connection] = []
    for index in 0..<400 {
        churn.append(connection(app: "Churn",
                                bundle: "com.churn.app",
                                host: "r\(round)-h\(index).churn.example",
                                ip: "198.51.100.7"))
    }
    churnOrder = MonitorTreeBuilder.build(connections: churn, order: churnOrder).order
}
check(churnOrder.trackedKeyCount <= MonitorTreeLimits.orderLedgerCapacity + 401,
      "the ordering ledger stays bounded across churn (tracked \(churnOrder.trackedKeyCount))")

// Helper processes are shown under their app, and WebKit's shared networking
// service says what it is (#169). The process stays the rule target.
let heliumHelper = "/Applications/Helium.app/Contents/Frameworks/Helium Framework.framework/Versions/1/Helpers/Helium Helper.app/Contents/MacOS/Helium Helper"
equal(MonitorAppPresentation.of(processName: "Helium Helper", path: heliumHelper),
      MonitorAppPresentation.Presentation(title: "Helium", iconPath: "/Applications/Helium.app/", isWebContent: false),
      "a helper app inside a browser is shown as that browser")
check(MonitorAppPresentation.of(processName: "Helium", path: "/Applications/Helium.app/Contents/MacOS/Helium") == nil,
      "an app's own executable keeps its own row title")
check(MonitorAppPresentation.of(processName: "curl", path: "/usr/bin/curl") == nil,
      "a plain tool keeps its own row title")
equal(MonitorAppPresentation.of(processName: "bird",
                                path: "/Applications/Mail Sync.app/Contents/XPCServices/bird.xpc/Contents/MacOS/bird")?.title,
      "Mail Sync", "an XPC service inside an app is shown as that app")
let webKitPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
check(MonitorAppPresentation.of(processName: "com.apple.WebKit.Networking", path: webKitPath)?.isWebContent == true,
      "WebKit's networking service is labelled as web content, not as one app")
// #159: the alert and the Rules table name it the same way, from the process
// path or name alone, and no ordinary app or helper is mistaken for it.
check(WebContentProcess.matches(processName: "com.apple.WebKit.Networking", path: webKitPath),
      "the shared WebKit process is recognised from its path")
check(WebContentProcess.matches(processName: nil,
                                path: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"),
      "a rule saved for the cryptex copy of the WebKit process is recognised without a name")
check(WebContentProcess.matches(processName: "com.apple.WebKit.Networking", path: nil),
      "a connection that only carries the process name is recognised")
check(!WebContentProcess.matches(processName: "Safari",
                                 path: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari"),
      "Safari itself keeps its own name")
check(!WebContentProcess.matches(processName: "com.apple.WebKit.WebContent",
                                 path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent"),
      "only the networking service is the shared web process")
check(!WebContentProcess.matches(processName: nil, path: nil), "a rule for any process is not web content")
check(!WebContentProcess.matches(processName: "com.apple.WebKit.Networking",
                                 path: "/Users/someone/Downloads/com.apple.WebKit.Networking"),
      "a lookalike outside the system folders keeps its own name")
check(!WebContentProcess.matches(processName: "com.apple.WebKit.Networking",
                                 path: "/Users/someone/Library/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"),
      "a copy of the XPC bundle outside the system folders keeps its own name")
check(!WebContentProcess.matches(processName: "com.apple.WebKit.Networking",
                                 path: "/Applications/Fake.app/Contents/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"),
      "an app shipping its own process of that name keeps its own name")
check(WebContentProcess.matches(processName: nil,
                                path: "/Library/Apple/System/Library/StagedFrameworks/Safari/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"),
      "the staged Safari WebKit is recognised")
// A rule, and an alert whose answer saves one, count only by path.
check(WebContentProcess.matchesRule(processName: "com.apple.WebKit.Networking", path: webKitPath),
      "a rule saved for the WebKit process path is web content")
check(!WebContentProcess.matchesRule(processName: "com.apple.WebKit.Networking", path: nil),
      "a legacy rule naming the process only by name is not shown as web content")
check(!WebContentProcess.matchesRule(processName: "com.apple.WebKit.Networking", path: ""),
      "a connection without a path is not shown as web content")
equal(MonitorAppPresentation.webContentTitle, WebContentProcess.title, "the Monitor uses the same title as the alert")
check(MonitorAppPresentation.of(processName: "Simulator",
                                path: "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator") == nil,
      "a full app shipped inside another keeps its own title")
equal(MonitorAppPresentation.of(processName: "ShareExtension",
                                path: "/Applications/Slack.app/Contents/PlugIns/ShareExtension.appex/Contents/MacOS/ShareExtension")?.title,
      "Slack", "an app extension is shown as its app")
var helperConnection = connection(app: "Helium Helper", bundle: nil, host: "example.com", ip: "203.0.113.20")
helperConnection.processPath = heliumHelper
let helperApp = MonitorTreeBuilder.build(connections: [helperConnection], order: MonitorRowOrder())
    .snapshot.apps.first!
equal(helperApp.displayName, "Helium", "the helper's row is titled after its browser")
equal(helperApp.name, "Helium Helper", "the row still knows the process it is for")
let helperRule = MonitorRuleDraft.rule(for: MonitorRuleTarget.app(helperApp)!, processName: helperApp.name,
                                       action: .deny, profile: "default", existing: nil)!
equal(helperRule.processPath, heliumHelper, "a decision on the row is still a rule for the helper process")

// #881: when the app behind the shared web process is known, its row is named
// after it. The rule target stays the process, which every app shares.
let safariBundle = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/"
func webConnection(owner: String?, pid: Int32 = 0) -> Connection {
    var c = Connection(pid: pid, processName: "com.apple.WebKit.Networking", processPath: webKitPath,
                       processBundleId: "com.apple.WebKit.Networking", remoteHost: "example.com", remoteIP: "203.0.113.40")
    c.webContentApp = owner
    return c
}
let webRows = MonitorTreeBuilder.build(connections: [webConnection(owner: safariBundle), webConnection(owner: "/System/Applications/Mail.app/"),
                                                     webConnection(owner: nil), webConnection(owner: safariBundle)],
                                       order: MonitorRowOrder()).snapshot.apps
equal(Set(webRows.compactMap(\.displayName)), ["Safari", "Mail", WebContentProcess.title],
      "web content has a row per app it is for, and one for the rest")
let safariRow = webRows.first { $0.displayName == "Safari" }!
equal(safariRow.connectionCount, 2, "one app's web content stays in one row")
equal(safariRow.iconPath, safariBundle, "the row takes that app's icon")
equal(safariRow.name, "com.apple.WebKit.Networking", "the row still knows the process it is for")
equal(safariRow.copyName, "Safari", "copying the row's name gives the app it is titled after")
equal(helperApp.copyName, "Helium Helper", "any other row copies its process name")
equal(safariRow.ruleSubject, WebContentProcess.inlineName, "a rule from the row is described as covering every app's pages")
equal(safariRow.ruleSubject(for: safariRow.destinations[0]), "\(WebContentProcess.inlineName) to example.com",
      "a rule on one of its destinations is described the same way")
equal(helperApp.ruleSubject(for: helperApp.destinations[0]), "example.com", "other destination rows name only the destination")
equal(Set(webRows.map { MonitorRuleTarget.app($0) }).count, 1, "all of them share the process's one rule")
equal(helperApp.ruleSubject, "Helium Helper", "any other row's rule is described by its process")
check(MonitorAppPresentation.of(processName: "curl", path: "/usr/bin/curl", webContentApp: safariBundle) == nil,
      "only the shared web process is named after another app")
equal(WebContentProcess.appBundle(ofExecutable: safariBundle + "Contents/MacOS/Safari"), safariBundle,
      "Safari's executable leads to its bundle")
equal(WebContentProcess.appBundle(ofExecutable: heliumHelper), "/Applications/Helium.app/", "a helper leads to its app")
equal(WebContentProcess.appBundle(ofExecutable: "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator"),
      "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/", "a full app inside another is itself")
check(WebContentProcess.appBundle(ofExecutable: "/usr/libexec/tool") == nil, "a plain tool has no app")
let ownPID = ProcessInfo.processInfo.processIdentifier
check(WebContentOwner.attribute([webConnection(owner: nil, pid: ownPID)])[0].webContentApp == nil,
      "a pid that now belongs to another program names no app")
equal(WebContentOwner.attribute([webConnection(owner: safariBundle, pid: ownPID)])[0].webContentApp, safariBundle,
      "an app found earlier is kept when the process is gone")

// #364: a rule made from an app row records the team that signed the app,
// unless the row mixes signers or unsigned connections.
func signedConnection(team: String?) -> Connection {
    var c = connection(app: "Chrome", bundle: "com.google.Chrome", host: "example.com", ip: "203.0.113.30")
    c.processPath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    c.processTeamId = team
    return c
}
let oneTeam = MonitorTreeBuilder.build(connections: [signedConnection(team: "EQHXZ8M8AV"), signedConnection(team: "EQHXZ8M8AV")],
                                       order: MonitorRowOrder()).snapshot.apps.first!
equal(oneTeam.teamID, "EQHXZ8M8AV", "an app row knows the team that signed all its connections")
let teamRule = MonitorRuleDraft.rule(for: MonitorRuleTarget.app(oneTeam)!, processName: oneTeam.name, teamID: oneTeam.teamID,
                                     action: .allow, profile: "default", existing: nil)!
equal(teamRule.processTeamId, "EQHXZ8M8AV", "a rule made from the monitor records the app's team")
let mixed = MonitorTreeBuilder.build(connections: [signedConnection(team: "EQHXZ8M8AV"), signedConnection(team: "ATTACKER01")],
                                     order: MonitorRowOrder()).snapshot.apps.first!
check(mixed.teamID == nil, "a row that mixes two signers records no team")
let partlyUnsigned = MonitorTreeBuilder.build(connections: [signedConnection(team: "EQHXZ8M8AV"), signedConnection(team: nil)],
                                              order: MonitorRowOrder()).snapshot.apps.first!
check(partlyUnsigned.teamID == nil, "a row with an unsigned connection records no team")

// MARK: - Menu bar panel (#867)

// The panel lists Safari once, for its own process and its web content (#881).
do {
    var own = Connection(pid: 0, processName: "Safari", processPath: safariBundle + "Contents/MacOS/Safari",
                         processBundleId: "com.apple.Safari", remoteHost: "example.com", remoteIP: "203.0.113.40")
    own.bytesIn = 10
    var page = webConnection(owner: safariBundle)
    page.bytesIn = 500
    let rest = webConnection(owner: nil)
    let connections = [own, page, rest]
    let nodes = MonitorTreeBuilder.build(connections: connections, order: MonitorRowOrder()).snapshot.apps
    func rows(_ connections: [Connection]) -> [String: MenubarActivityPicks.MonitorRow] {
        MenubarActivityPicks.monitorRows(for: connections) {
            $0.webContentApp == nil ? $0.processBundleId ?? "" : "com.apple.Safari"
        }
    }
    let safari = rows(connections)["com.apple.Safari"]
    let safariNode = nodes.first { $0.id == safari?.id }
    equal(safariNode?.isWebContent, true, "Safari in the panel decides about its web pages, which move the most")
    equal(safariNode?.ruleSubject, WebContentProcess.inlineName, "and says that covers every app's pages")
    equal(safari?.isSharedWebContent, true, "and is marked as shared web content")
    let unknown = rows(connections)["com.apple.WebKit.Networking"]
    equal(nodes.first { $0.id == unknown?.id }?.displayName, WebContentProcess.title,
          "web content of an unknown app is not titled after a known one")
    equal(unknown?.isSharedWebContent, false, "and its title already says it is shared")
    own.bytesIn = 5_000
    equal(rows([own, page])["com.apple.Safari"].flatMap { row in nodes.first { $0.id == row.id } }?.name, "Safari",
          "an app that moves more itself is decided about as itself")
}

equal(MenubarActivityPicks.filling([], from: ["a", "b", "c", "d"]), ["a", "b", "c"],
      "the panel opens on the busiest apps")
equal(MenubarActivityPicks.filling(["a", "b", "c"], from: ["d", "c", "a", "b"]), ["a", "b", "c"],
      "changed traffic neither moves nor replaces a row while the panel is open")
equal(MenubarActivityPicks.filling(["a", "b"], from: ["d", "b", "a"]), ["a", "b", "d"],
      "a newcomer takes the free place under the rows already shown")
equal(MenubarActivityPicks.filling(["a", "b", "c"], from: ["d"]), ["a", "b", "c"],
      "an app that went quiet keeps its row")
let busiest = MenubarActivityPicks.busiestDestinations(of: beeper)
    .compactMap { id in beeper.destinations.first { $0.id == id }?.label }
equal(busiest, ["api.beeper.com", "203.0.113.77", "api.segment.io"],
      "an app opens on its busiest destinations")

// The block under an opened app sits above other apps' Allow and Deny, so
// nothing but the user may change how many rows it has.
func beeperNode(_ hosts: [String]) -> MonitorAppNode {
    let flows = hosts.enumerated().map { index, host in
        connection(app: "Beeper", bundle: "com.beeper.app", host: host, ip: "203.0.113.\(index + 1)", bytesIn: Int64(1000 - index))
    }
    return MonitorTreeBuilder.build(connections: flows, order: MonitorRowOrder()).snapshot.apps[0]
}
var few = MenubarActivityPicks.Opened(beeperNode(["a.example"]))
few.refresh(from: beeperNode(["b.example", "a.example", "c.example", "d.example", "e.example"]))
equal(few.destinations.map(\.label), ["a.example"], "a new destination does not grow an opened app")
equal(few.hiddenCount, 0, "a new destination does not add the line that counts the rest")
equal(few.destinations.first?.traffic.bytesIn, 999, "an opened destination still gets newer numbers")
var many = MenubarActivityPicks.Opened(beeperNode(["a.example", "b.example", "c.example", "d.example", "e.example"]))
equal(many.hiddenCount, 2, "an opened app says how many destinations it does not show")
many.refresh(from: beeperNode(["d.example"]))
equal(many.destinations.map(\.label), ["a.example", "b.example", "c.example"], "destinations that went quiet keep their rows")
equal(many.hiddenCount, 2, "the line that counts the rest stays while the app is open")
var addressOnly = connection(app: "Beeper", bundle: "com.beeper.app", host: "", ip: "203.0.113.9", bytesIn: 10)
var unnamed = MenubarActivityPicks.Opened(MonitorTreeBuilder.build(connections: [addressOnly], order: MonitorRowOrder()).snapshot.apps[0])
addressOnly.resolvedName = "github.com"
addressOnly.bytesIn = 20
let nowNamed = MonitorTreeBuilder.build(connections: [addressOnly], order: MonitorRowOrder()).snapshot.apps[0]
unnamed.refresh(from: nowNamed)
equal(unnamed.destinations.first?.label, "203.0.113.9", "a name learned while the app is open does not relabel its row")
equal(unnamed.destinations.first?.labelIsSeenName, false, "a name learned while the app is open does not add a line to its row")
equal(unnamed.destinations.first?.traffic.bytesIn, 20, "a row that keeps its label still gets newer numbers")
let reopened = MenubarActivityPicks.Opened(nowNamed).destinations.first
check(reopened?.labelIsSeenName == true && reopened?.remoteIP == "203.0.113.9", "the next opening shows the name with the address its rule covers")

// #885: narrowing a row by search or "Denied" only changes which destinations
// it shows, so a rule made from it is the one the whole row would make.
var deniedElsewhere = signedConnection(team: "EQHXZ8M8AV")
deniedElsewhere.remoteHost = "blocked.example.org"
deniedElsewhere.remoteIP = "203.0.113.31"
deniedElsewhere.status = .denied
let unfiltered = MonitorTreeBuilder.build(connections: [signedConnection(team: "EQHXZ8M8AV"), deniedElsewhere],
                                          order: MonitorRowOrder()).snapshot
let filters = [("a search", MonitorTreeFilter.apply(query: "blocked", to: unfiltered)),
               ("the Denied filter", MonitorTreeFilter.apply(query: "", deniedOnly: true, to: unfiltered))]
for (filter, result) in filters {
    let whole = unfiltered.apps.first!
    let narrowed = result.apps.first!
    equal(narrowed.destinations.map(\.remoteHost), ["blocked.example.org"], "\(filter) leaves only the matching destination")
    equal(narrowed.teamID, "EQHXZ8M8AV", "a row narrowed by \(filter) keeps the app's signing team")
    var restored = narrowed
    restored.destinations = whole.destinations
    check(restored == whole, "\(filter) changes nothing but the destinations")
    let destination = narrowed.destinations.first!
    for (kind, target) in [("app", MonitorRuleTarget.app(narrowed)!),
                           ("destination", MonitorRuleTarget.destination(destination, in: narrowed)!)] {
        equal(target.signerTeamID, "EQHXZ8M8AV", "the \(kind) target under \(filter) finds an allow rule tied to the team")
        let rule = MonitorRuleDraft.rule(for: target, processName: narrowed.name, teamID: narrowed.teamID,
                                         action: .allow, profile: "default", existing: nil)!
        equal(rule.processTeamId, "EQHXZ8M8AV", "a rule made from the \(kind) row under \(filter) records the team")
    }
}

if failures > 0 {
    FileHandle.standardError.write(Data("monitor tree harness: \(failures) failure(s)\n".utf8))
    exit(1)
}
print("monitor tree harness: PASS: all checks")
SWIFT

printf 'monitor tree verification: compiling the shipping grouping model\n'
swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift \
  "$MODEL" \
  "$ROOT/Sources/GUI/App/WebContentOwner.swift" \
  "$PICKS" \
  "$TMP/main.swift" \
  -lsqlite3 \
  -o "$TMP/monitor_tree_harness"

"$TMP/monitor_tree_harness"

printf 'monitor tree verification: PASS\n'
