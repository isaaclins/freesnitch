#!/usr/bin/env bash
# The Rules window's Status column says whether a rule is in force.
#
# A rule of a profile that isn't the active one is stored and switched on, but
# nothing enforces it until that profile becomes active. It used to read
# "Enabled", the same as the rules in force (#840). It now reads "Not active";
# rules of the active profile and of Always still read "Enabled" (or
# "Temporary"), and a switched-off rule reads "Disabled" wherever it lives.
#
# RuleStatus is compiled from the real source and run on those rules. The
# wiring into the table, the inspector and the Status sort is checked on the
# source, because the views cannot be compiled on their own.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freefirewall-rule-status.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
fail() { printf 'rule status: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'rule status: PASS: %s\n' "$*"; }

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0
    static func check(_ ok: Bool, _ label: String) {
        print("rule status: \(ok ? "PASS" : "FAIL"): \(label)")
        if !ok { failures += 1 }
    }
    static func rule(_ host: String, _ profile: String, enabled: Bool = true, temporary: Bool = false) -> Rule {
        Rule(remoteHost: host, direction: .outgoing, action: .allow, scope: .domain, priority: 50,
             profile: profile, enabled: enabled, temporary: temporary)
    }

    static func main() {
        // The demo: Home is active, Calendar and Notes belong to Work.
        let active = "Home"
        let always = rule("always.example", Profile.alwaysName)
        let home = rule("home.example", "Home")
        let calendar = rule("calendar.example", "Work")
        let homeTemporary = rule("temp.example", "Home", temporary: true)
        let workTemporary = rule("temp-work.example", "Work", temporary: true)
        let workOff = rule("off-work.example", "Work", enabled: false)
        let alwaysOff = rule("off.example", Profile.alwaysName, enabled: false)

        func status(_ r: Rule) -> RuleStatus { RuleStatus(r, activeProfile: active) }

        check(status(calendar) == .notActive(profile: "Work"), "a rule of an inactive profile is not active")
        check(status(calendar).label == "Not active", "it reads Not active, not Enabled")
        check(!status(calendar).inForce, "it is not shown as in force")
        check(status(workTemporary) == .notActive(profile: "Work"), "a temporary rule of an inactive profile is not active either")

        check(status(home) == .enabled && status(home).label == "Enabled", "a rule of the active profile reads Enabled")
        check(status(always) == .enabled && status(always).label == "Enabled", "an Always rule reads Enabled")
        check(status(homeTemporary) == .temporary && status(homeTemporary).label == "Temporary", "a temporary rule in force reads Temporary")
        check(status(home).inForce && status(always).inForce && status(homeTemporary).inForce, "rules in force are shown as in force")

        check(status(workOff) == .disabled && status(alwaysOff) == .disabled, "a switched-off rule reads Disabled in any profile")

        // Switching profile moves the rules with it.
        check(RuleStatus(calendar, activeProfile: "Work") == .enabled, "the Work rule is Enabled once Work is active")
        check(RuleStatus(home, activeProfile: "Work") == .notActive(profile: "Home"), "and the Home rule waits then")

        // Sorting groups what does nothing right now before what is in force.
        let ranks = [workOff, calendar, homeTemporary, home].map { status($0).sortRank }
        check(ranks == ranks.sorted() && Set(ranks).count == 4, "the sort order is Disabled, Not active, Temporary, Enabled")

        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT

xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/RuleStatus.swift" "$TMP/verify.swift"
"$TMP/run"

RULES_MANAGER="$ROOT/Sources/GUI/Views/RulesManager.swift"
grep -q 'statusLabel' "$RULES_MANAGER" && fail "RulesManager still shows a status that ignores the active profile"
grep -Fq 'let status = RuleStatus(rule, activeProfile: activeProfileName)' "$RULES_MANAGER" \
  || fail "the Status column does not read RuleStatus with the active profile"
grep -Fq 'infoField("Status", RuleStatus(r, activeProfile: activeProfileName).label)' "$RULES_MANAGER" \
  || fail "the inspector's Status does not read RuleStatus with the active profile"
grep -Fq 'first.keyPath == \Rule.statusSortKey' "$RULES_MANAGER" \
  || fail "sorting by Status does not rank with RuleStatus"
pass "the table, the inspector and the Status sort use the active profile"

python3 - "$ROOT/Resources/Localizable.xcstrings" <<'PY' || fail "Not active has no Russian translation"
import json, sys
s = json.load(open(sys.argv[1]))["strings"]["rule-status.not-active"]["localizations"]
assert s["en"]["stringUnit"]["value"] == "Not active" and s["ru"]["stringUnit"]["value"]
PY
pass "Not active is translated"
