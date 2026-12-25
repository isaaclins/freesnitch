#!/usr/bin/env bash
# The Rules window lists every profile's rules, not only the policy in force.
#
# `state.rules` is the active policy (Always plus the active profile), which is
# what the extension enforces. The Rules window and the Profiles counts read it,
# so every other profile looked empty ("Nothing in <profile>") although its
# rules were stored. They now read `displayedRules`: every profile's rules from
# the helper (RulesInEveryProfile), falling back to the policy in force.
#
# The display list is compiled from the real source and run through what the
# app does with it: a first read, reads that finish out of order, a failed
# read after a good one, and usage updates. The wiring into the views is
# checked on the source, because the views cannot be compiled on their own.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freefirewall-rules-every-profile.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
fail() { printf 'rules window every profile: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'rules window every profile: PASS: %s\n' "$*"; }

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0
    static func check(_ ok: Bool, _ label: String) {
        print("rules window every profile: \(ok ? "PASS" : "FAIL"): \(label)")
        if !ok { failures += 1 }
    }
    static func rule(_ host: String, _ profile: String) -> Rule {
        Rule(remoteHost: host, direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: profile)
    }

    static func main() {
        let always = rule("always.example", Profile.alwaysName)
        let home = rule("home.example", "default")
        let work = rule("work.example", "Work")
        let inForce = [always, home]
        let every = [always, home, work]

        var reads = RulesInEveryProfile()
        check(reads.displayed(inForce: inForce).map(\.id) == inForce.map(\.id),
              "before any read the window shows the policy in force")

        let first = reads.beginRead()
        check(reads.finishRead(first, with: every), "the newest read publishes")
        check(reads.displayed(inForce: inForce).contains { $0.profile == "Work" },
              "a profile that isn't active has its rules listed")

        // Two reads in flight; the older answer arrives last and is dropped.
        let older = reads.beginRead()
        let newer = reads.beginRead()
        let removed = [always, home]
        check(reads.finishRead(newer, with: removed), "the newer read publishes")
        check(!reads.finishRead(older, with: every), "an older read that finishes late is dropped")
        check(!reads.displayed(inForce: inForce).contains { $0.id == work.id },
              "a late older read does not bring back a removed rule")

        // A failed read after a good one falls back, never keeps the old list.
        _ = reads.finishRead(reads.beginRead(), with: every)
        check(reads.finishRead(reads.beginRead(), with: nil), "a failed read is taken")
        check(reads.rules == nil && reads.displayed(inForce: inForce).map(\.id) == inForce.map(\.id),
              "a failed read falls back to the policy in force")

        // Usage reaches the listed rules without another read.
        var usage = RulesInEveryProfile()
        _ = usage.finishRead(usage.beginRead(), with: every)
        var used = home
        used.hitCount = 7
        used.lastUsedAt = Date(timeIntervalSince1970: 1_700_000_000)
        check(usage.applyUsage([used.id: used]), "a new hit count is reported as a change")
        let shown = usage.displayed(inForce: inForce).first { $0.id == home.id }
        check(shown?.hitCount == 7 && shown?.lastUsedAt == used.lastUsedAt, "the hit count and last use are updated")
        check(!usage.applyUsage([used.id: used]), "the same usage again changes nothing")
        var empty = RulesInEveryProfile()
        check(!empty.applyUsage([used.id: used]) && empty.rules == nil, "usage never invents a list before a read")

        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT

xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/RulesInEveryProfile.swift" "$TMP/verify.swift"
"$TMP/run"

APP_STATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
RULES_MANAGER="$ROOT/Sources/GUI/Views/RulesManager.swift"
PROFILES="$ROOT/Sources/GUI/Views/ProfilesSettings.swift"
MONITOR="$ROOT/Sources/GUI/Views/NetworkMonitor.swift"

# The Rules window and the Profiles counts list every profile's rules.
# (The export guard below reads both on purpose.)
grep -Eq 'state\.rules\.(count|filter|first|isEmpty)|= state\.rules$' <<<"$(grep -v '^\s*///' "$RULES_MANAGER" | grep -Fv 'state.rules.isEmpty && state.displayedRules.isEmpty')" \
  && fail "RulesManager lists state.rules, which holds only the active profile's rules"
grep -q 'state\.rules\.filter' "$PROFILES" && fail "ProfilesSettings counts rules from state.rules"
grep -Fq 'var rules = state.displayedRules' "$RULES_MANAGER" || fail "the Rules window does not list displayedRules"
grep -Fq 'state.displayedRules.filter { $0.profile == profile.name' "$PROFILES" || fail "ProfilesSettings does not count displayedRules"
grep -Fq 'everyProfileReads.displayed(inForce: rules)' "$APP_STATE" || fail "displayedRules does not fall back to the policy in force"
# Every authoritative snapshot also refreshes the display list.
awk '/func syncSharedRules/{f=1} f&&/self\.rules = snapshot\.rules/{r=1} f&&r&&/self\.refreshRulesInEveryProfile\(\)/{ok=1; exit} f&&/^    }$/{exit} END{exit !ok}' "$APP_STATE" \
  || fail "the every-profile list is not refreshed with the policy"
# An empty export is still refused while the policy in force has rules.
grep -Fq 'guard !rules.isEmpty || (state.rules.isEmpty && state.displayedRules.isEmpty)' "$RULES_MANAGER" \
  || fail "an empty export is no longer refused while rules are in force"
pass "the Rules window and Profiles counts read every profile's rules"

# Enforcement is unchanged: the Network Monitor still judges by the policy in force.
grep -Fq 'tree.updateDecisions(rules: state.rules' "$MONITOR" || fail "the Network Monitor no longer judges by the policy in force"
grep -q 'displayedRules' "$MONITOR" && fail "the Network Monitor judges by rules that are not in force"
pass "enforcement and the Network Monitor still use the policy in force"
