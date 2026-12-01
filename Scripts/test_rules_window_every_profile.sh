#!/usr/bin/env bash
# The Rules window lists every profile's rules, not only the policy in force.
#
# `state.rules` is the active policy (Always plus the active profile), which is
# what the extension enforces. The Rules window and the Profiles counts read it,
# so every other profile looked empty ("Nothing in <profile>") although its
# rules were stored. They now read `displayedRules`: every profile's rules from
# the helper, falling back to the policy in force when that read fails. Rules
# of an inactive profile are already drawn as not in force (`appliesNow`).
#
# Static checks, because the views cannot be compiled on their own.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { printf 'rules window every profile: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'rules window every profile: PASS: %s\n' "$*"; }

APP_STATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
RULES_MANAGER="$ROOT/Sources/GUI/Views/RulesManager.swift"
PROFILES="$ROOT/Sources/GUI/Views/ProfilesSettings.swift"
MONITOR="$ROOT/Sources/GUI/Views/NetworkMonitor.swift"

# The Rules window and the Profiles counts never read the active policy alone.
if grep -n 'state\.rules\b' "$RULES_MANAGER" | grep -v '^\s*[0-9]*:\s*///' | grep -q .; then
  fail "RulesManager reads state.rules, which holds only the active profile's rules"
fi
grep -q 'state\.rules\b' "$PROFILES" && fail "ProfilesSettings counts rules from state.rules"
grep -Fq 'state.displayedRules' "$RULES_MANAGER" || fail "RulesManager does not list displayedRules"
grep -Fq 'state.displayedRules' "$PROFILES" || fail "ProfilesSettings does not count displayedRules"
pass "the Rules window and Profiles counts read every profile's rules"

# The display list comes from the helper's every-profile read and falls back
# to the policy in force; a failed read never keeps a stale list.
grep -Fq 'var displayedRules: [Rule] { rulesInEveryProfile ?? rules }' "$APP_STATE" \
  || fail "displayedRules does not fall back to the policy in force"
grep -Fq 'helper.allRulesInEveryProfile' "$APP_STATE" || fail "AppState does not read every profile's rules"
grep -A12 'private func refreshRulesInEveryProfile' "$APP_STATE" | grep -Fq 'self.rulesInEveryProfile = nil' \
  || fail "a failed every-profile read keeps the old list"
grep -A12 'private func refreshRulesInEveryProfile' "$APP_STATE" | grep -Fq 'request == self.everyProfileRequestSequence' \
  || fail "an older every-profile read can overwrite a newer one"
grep -A20 'func syncSharedRules' "$APP_STATE" | grep -Fq 'self.refreshRulesInEveryProfile()' \
  || fail "the every-profile list is not refreshed with the policy"
pass "the display list is read from the helper and falls back safely"

# Enforcement is unchanged: the extension and the Network Monitor still use
# the policy in force only.
grep -Fq 'self.rules = snapshot.rules' "$APP_STATE" || fail "the policy in force no longer comes from the snapshot"
grep -Fq 'tree.updateDecisions(rules: state.rules' "$MONITOR" || fail "the Network Monitor no longer judges by the policy in force"
grep -q 'displayedRules' "$MONITOR" && fail "the Network Monitor judges by rules that are not in force"
pass "enforcement and the Network Monitor still use the policy in force"
