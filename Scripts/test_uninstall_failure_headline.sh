#!/usr/bin/env bash
# Replays #619: when the privileged uninstall step fails, the Uninstall screen's
# headline and body must match the step that failed. A failed history or
# database delete must not say the firewall rules were not removed, and a
# failed pf flush must not say FreeFirewall has stopped filtering.
#
# Compiles the shipping `PrivilegedUninstall.Step` (cut out of
# PrivilegedUninstall.swift, which also imports AppKit and so cannot be
# compiled whole in a harness) and checks the text of every step. Also checks
# that the screen takes its headline and body from the step. Nothing here
# touches pf, launchd, the real app or any file outside the scratch folder.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-uninstall-headline.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'uninstall failure headline: FAIL: %s\n' "$*" >&2; exit 1; }

SRC="$ROOT/Sources/GUI/App/PrivilegedUninstall.swift"
start="$(grep -n '^    enum Step: Int, CaseIterable {' "$SRC" | cut -d: -f1)"
[[ -n "$start" ]] || fail "PrivilegedUninstall.Step was not found"
end="$(awk -v s="$start" 'NR > s && /^    }$/ { print NR; exit }' "$SRC")"
[[ -n "$end" ]] || fail "the end of PrivilegedUninstall.Step was not found"

{
  echo 'import Foundation'
  echo '#if os(Linux)'
  echo 'extension String { init(localized value: String) { self = value } }'
  echo '#endif'
  echo 'enum PrivilegedUninstall {'
  sed -n "${start},${end}p" "$SRC"
  echo '}'
} > "$TMP/step.swift"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ ok: Bool, _ what: String) {
    print("uninstall failure headline: \(ok ? "PASS" : "FAIL"): \(what)")
    if !ok { failures += 1 }
}

typealias Step = PrivilegedUninstall.Step

// Steps that run after the anchor was flushed and loaded empty: the firewall
// rules are cleared, so only data or the command link is left.
for step in [Step.commandLink, .insights, .database] {
    check(!step.failureHeadline.contains("firewall rules"),
          "\(step): the headline does not say the firewall rules were not removed: \(step.failureHeadline)")
    check(!step.failureHeadline.contains("helper"),
          "\(step): the headline does not blame the helper: \(step.failureHeadline)")
    check(step.failureBody.contains("firewall rules are cleared"),
          "\(step): the body says the firewall rules are cleared")
    check(!step.firewallRulesMayRemain, "\(step): the rules are not reported as possibly still loaded")
}
check(Step.insights.failureHeadline.contains("connection history"), "the history step is named")
check(Step.database.failureHeadline.contains("rules database"), "the database step is named")
check(Step.commandLink.failureHeadline.contains("freefirewall command"), "the command link step is named")

// Steps that empty the rules file and the anchor: the Mac may still filter.
for step in [Step.emptyAnchorFile, .flushAnchor, .loadEmptyAnchor] {
    check(step.firewallRulesMayRemain, "\(step): the rules are reported as possibly still loaded")
    check(step.failureHeadline.contains("firewall rules"), "\(step): the headline names the firewall rules: \(step.failureHeadline)")
    check(step.failureBody.contains("may still be loaded"), "\(step): the body says the rules may still be loaded")
    check(step.failureBody.contains("may still be filtering"), "\(step): the body says the Mac may still be filtering")
    check(!step.failureBody.contains("isn’t protecting"), "\(step): the body does not say FreeFirewall stopped filtering")
}

// Every step has its own text, none of it the old catch-all headline.
let headlines = Step.allCases.map(\.failureHeadline)
check(!headlines.contains("FreeFirewall couldn’t finish removing its firewall rules and data"),
      "no step uses the old catch-all headline")

// Under a headline that names the step, only the command's own words are
// shown: the step sentence is not repeated.
for step in Step.allCases {
    check(step.commandMessage(in: step.failureDescription).isEmpty,
          "\(step): a reason with nothing from the command shows nothing under the headline")
    check(step.commandMessage(in: step.failureDescription + "\nOperation not permitted") == "Operation not permitted",
          "\(step): the command's own message is kept")
}
check(Step.database.commandMessage(in: "something else") == "something else", "a reason that is not the step's is kept whole")

if failures > 0 { print("uninstall failure headline: FAIL (\(failures))"); exit(1) }
print("uninstall failure headline: PASS")
SWIFT

swiftc "$TMP/step.swift" "$TMP/main.swift" -o "$TMP/verify" 2>"$TMP/build.log" \
  || { cat "$TMP/build.log" >&2; fail "the harness did not compile"; }
"$TMP/verify"

# The screen must take its headline and body from the step that failed.
VIEW="$ROOT/Sources/GUI/Views/UninstallView.swift"
grep -q 'failureHeadline(step.failureHeadline)' "$VIEW" || fail "UninstallView does not use the failed step's headline"
grep -q 'Text(step.failureBody)' "$VIEW" || fail "UninstallView does not use the failed step's body"
grep -q 'step.commandMessage(in: reason)' "$VIEW" || fail "UninstallView repeats the step sentence under its headline"
grep -q 'case cleanupFailed(String, step: PrivilegedUninstall.Step?)' "$VIEW" || fail "cleanupFailed does not carry the failed step"
grep -q 'step: Step(rawValue: code)' "$SRC" || fail "PrivilegedUninstall.run does not report the failed step"
printf 'uninstall failure headline: view wiring PASS\n'
