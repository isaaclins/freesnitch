#!/usr/bin/env bash
# A helper that can't be read doesn't mean nothing is filtered (#863).
#
# When the helper did not return the rules in time, the app said "FreeFirewall
# is not filtering traffic", although the network extension kept enforcing the
# last rules it received. This drives what the app remembers about the
# extension's rules through the real source, and checks that the app uses it
# wherever it says whether the firewall filters. Each wiring check also runs
# against a copy with the fix taken out.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-slow-helper.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        FileHandle.standardError.write(Data(("slow helper harness: FAIL: " + message + "\n").utf8))
        exit(1)
    }
}
typealias Status = SharedRuleBridge.SnapshotStatus
let ready = Status.ready(for: SharedRuleBridge.Snapshot(mode: .alert, rules: [], generation: 4, epoch: 1))

var held = ExtensionRulesHeld()
expect(!held.holdsRules, "rules are claimed before the extension answered anything")
held.answered(.unavailable("no rules received"))
expect(!held.holdsRules, "an extension without rules counts as filtering")
held.answered(.invalid("unreadable saved policy"))
expect(!held.holdsRules, "an extension whose saved policy was unreadable counts as filtering")
held.answered(ready)
expect(held.holdsRules, "accepted rules are not remembered")
held.answered(.invalid("unreadable payload"))
expect(held.holdsRules, "an unreadable payload drops the rules the extension kept")
held.lost()
expect(!held.holdsRules, "a lost link still claims the rules")
held.answered(.invalid("older session", generation: 4, epoch: 2, rejection: .olderSession))
expect(held.holdsRules, "an extension that refuses rules because of the ones it holds counts as empty")
held.answered(.unavailable("link failed"))
expect(!held.holdsRules, "a failed delivery still claims rules nobody can confirm")
print("slow helper harness: only the extension's own answers say whether it holds rules")
SWIFT
swiftc "$ROOT"/Sources/Shared/*.swift "$TMP/main.swift" -lsqlite3 -o "$TMP/harness"
"$TMP/harness"

function_body() {
  awk -v sig="$2" 'index($0, sig) {a=1} a {print} a && /^    }$/ {exit}' "$1"
}

check_wiring() {
  local gui="$1/Sources/GUI" state sem body failed
  state="$gui/ViewModels/AppState.swift"
  sem="$gui/App/SystemExtensionManager.swift"
  body="$(function_body "$state" 'func syncSharedRules()')"
  # From the failed fetch to its return: nothing there touches what the
  # extension holds.
  failed="$(awk '/guard let snapshot else \{/{a=1} a{print} a&&/^ *return$/{exit}' <<<"$body")"
  grep -Fq 'publishFilterSnapshotStatus(.unavailable(message))' <<<"$failed" \
    || { echo "a failed fetch is not published"; return 1; }
  ! grep -Fq 'extensionRules' <<<"$failed" \
    || { echo "a helper that can't be read changes what the extension is said to hold"; return 1; }
  grep -Fq 'self.extensionRules.answered(status)' <<<"$body" \
    || { echo "the extension's answer to delivered rules is not remembered"; return 1; }
  body="$(function_body "$sem" 'private func recordSnapshotStatus(')"
  grep -A1 -F 'if snapshotStatus.isReady || state?.extensionRules.holdsRules == true {' <<<"$body" | grep -F 'status = .active' >/dev/null \
    || { echo "an extension that holds rules is shown as failed"; return 1; }
  grep -Fq 'state.extensionRegistered(remoteStatus)' <<<"$(function_body "$sem" 'private func registerIPC(')" \
    || { echo "the rules the extension reports on connecting are ignored"; return 1; }
  local fn
  for fn in 'private func extensionLinkLost(' 'private func showNotFiltering(' 'private func runFilterRestart('; do
    grep -Fq 'state?.extensionRulesLost()' <<<"$(function_body "$sem" "$fn")" \
      || { echo "$fn keeps claiming rules of an extension that is gone"; return 1; }
  done
  # Reopened with the filter already on and the helper slow.
  grep -Fq 'connectIfFilterIsOn()' <<<"$(function_body "$sem" 'private func failAbandonedTurnOn(')" \
    || { echo "a turn-on without rules never asks a running extension"; return 1; }
  body="$(function_body "$sem" 'private func connectIfFilterIsOn(')"
  grep -Fq 'guard filterIsOn, self.abandonedTurnOnShown, !self.persistenceCycle.enableRequested,' <<<"$body" \
    && grep -Fq 'self.registerIPC()' <<<"$body" \
    || { echo "connecting to a running extension does not check that the filter is on"; return 1; }
  ! grep -Eq 'saveToPreferences|isEnabled = ' <<<"$body" \
    || { echo "connecting to a running extension changes the filter configuration"; return 1; }
  # What the person sees.
  grep -Fq 'case .active where !snapshotStatus.isReady && extensionHoldsRules:' "$gui/Views/HelperBanner.swift" \
    || { echo "the banner does not tell a late change from no filtering"; return 1; }
  grep -Fq '(state.filterSnapshotStatus.isReady || state.extensionRules.holdsRules)' "$gui/App/MenubarController.swift" \
    || { echo "the menu bar shows the firewall as off while it filters"; return 1; }
}

check_wiring "$ROOT" || { echo "slow helper status: FAIL"; exit 1; }
echo "slow helper status: wiring present in the sources"

without() { # <name> <file> <from> <to>
  local copy="$TMP/mut-$1"
  mkdir -p "$copy/Sources"
  cp -R "$ROOT/Sources/GUI" "$copy/Sources/"
  python3 - "$copy/Sources/GUI/$2" "$3" "$4" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
if old not in text:
    sys.exit("mutation text not found: " + old)
open(path, "w").write(text.replace(old, new))
PY
  if check_wiring "$copy" >/dev/null; then
    echo "slow helper status: FAIL: the checks pass with '$1' taken out"
    exit 1
  fi
  echo "slow helper status: '$1' taken out is caught"
}

without shown-as-failed App/SystemExtensionManager.swift ' || state?.extensionRules.holdsRules == true' ''
without helper-failure-clears ViewModels/AppState.swift 'self.publishFilterSnapshotStatus(.unavailable(message))' \
  'self.extensionRules.lost(); self.publishFilterSnapshotStatus(.unavailable(message))'
without answer-forgotten ViewModels/AppState.swift 'self.extensionRules.answered(status)' ''
without registration-ignored App/SystemExtensionManager.swift 'state.extensionRegistered(remoteStatus)' ''
without lost-link-kept App/SystemExtensionManager.swift 'state?.extensionRulesLost()' ''
without reopened-stays-failed App/SystemExtensionManager.swift $'= true\n        connectIfFilterIsOn()' '= true'
without off-filter-connected App/SystemExtensionManager.swift 'guard filterIsOn, self.' 'guard self.'
without banner-says-off Views/HelperBanner.swift ' where !snapshotStatus.isReady && extensionHoldsRules' ' where false'
without icon-says-off App/MenubarController.swift ' || state.extensionRules.holdsRules' ''

echo "slow helper status verification: PASS"
