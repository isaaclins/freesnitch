#!/usr/bin/env bash
# Regression harness for overlapping Repair Helper attempts (issue #216) and
# for a Repair Helper overlapping the automatic update restart (issue #547).
#
# The repair guard checked a flag that nothing ever set, so a second click on
# Repair Helper while the first attempt was still prompting, registering or
# waiting for the helper started another registration or privileged kickstart.
# This compiles the real HelperRepairGate.swift, replays the clicks of each
# repair path, and checks that HelperClient and the banner use the gate.
# Issue #727: the re-check after a successful update restart read the version
# state before the restarted helper had answered, so a restart that worked
# showed the manual command until the next ping.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-repair-gate.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func expect(_ ok: Bool, _ what: String) {
    if ok { print("ok   \(what)") } else { print("FAIL \(what)"); failures += 1 }
}

// Mirrors HelperClient.repairHelperInternal: a click either starts an attempt
// (state goes to .inProgress) or does nothing.
var gate = HelperRepairGate()
var state = HelperRepairState.idle
var started = 0
func click() {
    guard gate.begin(state: state) else { return }
    started += 1
    state = .inProgress
}

// Kickstart path: two clicks before the authorization prompt is answered.
click(); click()
expect(started == 1, "a second click during the authorization prompt starts nothing")
expect(gate.isHeld, "polling stays paused while the prompt is open")
// The user cancels the prompt.
gate.release(); state = .idle
click()
expect(started == 2, "after a cancelled prompt Repair Helper works again")

// The kickstart succeeds; the gate is held through the 1.5 s settle delay.
click()
expect(started == 2, "a click during the post-kickstart settle delay starts nothing")
gate.release(); state = .idle

// Registration path: register() returned, the helper hasn't reconnected yet.
click()
gate.release()            // registerAbsentService releases to resume polling
expect(!gate.isHeld, "polling resumes while waiting for the registered helper")
click()
expect(started == 3, "a click while waiting for the registered helper to reconnect starts nothing")
// The confirmation timer gives up and asks for the manual step.
state = .manualRequired("run the kickstart command")
click()
expect(started == 4, "after a reported failure Repair Helper can be tried again")

// A failure on the privileged side releases the gate with the message.
gate.release(); state = .manualRequired("restart failed")
click()
expect(started == 5, "after a failed restart Repair Helper can be tried again")

// #547: the automatic restart after an in-place update and a manual click.
// Mirrors HelperClient.requestUpdateRestart: it starts through the gate and
// its callbacks report only while it still owns the restart.
gate = HelperRepairGate(); state = .idle; started = 0
var banner = "stale"
func automaticRestart() -> UUID? {
    guard let id = gate.beginAutomaticRestart(state: state) else { return nil }
    banner = "restarting"
    return id
}
func automaticRecheck(_ id: UUID, stillStale: Bool) {
    guard gate.endAutomaticRestart(id) else { return }
    if stillStale { banner = "automatic restart failed" }
}

// The banner offers Repair Helper as soon as the mismatch shows; the user
// clicks while the helper is restarting itself.
let first = automaticRestart()
expect(first != nil, "the automatic restart starts when nothing else runs")
expect(gate.isAutomaticRestartRunning, "the banner learns the automatic restart is running")
click()
expect(started == 0, "a click during the automatic restart starts no privileged kickstart")
expect(!gate.isHeld, "polling keeps running during the automatic restart")
automaticRecheck(first!, stillStale: true)
expect(banner == "automatic restart failed", "the automatic restart reports its own outcome")
click()
expect(started == 1, "once the automatic restart reported back, Repair Helper works")

// The other way round: a manual repair is running when the helper answers
// with the old build again. The automatic restart is skipped.
expect(automaticRestart() == nil, "no automatic restart while a manual repair holds the gate")
gate.release()            // registration returned, waiting for the helper
expect(automaticRestart() == nil, "no automatic restart while a manual repair waits for the helper")
expect(banner == "automatic restart failed", "a skipped automatic restart writes nothing to the banner")
state = .idle

// A late re-check from a restart that already ended (timed out, or the
// helper came back with the installed build) reports nothing.
let second = automaticRestart()!
gate.endAnyAutomaticRestart()   // the installed build answered
banner = "connected"
automaticRecheck(second, stillStale: true)
expect(banner == "connected", "a re-check after the helper came back reports nothing")
expect(!gate.isAutomaticRestartRunning, "the button is back once the helper answered")
let third = automaticRestart()!
expect(gate.endAutomaticRestart(third), "the timeout ends a restart whose reply never came")
banner = "timed out"
automaticRecheck(third, stillStale: true)
expect(banner == "timed out", "a reply after the timeout reports nothing")

// #727: the re-check after the restart reply. Mirrors HelperClient: ping()
// handles the answer first (the installed build ends the restart and clears
// the banner), then the re-check concludes; a missed answer concludes on the
// timeout. Before the fix the re-check read the pre-restart state right away.
var mismatch = true
func conclude(_ id: UUID) {
    guard gate.endAutomaticRestart(id) else { return }
    banner = "run the manual command"
}
func pingAnswer(installedBuild: Bool, recheck id: UUID?) {
    if installedBuild {
        mismatch = false
        gate.endAnyAutomaticRestart()
        banner = "connected"
    } else {
        mismatch = true
    }
    if let id { conclude(id) }
}

// The restart worked: the fresh answer carries the installed build.
let worked = automaticRestart()!
expect(mismatch, "before the fresh answer the state is still the old build")
expect(banner == "restarting", "nothing is concluded before the fresh answer")
pingAnswer(installedBuild: true, recheck: worked)
expect(banner == "connected", "a restart that worked never shows the manual command")
conclude(worked)            // the missed-answer timeout fires later
expect(banner == "connected", "the timeout after a fresh answer reports nothing")

// The restarted helper still answers with the old build.
let stale = automaticRestart()!
pingAnswer(installedBuild: false, recheck: stale)
expect(banner == "run the manual command", "a helper still on the old build asks for the manual command")
expect(!gate.isAutomaticRestartRunning, "the re-check ends the restart")

// No answer at all: only the timeout concludes.
let silent = automaticRestart()!
expect(banner == "restarting", "a silent helper shows the restart as running")
conclude(silent)
expect(banner == "run the manual command", "a missed answer asks for the manual command")

exit(failures == 0 ? 0 : 1)
SWIFT

xcrun swiftc -o "$TMP/gate" "$ROOT/Sources/GUI/App/HelperRepairGate.swift" "$TMP/main.swift"
"$TMP/gate"

client="$ROOT/Sources/GUI/App/HelperClient.swift"
banner="$ROOT/Sources/GUI/Views/HelperBanner.swift"
card="$ROOT/Sources/GUI/Views/NoticeCard.swift"
fail() { echo "FAIL $1"; exit 1; }

grep -q 'guard !DemoMode.isOn, repairGate.begin(state: repairState) else { return }' "$client" \
  || fail "repairHelperInternal starts through the gate"
grep -q 'repairConfirmationID = UUID()' <<<"$(grep -A4 'guard !DemoMode.isOn, repairGate.begin(state: repairState) else { return }' "$client")" \
  || fail "a new attempt cancels an earlier registration's confirmation timer"
grep -q 'isRepairing' "$client" && fail "the old never-set isRepairing flag is gone"
grep -q 'guard let self, !self.repairGate.isHeld else { return }' "$client" \
  || fail "polling pauses while a repair holds the gate"
# Every repairState that ends an attempt releases the gate first.
# Each exit of a repair attempt releases the gate: read the lines right
# after each exit's marker, so a release dropped from one of them fails.
releases_after() {  # <marker> <lines> : a release within <lines> after <marker>
  awk -v m="$1" -v n="$2" 'index($0, m) { hit = NR } hit && NR > hit && NR <= hit + n && /repairGate\.release\(\)/ { found = 1 } END { exit !found }' "$client"
}
releases_after 'private func finishRepairFailure(' 3 || fail "a reported failure releases the gate"
releases_after 'case .failure(.cancelled):' 1 || fail "a cancelled prompt releases the gate"
releases_after 'DispatchQueue.main.asyncAfter(deadline: .now() + 1.5)' 2 || fail "a finished kickstart releases the gate"
releases_after 'if installState == .requiresApproval {' 4 || fail "a returned registration releases the gate"
grep -q 'state?.helperRepairRunning = repairGate.isHeld' "$client" \
  || fail "the banner learns when the gate is held"
grep -q 'state?.helperUpdateRestartRunning = repairGate.isAutomaticRestartRunning' "$client" \
  || fail "the banner learns when the automatic restart runs"
grep -q 'guard let restart = repairGate.beginAutomaticRestart(state: repairState) else { return }' <<<"$(grep -A6 'private func requestUpdateRestart(' "$client")" \
  || fail "the automatic restart starts through the gate"
[ "$(grep -c 'repairGate.endAutomaticRestart(restart)' "$client")" -ge 4 ] \
  || fail "every exit of the automatic restart ends it through the gate"
grep -q 'guard let self, self.repairGate.ownsAutomaticRestart(restart) else { return }' "$client" \
  || fail "the restart reply reports only while it owns the restart"
# #727: the re-check decides from the restarted helper's own answer.
recheck="$(awk '/private func recheckAfterUpdateRestart\(/ { on = 1 } on { print } on && /^    }$/ { exit }' "$client")"
[ -n "$recheck" ] || fail "the update restart has its own re-check"
grep -q 'hasVersionMismatch' <<<"$recheck" \
  && fail "the re-check does not read the version state from before the restart"
grep -q 'reconnectAndPing(force: true) { _ in conclude() }' <<<"$recheck" \
  || fail "the re-check concludes when the restarted helper answers"
grep -q 'DispatchQueue.main.asyncAfter(deadline: .now() + 5)' <<<"$recheck" \
  || fail "a missed answer concludes the re-check after a timeout"
grep -q 'replyTimeout.cancel()' <<<"$(grep -A1 'guard let self, self.repairGate.ownsAutomaticRestart(restart) else { return }' "$client")" \
  || fail "the restart reply cancels the 15 second reply timeout"
grep -q 'defer { answered?(version) }' <<<"$(grep -A1 'guard !version.isEmpty else { self.setConnected(false); return }' "$client")" \
  || fail "ping hands a real answer on only after acting on it"
grep -q 'self.repairGate.endAnyAutomaticRestart()' "$client" \
  || fail "the installed build answering ends the automatic restart"
grep -q 'updateRestartRunning: state.helperUpdateRestartRunning' "$banner" \
  || fail "the banner reads the automatic restart state"
grep -q 'action = .repair(running: repairInProgress, updateRestarting: updateRestartRunning)' "$banner" \
  || fail "the version mismatch banner waits for the automatic restart"
grep -q 'title: String(localized: "Restarting…"), isEnabled: false' "$banner" \
  || fail "the automatic restart shows a disabled Restarting… button"
grep -q 'let repairInProgress = repairRunning || repairState == .inProgress' "$banner" \
  || fail "the button stays disabled while the gate is held, whatever the state says"
[ "$(grep -c 'action = .repair(running: repairInProgress' "$banner")" = 2 ] \
  || fail "both Repair Helper banners use the combined running state"
grep -q 'state.helper.repairHelper()' "$banner" || fail "the banner still offers Repair Helper"
[ "$(grep -c 'state.helper.repairHelper()' "$banner")" = 1 ] \
  || fail "every Repair Helper button goes through BannerAction.repair"
grep -q 'title: String(localized: "Repairing…"), isEnabled: false' "$banner" \
  || fail "a running repair shows a disabled Repairing… button"
grep -q 'actionEnabled: info.action?.isEnabled ?? true' "$banner" || fail "the banner passes the enabled state on"
grep -q '.disabled(!actionEnabled)' "$card" || fail "the notice card disables its button"
echo "ok   source checks"
