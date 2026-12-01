#!/usr/bin/env bash
# Regression harness for #285.
#
# Turning Insights recording on or off shows the new value at once and waits
# for the helper's answer. The call used a proxy whose error handler did
# nothing, so a helper connection that dropped before answering left the
# completion uncalled and the switch on a value nobody confirmed, with no word
# about it on the page. A reconnect didn't ask again either.
#
# Checked here, against the real sources:
#   - the switch's state: a lost answer never leaves the asked-for value shown,
#     it shows nothing until the helper is asked again and then the helper's
#     value; a refusal goes back; a late or stale answer changes nothing; a
#     second click while one change is out sends nothing
#   - the app wiring, which is SwiftUI and XPC: the helper call reports a
#     dropped connection and a silent helper, the page says so and re-reads the
#     setting, and a reconnect re-reads it too
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-recording-reply.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'recording reply: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'recording reply: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("recording reply: PASS: \(what)")
    } else {
        print("recording reply: FAIL: \(what)")
        failures += 1
    }
}

// The issue's steps: recording off, switch it on, the connection drops before
// the helper answers.
var lost = InsightsRecordingSwitch()
lost.helperReported(false)
check(lost.shown == false && !lost.isPending, "recording starts off, as the helper reported")
let on = lost.begin(true)!
check(lost.shown == true && lost.isPending, "the switch shows on while the change is out")
check(lost.begin(false) == nil && lost.shown == true, "a second click while the change is out sends nothing")
check(lost.finish(on, .unconfirmed("dropped")), "the lost answer ends the change")
check(lost.shown == nil && !lost.isPending, "after a lost answer the switch shows neither on nor off")
// The page then asks the helper. Whatever it says is what the switch shows,
// including that the change did go through.
lost.helperReported(true)
check(lost.shown == true, "the helper's re-read says on: the switch shows on")
var lostOff = InsightsRecordingSwitch()
lostOff.helperReported(false)
let attempt = lostOff.begin(true)!
lostOff.finish(attempt, .unconfirmed("silent for 10 seconds"))
lostOff.helperReported(false)
check(lostOff.shown == false, "the helper's re-read says off: the switch shows off")
// A late answer from the helper after the change already ended changes nothing.
check(!lostOff.finish(attempt, .applied) && lostOff.shown == false,
      "a late answer to a change that already ended is ignored")

// The helper said no: nothing changed, back to its last value.
var refused = InsightsRecordingSwitch()
refused.helperReported(true)
let off = refused.begin(false)!
refused.finish(off, .refused("no"))
check(refused.shown == true && !refused.isPending, "a refused change goes back to the helper's value")

// The helper said yes.
var applied = InsightsRecordingSwitch()
applied.helperReported(false)
let yes = applied.begin(true)!
applied.helperReported(false)
check(applied.shown == true, "a report that lands while the change is out doesn't flip the switch back")
applied.finish(yes, .applied)
check(applied.shown == true && !applied.isPending, "an applied change shows the new value")

// The setting could not be read: the switch can't start a change from a guess.
var unread = InsightsRecordingSwitch()
unread.helperReported(nil)
check(unread.shown == nil, "an unreadable setting shows neither on nor off")

exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check" || failures=$((failures + 1))
else
  cat "$WORK/build.log" >&2
  fail "the harness does not compile against Sources/Shared"
fi

CLIENT="$ROOT/Sources/GUI/App/HelperClient.swift"
VIEW="$ROOT/Sources/GUI/Views/InsightsView.swift"

call="$(awk '/func setInsightsRecordingEnabled\(/,/^    }$/' "$CLIENT")"
if grep -q 'remoteObjectProxyWithErrorHandler' <<<"$call" && ! grep -q 'remote else' <<<"$call" \
   && grep -q 'finish(.unconfirmed' <<<"$call"; then
  pass "a dropped connection ends the recording change as unconfirmed"
else
  fail "setInsightsRecordingEnabled no longer reports a dropped connection"
fi
if grep -q 'asyncAfter(deadline: .now() + 10' <<<"$call"; then
  pass "a helper that never answers ends the recording change after 10 seconds"
else
  fail "setInsightsRecordingEnabled has no deadline for a silent helper"
fi

set_body="$(awk '/func setRecording\(/,/^    }$/' "$VIEW")"
if grep -q 'case .unconfirmed' <<<"$set_body" && grep -q 'self.errorMessage =' <<<"$set_body" \
   && grep -q 'refreshRecordingSetting()' <<<"$set_body"; then
  pass "a lost answer is said on the page and the setting is read again"
else
  fail "setRecording no longer reports and re-reads after a lost answer"
fi
if grep -q 'onChange(of: state.helperConnected)' "$VIEW" && grep -A2 'onChange(of: state.helperConnected)' "$VIEW" | grep -q 'refreshRecordingSetting'; then
  pass "a reconnected helper is asked for the setting again"
else
  fail "Insights no longer re-reads the setting when the helper reconnects"
fi
if grep -q 'model.recordingChangePending' "$VIEW"; then
  pass "the switch waits while a change is out"
else
  fail "the switch can be clicked again while a change is out"
fi

if [ "$failures" -ne 0 ]; then
  printf 'recording reply: %d failure(s)\n' "$failures" >&2
  exit 1
fi
echo "recording reply: all checks passed"
