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
#   - the request itself, with a fake helper connection and clock: a dropped
#     connection and a silent helper each end it exactly once as unconfirmed,
#     late replies and errors are ignored, and racing endings give one result
#   - the SwiftUI and XPC glue, which no harness can drive, by its source: the
#     app sends through that request, carries out the page's follow-up, and
#     re-reads the setting when the helper reconnects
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

/// A helper connection under the test's control: it keeps the closures the
/// real XPC proxy would get, and a clock that fires the deadline on demand.
final class FakeHelper {
    var connected = true
    var sent = 0
    var transportFailed: ((String) -> Void)?
    var reply: ((Bool, String?) -> Void)?
    var deadlines: [(TimeInterval, () -> Void)] = []
    var cancelled = 0
    var results: [InsightsRecordingChangeResult] = []

    func send() {
        InsightsRecordingRequest.run(send: { failed, reply in
            guard self.connected else { return false }
            self.sent += 1
            self.transportFailed = failed
            self.reply = reply
            return true
        }, schedule: { seconds, fire in
            self.deadlines.append((seconds, fire))
            return { self.cancelled += 1 }
        }, completion: { self.results.append($0) })
    }
    func fireDeadline() { deadlines.forEach { $0.1() } }
}

func isUnconfirmed(_ r: InsightsRecordingChangeResult?) -> Bool {
    if case .unconfirmed? = r { return true }
    return false
}

// The issue's steps end to end: recording off, switch it on, the helper
// connection drops before the helper answers, the helper comes back.
var page = InsightsRecordingSwitch()
page.helperReported(false)
let dropped = FakeHelper()
let id = page.begin(true)!
check(page.shown == true && page.isPending, "the switch shows on while the change is out")
check(page.begin(false) == nil, "a second click while the change is out sends nothing")
dropped.send()
check(dropped.sent == 1 && dropped.results.isEmpty, "the request went out and nothing has answered yet")
dropped.transportFailed?("The connection was interrupted.")
check(dropped.results.count == 1 && isUnconfirmed(dropped.results.first),
      "a dropped connection ends the change as unconfirmed")
// What XPC can do after an interruption: the deadline still fires, and a
// reply may even arrive. Neither ends the change a second time.
dropped.fireDeadline()
dropped.reply?(true, nil)
check(dropped.results.count == 1, "the deadline and a late reply after a drop are ignored")
let followup = page.finish(id, dropped.results[0])
if case .noticeAndReread(let text)? = followup {
    check(text.contains("Could not confirm that recording was turned on") && text.contains("interrupted"),
          "the page says the change could not be confirmed, with the reason")
} else {
    check(false, "a lost answer makes the page say so and read the setting again (got \(String(describing: followup)))")
}
check(page.shown == nil && !page.isPending, "after a lost answer the switch claims neither on nor off")
check(page.finish(id, .applied) == nil && page.shown == nil, "a second ending of the same change is ignored")
// The re-read, or the read after the helper reconnects, decides the switch:
// here the change did go through before the connection dropped.
page.helperReported(true)
check(page.shown == true, "the helper's re-read says on: the switch shows on")

// A helper that never answers: the deadline ends it, once.
let silent = FakeHelper()
var page2 = InsightsRecordingSwitch()
page2.helperReported(false)
let id2 = page2.begin(true)!
silent.send()
check(silent.deadlines.count == 1 && silent.deadlines[0].0 == 10, "a 10 second deadline is set when the request goes out")
silent.fireDeadline()
check(silent.results.count == 1 && isUnconfirmed(silent.results.first), "a silent helper ends the change at the deadline")
silent.reply?(true, nil)
silent.transportFailed?("late")
check(silent.results.count == 1, "a reply or error after the deadline is ignored")
if case .noticeAndReread(let text)? = page2.finish(id2, silent.results[0]) {
    check(text.contains("10 seconds"), "the page says the helper did not answer in time")
} else { check(false, "a silent helper makes the page say so and read the setting again") }
page2.helperReported(false)
check(page2.shown == false, "the helper's re-read says off: the switch shows off")

// The helper says yes, then the deadline fires: one ending, applied.
let yes = FakeHelper()
var page3 = InsightsRecordingSwitch()
page3.helperReported(false)
let id3 = page3.begin(true)!
yes.send()
page3.helperReported(false)
check(page3.shown == true, "a report that lands while the change is out doesn't flip the switch back")
yes.reply?(true, nil)
yes.fireDeadline()
check(yes.results == [.applied], "an answered change ends once, as applied")
check(yes.cancelled == 1, "an answer stops the deadline timer")
check(page3.finish(id3, yes.results[0]) == .reload && page3.shown == true, "an applied change reloads and shows the new value")

// The helper says no: nothing changed, back to its last value, with its reason.
let no = FakeHelper()
var page4 = InsightsRecordingSwitch()
page4.helperReported(true)
let id4 = page4.begin(false)!
no.send()
no.reply?(false, "The Insights store is read-only.")
check(no.results == [.refused("The Insights store is read-only.")], "a refusal carries the helper's reason")
check(page4.finish(id4, no.results[0]) == .notice("The Insights store is read-only.") && page4.shown == true,
      "a refused change says why and goes back to the helper's value")

// No connection at all: nothing was sent, so nothing changed.
let offline = FakeHelper()
offline.connected = false
offline.send()
check(offline.sent == 0 && offline.deadlines.isEmpty && offline.results.count == 1,
      "without a connection the change ends at once, with no deadline left running")
if case .refused? = offline.results.first { check(true, "a change never sent is refused, not unconfirmed") }
else { check(false, "a change never sent is refused, not unconfirmed") }

// Reply, error and deadline racing on different threads: exactly one ending.
var raceFailures = 0
for _ in 0..<200 {
    let lock = NSLock()
    var endings = 0
    var failed: ((String) -> Void)?
    var reply: ((Bool, String?) -> Void)?
    var fire: (() -> Void)?
    InsightsRecordingRequest.run(send: { f, r in failed = f; reply = r; return true },
                                 schedule: { _, f in fire = f; return {} },
                                 completion: { _ in lock.lock(); endings += 1; lock.unlock() })
    let group = DispatchGroup()
    for work in [{ failed?("dropped") }, { reply?(true, nil) }, { fire?() }] {
        DispatchQueue.global().async(group: group) { work() }
    }
    group.wait()
    if endings != 1 { raceFailures += 1 }
}
check(raceFailures == 0, "reply, error and deadline racing end the change exactly once (200 runs)")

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
if grep -q 'InsightsRecordingRequest.run' <<<"$call" && grep -q 'remoteObjectProxyWithErrorHandler' <<<"$call"; then
  pass "the app sends the recording change through the checked request, with the connection's errors"
else
  fail "setInsightsRecordingEnabled no longer goes through InsightsRecordingRequest"
fi

set_body="$(awk '/func setRecording\(/,/^    }$/' "$VIEW")"
if grep -q 'case .noticeAndReread' <<<"$set_body" && grep -q 'self.errorMessage = message' <<<"$set_body" \
   && grep -q 'refreshRecordingSetting()' <<<"$set_body"; then
  pass "a lost answer is said on the page and the setting is read again"
else
  fail "setRecording no longer reports and re-reads after a lost answer"
fi
if grep -q 'onChange(of: state.helperConnected)' "$VIEW" && grep -q 'refreshRecordingSetting' <<<"$(grep -A2 'onChange(of: state.helperConnected)' "$VIEW")"; then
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
