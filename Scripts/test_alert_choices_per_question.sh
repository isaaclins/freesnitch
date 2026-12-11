#!/usr/bin/env bash
# Regression harness for #558.
#
# The alert window shows queued questions one at a time in the same view. The
# Remember switch, the scope and the duration picked for one question used to
# stay set for the next one, so Allow on the next app's question could save a
# permanent rule with choices made for a different app.
#
# Compiled from the real Sources/GUI/Views/PerQuestion.swift that the alert
# keeps its choices in, and replays the queue: choices for question A, then
# question B comes up in the same view.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-alert-choices.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

enum Scope: Equatable { case anywhere, thisHost, thisAddressAndPort }
enum Duration: Equatable { case forever, oneDay, oneHour }
struct Choices: Equatable {
    var remember = true
    var scope: Scope = .thisHost
    var duration: Duration = .forever
}

var failures = 0
func check(_ ok: Bool, _ what: String) {
    print("alert choices: \(ok ? "PASS" : "FAIL"): \(what)")
    if !ok { failures += 1 }
}

let a = UUID(), b = UUID(), c = UUID()
var picked = PerQuestion(Choices())

check(picked.value(for: a) == Choices(), "the first question opens with the defaults")

// The user widens question A and keeps it forever.
var forA = picked.value(for: a)
forA.scope = .anywhere
forA.duration = .forever
forA.remember = true
picked.set(forA, for: a)
check(picked.value(for: a).scope == .anywhere, "a choice sticks on the question it was made for")

// A is answered, B takes its place in the same view.
check(picked.value(for: b) == Choices(), "the next question opens with the defaults, not the last one's scope")

// Remember switched off and a short duration on B must not reach C either.
var forB = picked.value(for: b)
forB.remember = false
forB.duration = .oneHour
picked.set(forB, for: b)
check(picked.value(for: b) == forB, "choices on the second question stick to it")
check(picked.value(for: c) == Choices(), "the third question opens with Remember on, This host, Forever")

exit(failures == 0 ? 0 : 1)
SWIFT

swiftc -O "$ROOT/Sources/GUI/Views/PerQuestion.swift" "$TMP/main.swift" -o "$TMP/check" 2>&1
"$TMP/check"

# The helper only fixes #558 if the alert keeps its choices in it, keyed on the
# question on screen. Plain @State for them would bring the bug back with every
# check above still green.
VIEW="$ROOT/Sources/GUI/Views/ConnectionAlert.swift"
wiring=0
for needle in \
  'private var picked = PerQuestion(Choices())' \
  'picked.value(for: alert.id)' \
  'picked.set(next, for: alert.id)'; do
  if grep -qF "$needle" "$VIEW"; then
    echo "alert choices: PASS: the alert view has \`$needle\`"
  else
    echo "alert choices: FAIL: the alert view lost \`$needle\`"; wiring=1
  fi
done
for name in remember scope duration; do
  if grep -qE "@State[^=]*var $name\b" "$VIEW"; then
    echo "alert choices: FAIL: \`$name\` is plain view state again, it outlives the question"; wiring=1
  else
    echo "alert choices: PASS: \`$name\` is not plain view state"
  fi
done
exit $wiring
