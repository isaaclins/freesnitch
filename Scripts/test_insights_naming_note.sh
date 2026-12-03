#!/usr/bin/env bash
# Regression harness for #289.
#
# The About this data popover explains where destination names come from. It
# read that from the last overview the helper sent. When a later overview
# request failed, the page kept the old overview, so an overview from before
# any DNS answer was recorded went on saying "No DNS answers have been
# recorded" beside destination names the other queries had just resolved.
#
# Checked here, against the real sources:
#   - the issue's steps: an overview with no DNS answers, then a refresh whose
#     overview fails while names resolve, ends on the general note, never the
#     no-DNS-answers one
#   - an overview that has DNS answers, or none, still says what it should
#   - the SwiftUI glue, which no harness can drive, by its source: a failed
#     overview clears the old one before returning, and the popover's note
#     comes from the shared function tested above
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-naming-note.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'naming note: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'naming note: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("naming note: PASS: \(what)")
    } else {
        print("naming note: FAIL: \(what)")
        failures += 1
    }
}

func overview(dns: Int) -> InsightsOverview {
    InsightsOverview(recordingEnabled: true, rawObservationCount: 12, dnsMappingCount: dns, rollupRowCount: 0,
                     appCount: 2, oldestObservation: nil, newestObservation: nil)
}
let noAnswers = "No DNS answers have been recorded"

// Step 1: Insights loads while no DNS mappings exist.
var held: InsightsOverview? = overview(dns: 0)
check(InsightsOverview.namingNote(for: held).contains(noAnswers),
      "an overview with no DNS answers says so")

// Steps 2-3: mappings get recorded, the refresh's overview fails while the
// destination queries resolve names. The page drops what it held (the GUI
// glue checked below), so the note is read from nothing.
held = nil
let afterFailure = InsightsOverview.namingNote(for: held)
check(!afterFailure.contains(noAnswers),
      "after a failed overview the note no longer says no DNS answers were recorded")
check(afterFailure == InsightsOverview.generalNamingNote,
      "after a failed overview the note is the general one")

// A successful refresh with answers says names come from DNS answers.
held = overview(dns: 5)
check(InsightsOverview.namingNote(for: held) == InsightsOverview.generalNamingNote,
      "an overview with DNS answers gives the general note")

exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check" || failures=$((failures + 1))
else
  cat "$WORK/build.log" >&2
  fail "the harness does not compile against Sources/Shared"
fi

VIEW="$ROOT/Sources/GUI/Views/InsightsView.swift"

# The failure branch of loadOverview: from `guard let report else {` to its
# `return`. It must clear the held overview.
branch="$(awk '/private func loadOverview\(\)/ {inside=1} inside && /guard let report else [{]/ {grab=1} grab {print} grab && /^ *return$/ {exit}' "$VIEW")"
if [ -z "$branch" ]; then
  fail "could not find loadOverview's failure branch in InsightsView.swift"
elif printf '%s\n' "$branch" | grep -q 'self\.overview = nil'; then
  pass "a failed overview clears the old one"
else
  fail "a failed overview leaves the old overview in place"
fi

if grep -q 'InsightsOverview\.namingNote(for: overview)' "$VIEW"; then
  pass "the popover's note comes from the tested function"
else
  fail "the popover's note does not come from InsightsOverview.namingNote(for:)"
fi

if [ "$failures" -ne 0 ]; then
  printf 'naming note: %d failure(s)\n' "$failures" >&2
  exit 1
fi
echo "naming note: all checks passed"
