#!/usr/bin/env bash
# Regression harness for #576, the app side.
#
# Each Insights list keeps the range and the history line its first page was
# read with, and the pages after it ask for exactly those, so connections or
# DNS answers recorded in between can't push rows past the offset.
#
# Checked here, against the real sources:
#   - a first page starts a new window; a later page reuses its own list's
#     window, even after the clock moved on
#   - the history lines from the first page's reply are kept for later pages
#   - a reply for a window since replaced, or for a later page, changes nothing
#   - lists don't share windows, and a one-off query keeps none
#   - a row already listed is never appended twice
#   - the SwiftUI view model, which no harness can drive, by its source: every
#     paged list asks through its own window and keeps its first page's line
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-page-windows.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'page windows: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'page windows: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

enum List: Hashable { case apps, findings }

var failures = 0
func check(_ condition: Bool, _ message: String) {
    if condition { print("page windows: PASS: \(message)") }
    else { failures += 1; FileHandle.standardError.write(Data("page windows: FAIL: \(message)\n".utf8)) }
}

func query(_ window: InsightsPageWindows<List>.Window, offset: Int) -> InsightsQuery {
    InsightsQuery(kind: .apps, since: window.since, until: window.until, limit: 50, offset: offset,
                  recordedThrough: window.recordedThrough, namesRecordedThrough: window.namesRecordedThrough)
}

func report(for request: InsightsQuery, line: Int64, names: Int64) -> InsightsReport {
    InsightsReport(kind: request.kind, rangeStart: request.since, rangeEnd: request.until, source: .rawEvents,
                   recordingEnabled: true, limit: request.limit, offset: request.offset, hasMore: true,
                   recordedThrough: line, namesRecordedThrough: names)
}

let day: TimeInterval = 86_400
let start = Date(timeIntervalSince1970: 1_800_000_000)
var windows = InsightsPageWindows<List>()

// First page, then a reply, then the next page a few minutes later.
let first = windows.window(for: .apps, offset: 0, range: day, now: start)
check(first.until == start && first.since == start.addingTimeInterval(-day), "a first page reads up to now")
check(first.recordedThrough == nil && first.namesRecordedThrough == nil,
      "a first page asks for everything recorded so far")
let firstRequest = query(first, offset: 0)
windows.pin(.apps, from: report(for: firstRequest, line: 120, names: 7), for: firstRequest)
let next = windows.window(for: .apps, offset: 50, range: day, now: start.addingTimeInterval(300))
check(next.since == first.since && next.until == first.until, "the next page reads the first page's range")
check(next.recordedThrough == 120 && next.namesRecordedThrough == 7,
      "the next page reads no further than the first page's history")
let nextRequest = query(next, offset: 50)
check(nextRequest.recordedThrough == 120 && nextRequest.namesRecordedThrough == 7,
      "the query carries both lines to the helper")

// A later page's reply must not move the line.
windows.pin(.apps, from: report(for: nextRequest, line: 999, names: 999), for: nextRequest)
check(windows.window(for: .apps, offset: 100, range: day, now: start.addingTimeInterval(600)).recordedThrough == 120,
      "a later page's reply leaves the first page's line in place")

// A reload starts over; a late reply for the replaced window is ignored.
let reload = windows.window(for: .apps, offset: 0, range: day, now: start.addingTimeInterval(900))
check(reload.until == start.addingTimeInterval(900) && reload.recordedThrough == nil,
      "a reload starts a new window")
windows.pin(.apps, from: report(for: firstRequest, line: 50, names: 3), for: firstRequest)
check(windows.window(for: .apps, offset: 50, range: day, now: start.addingTimeInterval(960)).recordedThrough == nil,
      "a reply for a replaced window doesn't pin the new one")
let reloadRequest = query(reload, offset: 0)
windows.pin(.apps, from: report(for: reloadRequest, line: 200, names: 9), for: reloadRequest)
check(windows.window(for: .apps, offset: 50, range: day, now: start.addingTimeInterval(990)).recordedThrough == 200,
      "the reload's own reply pins its window")

// Lists keep their own windows; a one-off query keeps none.
let findingsFirst = windows.window(for: .findings, offset: 0, range: 7 * day, now: start.addingTimeInterval(1_000))
check(windows.window(for: .apps, offset: 50, range: day, now: start.addingTimeInterval(1_100)).until
      == start.addingTimeInterval(900), "another list's first page leaves this list's window alone")
check(windows.window(for: .findings, offset: 50, range: 7 * day, now: start.addingTimeInterval(1_100)).until
      == findingsFirst.until, "each list pages from its own window")
_ = windows.window(for: nil, offset: 0, range: day, now: start.addingTimeInterval(2_000))
check(windows.window(for: .apps, offset: 50, range: day, now: start.addingTimeInterval(2_100)).until
      == start.addingTimeInterval(900), "a one-off query keeps no window")

// No row twice.
struct Row: Identifiable, Equatable { let id: String }
let merged = InsightsPageWindows<List>.appending([Row(id: "b"), Row(id: "c")], to: [Row(id: "a"), Row(id: "b")])
check(merged.map(\.id) == ["a", "b", "c"], "a row already listed is not appended again")

exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check" || failures=$((failures + 1))
else
  cat "$WORK/build.log" >&2
  fail "the harness does not compile against Sources/Shared"
fi

# The view model's glue, by its source.
VIEW="$ROOT/Sources/GUI/Views/InsightsView.swift"
for list in apps destinations unresolved proposals findings reachingApps; do
  if grep -q "list: \.$list, offset: offset" "$VIEW" && grep -q "self.pin(\.$list, from: report, for: request)" "$VIEW"; then
    pass "the $list list pages from its own window and keeps its first page's line"
  else
    fail "the $list list does not page from its own window"
  fi
done
if grep -q 'pageWindows.window(for: list, offset: offset, range: range.seconds)' "$VIEW"; then
  pass "every Insights query takes its range from the list's window"
else
  fail "a query takes its range from somewhere else"
fi

if [ "$failures" -ne 0 ]; then
  printf 'page windows: %d check(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'page windows: PASS: all checks\n'
