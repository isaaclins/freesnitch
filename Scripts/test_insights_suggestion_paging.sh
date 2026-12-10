#!/usr/bin/env bash
# Regression harness for #743.
#
# Suggestions hides the ones an existing rule already covers. The next page
# used to start at the number of suggestions kept on screen, so after a page
# with covered ones in it the next request started early, read rows the helper
# had already sent, and reached the page limit sooner than it should.
#
# Checked here, against the real InsightsPageCursor and a helper that pages a
# fixed list the way InsightsStore does (offset + limit, hasMore):
#   - counting kept rows re-reads rows the helper already sent (the failure)
#   - the cursor starts every page right after the last row sent, so each row
#     is read exactly once and every uncovered suggestion is reached
#   - a page made only of covered suggestions doesn't stall: the next page is
#     read at once, also when it is the first page
#   - that chain stops at the helper's last page and at the page limit
#   - the view model, which no harness can drive, by its source: it pages from
#     the cursor and the footer judges the limit by it
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-suggestion-paging.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'suggestion paging: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'suggestion paging: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ message: String) {
    if condition { print("suggestion paging: PASS: \(message)") }
    else { failures += 1; FileHandle.standardError.write(Data("suggestion paging: FAIL: \(message)\n".utf8)) }
}

let pageSize = InsightsPaging.pageSize

/// The helper's side: a fixed, ordered list paged by offset and limit.
struct Helper {
    let rows: [Int]
    var reads: [Int] = []
    mutating func page(at offset: Int) -> (rows: [Int], hasMore: Bool) {
        let slice = Array(rows.dropFirst(offset).prefix(pageSize))
        reads += slice
        return (slice, offset + slice.count < rows.count)
    }
}

/// The view model's loop, as `loadProposals` runs it: keep the uncovered rows,
/// record what the helper sent, read on at once after a page that added
/// nothing. `clicks` is how many times the reader presses "Load more".
func browse(_ helper: inout Helper, covered: (Int) -> Bool, clicks: Int,
            byKeptCount: Bool = false) -> (shown: [Int], hasMore: Bool) {
    var shown: [Int] = []
    var cursor = InsightsPageCursor()
    var hasMore = false
    func load(_ offset: Int) {
        guard InsightsPaging.allowsPage(at: offset) else { return }
        let reply = helper.page(at: offset)
        let before = offset == 0 ? 0 : shown.count
        let known = Set(shown)
        let novel = reply.rows.filter { !covered($0) && !known.contains($0) }
        shown = (offset == 0 ? [] : shown) + novel
        cursor.record(received: reply.rows.count, at: offset)
        hasMore = reply.hasMore
        if !byKeptCount, cursor.continuesAfterEmptyPage(added: shown.count - before, hasMore: reply.hasMore) {
            load(cursor.nextOffset)
        }
    }
    load(0)
    for _ in 0..<clicks where hasMore {
        load(byKeptCount ? shown.count : cursor.nextOffset)
    }
    return (shown, hasMore)
}

// 200 suggestions; every fifth is covered by a rule the reader already has.
let all = Array(0..<200)
let everyFifth: (Int) -> Bool = { $0 % 5 == 0 }
let uncovered = all.filter { !everyFifth($0) }

var old = Helper(rows: all)
_ = browse(&old, covered: everyFifth, clicks: 3, byKeptCount: true)
check(old.reads.count != Set(old.reads).count,
      "counting kept rows asks again for rows the helper already sent (the #743 failure)")

var fixed = Helper(rows: all)
let result = browse(&fixed, covered: everyFifth, clicks: 3)
check(fixed.reads == all, "each page starts right after the last row the helper sent")
check(result.shown == uncovered, "every uncovered suggestion is reached, in order, once")
check(!result.hasMore, "the last page says there is no more")

// The first page is all covered: it must not read as "No suggestions".
let firstCovered: (Int) -> Bool = { $0 < pageSize }
var first = Helper(rows: all)
let afterFirst = browse(&first, covered: firstCovered, clicks: 0)
check(afterFirst.shown == Array(pageSize..<(2 * pageSize)),
      "a first page of covered suggestions reads on to the next page by itself")

// A later page all covered: "Load more" still brings something.
let middleCovered: (Int) -> Bool = { $0 >= pageSize && $0 < 3 * pageSize }
var middle = Helper(rows: all)
let afterClick = browse(&middle, covered: middleCovered, clicks: 1)
check(afterClick.shown == Array(0..<pageSize) + Array((3 * pageSize)..<(4 * pageSize)),
      "Load more skips past pages of covered suggestions to the next new ones")

// Everything covered: the chain ends at the helper's last page.
var none = Helper(rows: all)
let empty = browse(&none, covered: { _ in true }, clicks: 0)
check(empty.shown.isEmpty && !empty.hasMore && none.reads == all,
      "with every suggestion covered the reading stops at the last page")

// A huge list, all covered: the chain ends at the page limit.
var huge = Helper(rows: Array(0..<(pageSize * (InsightsPaging.maximumPages + 5))))
_ = browse(&huge, covered: { _ in true }, clicks: 0)
check(huge.reads.count == pageSize * (InsightsPaging.maximumPages + 1),
      "the chain stops at the page limit")

// A reload starts counting again.
var cursor = InsightsPageCursor()
cursor.record(received: 50, at: 0)
cursor.record(received: 50, at: 50)
cursor.record(received: 20, at: 0)
check(cursor.nextOffset == 20, "a new first page starts the count again")
cursor.record(received: 50, at: 0)
cursor.record(received: 50, at: 50)
cursor.record(received: 50, at: 50)
check(cursor.nextOffset == 100, "a repeated reply for the same page doesn't move the count past it")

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
if grep -q 'func loadMoreProposals() { loadProposals(offset: proposalsCursor.nextOffset) }' "$VIEW"; then
  pass "Load more asks for the page after the last suggestion the helper sent"
else
  fail "Load more doesn't page from the cursor"
fi
if grep -q 'self.proposalsCursor.record(received: report.pageAdvance, at: offset)' "$VIEW"; then
  pass "the cursor counts every row the helper read, before filtering"
else
  fail "the cursor doesn't count the rows received"
fi
if grep -q 'proposalsCursor.continuesAfterEmptyPage' "$VIEW"; then
  pass "a page that added nothing reads on"
else
  fail "a page that added nothing stalls"
fi
if grep -q 'loaded: model.proposalsCursor.nextOffset' "$VIEW"; then
  pass "the Suggestions footer judges the page limit by the rows received"
else
  fail "the Suggestions footer judges the page limit by the rows kept"
fi

if grep -q 'if offset > 0 && proposalsPageInFlight != nil { return }' "$VIEW"; then
  pass "a second Load more while a page loads asks for nothing"
else
  fail "a second Load more while a page loads asks again"
fi

if [ "$failures" -ne 0 ]; then
  printf 'suggestion paging: %d check(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'suggestion paging: PASS: all checks\n'
