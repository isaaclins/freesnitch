#!/usr/bin/env bash
# Regression harness for #577.
#
# The Insights lists page through the helper's history. Pressing Load more and
# then reloading (another range, Refresh, another app) before that page came
# back added the old page under the fresh first page, so one list mixed rows
# from two ranges.
#
# Checked here:
#   - the issue's steps, replayed with the real InsightsReplyGate and a helper
#     that answers out of order: the late page is dropped, the fresh list keeps
#     only its own rows, and a Load more on the fresh list still appends
#   - the SwiftUI glue, which no harness can drive, by its source: each of the
#     five list loaders starts a new list on its first page and drops a reply
#     whose list has since been reloaded
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-stale-pages.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'stale pages: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'stale pages: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    print("stale pages: \(condition ? "PASS" : "FAIL"): \(what)")
    if !condition { failures += 1 }
}

/// A helper that holds every request until the test answers it, so replies can
/// come back in any order.
final class SlowHelper {
    var pending: [(range: String, offset: Int, reply: ([String]) -> Void)] = []
    func ask(range: String, offset: Int, reply: @escaping ([String]) -> Void) {
        pending.append((range, offset, reply))
    }
    func answer(range: String, offset: Int, newest: Bool = false) {
        let matches: ((range: String, offset: Int, reply: ([String]) -> Void)) -> Bool = {
            $0.range == range && $0.offset == offset
        }
        let index = (newest ? pending.lastIndex(where: matches) : pending.firstIndex(where: matches))!
        let request = pending.remove(at: index)
        request.reply((0..<2).map { "\(range) row \(offset + $0)" })
    }
}

/// The loader shape every Insights list uses, with the gate exactly as the view
/// model wires it.
final class PagedList {
    let helper: SlowHelper
    var range = "24h"
    var rows: [String] = []
    private var gate = InsightsReplyGate()
    init(helper: SlowHelper) { self.helper = helper }

    func load(offset: Int) {
        if offset == 0 { gate.restart() }
        let ticket = gate.ticket
        helper.ask(range: range, offset: offset) { [self] page in
            guard gate.accepts(ticket) else { return }
            rows = offset == 0 ? page : rows + page
        }
    }
    func reload() { rows = []; load(offset: 0) }
    func loadMore() { load(offset: rows.count) }
}

let helper = SlowHelper()
let list = PagedList(helper: helper)

// Step 1: the first page of the last 24 hours arrives.
list.load(offset: 0)
helper.answer(range: "24h", offset: 0)
check(list.rows == ["24h row 0", "24h row 1"], "the first page lists its rows")

// Step 2: Load more, then change the range before that page comes back.
list.loadMore()
list.range = "7d"
list.reload()

// Step 3: the new range's first page comes back, then the old page.
helper.answer(range: "7d", offset: 0)
helper.answer(range: "24h", offset: 2)
check(list.rows == ["7d row 0", "7d row 1"], "a late page from the old range is not added under the new one")

// The same with the replies the other way round.
list.loadMore()
list.range = "30d"
list.reload()
helper.answer(range: "7d", offset: 2)
check(list.rows.isEmpty, "a late page arriving before the new first page leaves the list empty")
helper.answer(range: "30d", offset: 0)
check(list.rows == ["30d row 0", "30d row 1"], "the new first page then fills it alone")

// Load more on the fresh list still works.
list.loadMore()
helper.answer(range: "30d", offset: 2)
check(list.rows == ["30d row 0", "30d row 1", "30d row 2", "30d row 3"], "Load more on the fresh list appends")

// An older first page answering after a newer one is dropped too.
list.reload()
list.reload()
helper.answer(range: "30d", offset: 0, newest: true)
check(list.rows == ["30d row 0", "30d row 1"], "the newest first page is accepted")
helper.answer(range: "30d", offset: 0)
check(list.rows == ["30d row 0", "30d row 1"], "the earlier first page does not replace or extend it")
check(helper.pending.isEmpty, "every request was answered")

exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT/Sources/GUI/ViewModels/InsightsReplyGate.swift" "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check" || failures=$((failures + 1))
else
  cat "$WORK/build.log" >&2
  fail "the harness does not compile against InsightsReplyGate.swift"
fi

VIEW="$ROOT/Sources/GUI/Views/InsightsView.swift"

for pair in Apps:apps Destinations:destinations Unresolved:unresolved Findings:findings Proposals:proposals; do
  name="${pair%%:*}"
  gate="${pair#*:}Gate"
  body="$(awk -v start="private func load${name}\\\\(offset: Int\\\\)" '$0 ~ start {inside=1} inside {print} inside && /^    }$/ {exit}' "$VIEW")"
  if [ -z "$body" ]; then
    fail "could not find load${name}(offset:) in InsightsView.swift"
    continue
  fi
  if printf '%s\n' "$body" | grep -q "if offset == 0 .*${gate}\.restart()\|${gate}\.restart()"; then
    pass "load${name} starts a new list on its first page"
  else
    fail "load${name} does not restart ${gate} on its first page"
  fi
  if printf '%s\n' "$body" | grep -q "let ticket = ${gate}\.ticket" \
     && printf '%s\n' "$body" | grep -q "guard let self, self\.${gate}\.accepts(ticket) else { return }"; then
    pass "load${name} drops a reply for a list since reloaded"
  else
    fail "load${name} does not check its reply against ${gate}"
  fi
done

# Reloading the Apps tab clears the destinations without asking for them yet;
# their old pages must already be stale then.
if awk '/case \.apps:/ {inside=1} inside {print} inside && /loadApps\(offset: 0\)/ {exit}' "$VIEW" | grep -q 'destinationsGate\.restart()'; then
  pass "reloading the Apps tab drops destination pages still on their way"
else
  fail "reloading the Apps tab leaves old destination pages able to land"
fi

if [ "$failures" -ne 0 ]; then
  printf 'stale pages: %d failure(s)\n' "$failures" >&2
  exit 1
fi
echo "stale pages: all checks passed"
