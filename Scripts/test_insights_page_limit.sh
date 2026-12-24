#!/usr/bin/env bash
# Regression harness for #575.
#
# The Insights footers swap their "Load more" button for "This is as far as one
# screen goes" once the next page would be refused (#136). That check used to
# look at every Insights list at once, so loading a long Apps list put the
# Changed and Suggestions tabs at their limit too, even with short lists.
#
# Checked here, against the real sources:
#   - the issue's steps: a list past the limit is at its limit, while a short
#     list beside it is not, and the boundary matches the page the query still
#     allows
#   - the SwiftUI glue, which no harness can drive, by its source: no check
#     looks at the old all-lists flag, and every footer passes its own list
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-page-limit.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() { printf 'page limit: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf 'page limit: PASS: %s\n' "$1"; }

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("page limit: PASS: \(what)")
    } else {
        print("page limit: FAIL: \(what)")
        failures += 1
    }
}

let limit = InsightsPaging.pageSize * InsightsPaging.maximumPages
// The issue's steps: more than 500 apps loaded, Suggestions has two pages.
let apps = limit + InsightsPaging.pageSize
let suggestions = InsightsPaging.pageSize * 2
check(InsightsPaging.isAtLimit(loaded: apps), "a long Apps list is at its page limit")
check(!InsightsPaging.isAtLimit(loaded: suggestions), "a short Suggestions list beside it still offers Load more")
check(!InsightsPaging.isAtLimit(loaded: 0), "an empty list is not at its limit")
// The footer and the query agree: the button shows exactly while a page is allowed.
for loaded in [limit - 1, limit, limit + 1] {
    check(InsightsPaging.isAtLimit(loaded: loaded) == !InsightsPaging.allowsPage(at: loaded),
          "footer and query agree at \(loaded) rows")
}
check(InsightsPaging.allowsPage(at: limit), "the last page at offset \(limit) is still allowed")
check(!InsightsPaging.allowsPage(at: limit + 1), "a page past \(limit) is refused")
exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check" || failures=$((failures + 1))
else
  cat "$WORK/build.log" >&2
  fail "the harness does not compile against Sources/Shared"
fi

VIEW="$ROOT/Sources/GUI/Views/InsightsView.swift"
if grep -qw 'atPageLimit' "$VIEW"; then
  fail "a footer still checks the all-lists page limit"
else
  pass "no footer checks the all-lists page limit"
fi

# Suggestions filters what it shows, so its footer counts the rows the helper
# sent, the same number its next request starts at (#743).
for pair in hasMoreApps:apps.count hasMoreUnresolved:unresolved.count hasMoreFindings:findings.count \
            hasMoreProposals:proposalsCursor.nextOffset; do
  has="${pair%%:*}"; length="${pair##*:}"; list="${length%%.*}"; list="${list%Cursor}"
  if grep -qF "loaded: model.$length" <<<"$(grep -A1 "listFooter(hasMore: model\.$has," "$VIEW")"; then
    pass "the $list footer judges its own list"
  else
    fail "the $list footer does not pass its own list length"
  fi
done
for pair in hasMoreReachingApps:reachingApps hasMoreDestinations:destinations; do
  has="${pair%%:*}"; list="${pair##*:}"
  if grep -q "model\.$has && !model\.isAtPageLimit(loaded: model\.$list\.count)" "$VIEW"; then
    pass "the $list button judges its own list"
  else
    fail "the $list button does not judge its own list"
  fi
done
if grep -q 'InsightsPaging.allowsPage(at: offset)' "$VIEW"; then
  pass "the query uses the same limit as the footers"
else
  fail "the query does not use the shared page limit"
fi

if [ "$failures" -ne 0 ]; then
  printf 'page limit: %d check(s) failed\n' "$failures" >&2
  exit 1
fi
