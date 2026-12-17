#!/usr/bin/env bash
# Regression harness for #450, #706 and #839.
#
# In demo mode, Insights → Apps said Discord had 4 destinations while selecting
# it listed 2, and the other apps' counts were typed in by hand next to a
# shared two-row fallback, so screenshots of that screen did not add up.
#
# Checked here, against the real demo data: every demo app's row says exactly
# what selecting it shows (destination count, connections, bytes, and blocked,
# allowed and unfiltered counts), every app has its own rows, and the list is
# ordered busiest first like the helper's.
# For an unnamed address, each app shown in its Apps list also has that
# destination in its own row list, with the same connection count and
# byte counts in each direction.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-demo-data.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    print("demo data: \(condition ? "PASS" : "FAIL"): \(what)")
    if !condition { failures += 1 }
}

let apps = InsightsDemoData.apps
check(!apps.isEmpty, "the demo has apps")
for app in apps {
    let rows = InsightsDemoData.destinations(for: app.appIdentity)
    let name = app.displayName
    check(!rows.isEmpty, "\(name) lists destinations")
    check(app.destinationCount == rows.count,
          "\(name) says \(app.destinationCount) destinations and lists \(rows.count)")
    check(app.connectionCount == rows.reduce(0) { $0 + $1.connectionCount },
          "\(name)'s connections add up to its rows")
    check(app.bytesIn == rows.reduce(0) { $0 + $1.bytesIn } && app.bytesOut == rows.reduce(0) { $0 + $1.bytesOut },
          "\(name)'s bytes add up to its rows")
    let decided = rows.compactMap(\.decisions)
    check(app.blockedCount == decided.reduce(0) { $0 + $1.blocked }
            && app.decisions?.allowed == decided.reduce(0) { $0 + $1.allowed }
            && app.decisions?.unfiltered == decided.reduce(0) { $0 + $1.unfiltered },
          "\(name)'s blocked, allowed and unfiltered counts add up to its rows")
    check(Set(rows.map(\.id)).count == rows.count, "\(name)'s rows are distinct")
    check(rows.map(\.connectionCount) == rows.map(\.connectionCount).sorted(by: >),
          "\(name)'s rows are busiest first")
}
check(apps.map(\.connectionCount) == apps.map(\.connectionCount).sorted(by: >),
      "apps are busiest first")
let firstRows = apps.map { InsightsDemoData.destinations(for: $0.appIdentity).map(\.destinationKey) }
check(Set(firstRows).count == firstRows.count, "no two apps share the same destination list")
check(InsightsDemoData.destinations(for: "not.a.demo.app").isEmpty, "an unknown app lists nothing")

for entry in InsightsDemoData.unresolved {
    // The No Name tab asks with the address alone (InsightsView).
    let reaching = InsightsDemoData.apps(reaching: entry.remoteIP)
    check(reaching.count == entry.appCount,
          "\(entry.remoteIP) shows the same number of apps as its No Name row")
    check(reaching.reduce(0) { $0 + $1.connectionCount } == entry.connectionCount,
          "\(entry.remoteIP)'s app connection counts add up to its No Name row")
    check(reaching.reduce(Int64(0)) { $0 + $1.bytesIn } == entry.bytesIn,
          "\(entry.remoteIP)'s incoming bytes add up to its No Name row")
    check(reaching.reduce(Int64(0)) { $0 + $1.bytesOut } == entry.bytesOut,
          "\(entry.remoteIP)'s outgoing bytes add up to its No Name row")
    for app in reaching {
        let matchingRow = InsightsDemoData.destinations(for: app.appIdentity)
            .first { $0.destinationKey == entry.remoteIP }
        check(matchingRow != nil,
              "\(app.displayName) lists \(entry.remoteIP) in its own destinations")
        if let matchingRow {
            check(matchingRow.connectionCount == app.connectionCount,
                  "\(app.displayName)'s \(entry.remoteIP) count matches its Apps row")
            check(matchingRow.bytesIn == app.bytesIn,
                  "\(app.displayName) \(entry.remoteIP) bytes in: \(app.bytesIn) (Apps: \(matchingRow.bytesIn))")
            check(matchingRow.bytesOut == app.bytesOut,
                  "\(app.displayName) \(entry.remoteIP) bytes out: \(app.bytesOut) (Apps: \(matchingRow.bytesOut))")
        }
    }
}

exit(failures == 0 ? 0 : 1)
SWIFT

if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift \
     "$ROOT/Sources/GUI/App/DemoMode.swift" "$ROOT/Sources/GUI/Views/InsightsDemoData.swift" "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check"
else
  cat "$WORK/build.log" >&2
  echo "demo data: FAIL: the harness does not compile" >&2
  exit 1
fi
echo "demo data: all checks passed"
