#!/usr/bin/env bash
# Checks the widths of the Network Monitor's panes (issue #861).
#
# The app list and the summary had fixed widths, so the map between them could
# not be given more room. Compiled from the real MonitorPaneLayout: dragging a
# divider gives the map exactly what the pane gave up, the map keeps its least
# width, and a small window narrows the panes without clipping any of them.
#
# MainWindowMetrics lives in MainWindowView.swift, which needs the whole app, so
# the harness cuts that one enum out of the file.
# harness-sources: not-needed MainWindowMetrics
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-pane-layout.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

{ echo "import CoreGraphics"; sed -n '/^enum MainWindowMetrics {/,/^}/p' "$ROOT/Sources/GUI/Views/MainWindowView.swift"; } > "$TMP/metrics.swift"

cat > "$TMP/verify.swift" <<'SWIFT'
import CoreGraphics
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("monitor pane layout harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static func layout(_ list: CGFloat, _ summary: CGFloat, _ available: CGFloat, map: Bool = true) -> MonitorPaneLayout {
        MonitorPaneLayout(storedList: list, storedSummary: summary, available: available, isMapVisible: map)
    }

    static func mapWidth(_ l: MonitorPaneLayout, _ available: CGFloat) -> CGFloat {
        available - l.list - l.summary - 2 * MonitorPaneLayout.handleWidth
    }

    static func main() {
        typealias L = MonitorPaneLayout
        let list = MainWindowMetrics.listPaneWidth, summary = MainWindowMetrics.detailPaneWidth

        let normal = layout(list, summary, 1234)
        check("untouched panes keep the widths they always had", normal.list == list && normal.summary == summary)

        let narrowList = normal.draggedList(to: 280)
        let narrowSummary = normal.draggedSummary(to: 220)
        let dragged = layout(narrowList, narrowSummary, 1234)
        check("the map gets what both panes give up",
              mapWidth(dragged, 1234) == mapWidth(normal, 1234) + (list - 280) + (summary - 220))
        check("a pane stops at its least width",
              normal.draggedList(to: 0) == L.listMinWidth && normal.draggedSummary(to: -50) == L.summaryMinWidth)

        let widest = layout(normal.draggedList(to: 5000), summary, 1234)
        check("a widened list stops at the map's least width and leaves the summary alone",
              mapWidth(widest, 1234) == L.mapMinWidth && widest.summary == summary)
        let widestSummary = layout(list, normal.draggedSummary(to: 5000), 1234)
        check("a widened summary stops at the map's least width and leaves the list alone",
              mapWidth(widestSummary, 1234) == L.mapMinWidth && widestSummary.list == list)

        // The smallest window, 900 points, beside the sidebar at its usual width.
        let small = 900 - MainWindowMetrics.contentEdge(sidebarVisible: true)
        let squeezed = layout(500, 400, small)
        check("the smallest window still has room for the map",
              abs(mapWidth(squeezed, small) - L.mapMinWidth) < 0.001
                && squeezed.list >= L.listMinWidth && squeezed.summary >= L.summaryMinWidth)
        check("a bigger window brings the chosen widths back", layout(500, 400, 1600).list == 500)

        let hidden = layout(list, summary, 1234, map: false)
        check("without the map the list fills the rest",
              hidden.list + hidden.summary + L.handleWidth == 1234 && hidden.summary == summary)
        check("without the map a widened summary stops at the list's least width",
              layout(list, hidden.draggedSummary(to: 5000), 1234, map: false).list == L.listMinWidth)

        // No width, stored or available, may give a pane a negative one.
        var sane = true
        for available in stride(from: CGFloat(0), through: 2000, by: 37) {
            for stored in [CGFloat(-100), 0, 300, 9000] {
                for map in [true, false] {
                    let l = layout(stored, stored, available, map: map)
                    if l.list < 0 || l.summary < L.summaryMinWidth { sane = false }
                    if map, available >= small, mapWidth(l, available) < L.mapMinWidth - 0.001 { sane = false }
                }
            }
        }
        check("every combination gives usable widths", sane)

        if failures > 0 {
            print("monitor pane layout harness: \(failures) FAILURES")
            exit(1)
        }
        print("monitor pane layout harness: PASS (all checks)")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT/Sources/GUI/Views/MonitorPaneLayout.swift" "$TMP/metrics.swift" "$TMP/verify.swift"
"$TMP/run"
