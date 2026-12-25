#!/usr/bin/env bash
# Allow and Deny keep their place when a rule is saved (issue #894).
#
# The remove button used to appear after Deny and pushed both to the left, so a
# second click on Allow landed on Deny. The harness draws the real
# MonitorDecisionControls at the right edge of a row, as the Network Monitor
# does, and compares the pixels of the two buttons before and after a decision.
#
# The controls live in MonitorTreeRows.swift, which needs the whole app, so the
# harness cuts them and the chip they use out of their files.
# harness-sources: not-needed MonitorDecisionControls
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-decision-buttons.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

ROWS="$ROOT/Sources/GUI/Views/MonitorTreeRows.swift"
{
  echo "import SwiftUI"
  for type in "struct MonitorDecisionControls" "struct MonitorDecisionBadge" "private struct OptionalHelp"; do
    sed -n "/^$type[:<]/,/^}/p" "$ROWS"
  done
  sed -n "/^struct PSChip[:<]/,/^}/p" "$ROOT/Sources/GUI/Views/Theme.swift"
} > "$TMP/controls.swift"

cat > "$TMP/verify.swift" <<'SWIFT'
import AppKit
import SwiftUI

final class AppState: ObservableObject {
    let helperConnected = true
}

@main
@MainActor
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("decision buttons harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static func controls(_ decision: Rule?) -> some View {
        MonitorDecisionControls(decision: decision, pending: false, addressable: true, subject: "example.com",
                                onDecide: { _ in }, onClear: {})
            .environmentObject(AppState())
    }

    static func width(_ decision: Rule?) -> CGFloat {
        NSHostingView(rootView: controls(decision)).fittingSize.width
    }

    /// The row as it is drawn, one pixel per point, in columns.
    static func columns(_ decision: Rule?) -> [[UInt32]] {
        let size = NSSize(width: 300, height: 40)
        let view = NSHostingView(rootView: HStack { Spacer(minLength: 0); controls(decision) }
            .frame(width: size.width, height: size.height))
        view.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: view.frame, styleMask: .borderless, backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: .aqua)
        window.contentView = view
        view.layoutSubtreeIfNeeded()
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width), pixelsHigh: Int(size.height),
                                   bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                   colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        view.cacheDisplay(in: view.bounds, to: rep)
        return (0..<rep.pixelsWide).map { x in
            (0..<rep.pixelsHigh).map { y in
                var pixel = [Int](repeating: 0, count: 4)
                rep.getPixel(&pixel, atX: x, y: y)
                return pixel.reduce(0) { $0 << 8 | UInt32($1) }
            }
        }
    }

    static func main() {
        let undecided = columns(nil)
        let pair = Int(width(nil).rounded(.up))
        let deny = pair / 2 - 1
        check("the two buttons are drawn at the right edge",
              undecided.suffix(deny).contains { Set($0).count > 1 }
                && undecided.suffix(pair).prefix(deny).contains { Set($0).count > 1 }
                && undecided.prefix(300 - pair - 1).allSatisfy { Set($0).count == 1 })

        // At rest both buttons look the same with and without a rule.
        for (name, rule) in [("an ask rule", Rule(action: .ask)),
                             ("a rule that is off", Rule(action: .allow, enabled: false))] {
            check("\(name) adds its label and the remove button", width(rule) > width(nil) + 20)
            check("Allow and Deny stay where they were with \(name)",
                  Array(columns(rule).suffix(pair)) == Array(undecided.suffix(pair)))
        }
        // The button in force is drawn differently, so compare the other one.
        check("Deny stays where it was once Allow is saved",
              Array(columns(Rule(action: .allow)).suffix(deny)) == Array(undecided.suffix(deny)))
        check("Allow stays where it was once Deny is saved",
              Array(columns(Rule(action: .deny)).suffix(pair).prefix(deny)) == Array(undecided.suffix(pair).prefix(deny)))
        check("the saved choice is drawn differently",
              Array(columns(Rule(action: .allow)).suffix(pair)) != Array(undecided.suffix(pair)))

        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT

swiftc -parse-as-library "$ROOT"/Sources/Shared/*.swift "$TMP/controls.swift" "$TMP/verify.swift" -lsqlite3 -o "$TMP/verify"
"$TMP/verify"
