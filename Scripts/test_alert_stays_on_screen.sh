#!/usr/bin/env bash
# The connection alert stays on screen while another app is in front (#945).
#
# AppKit hides a panel when its app is not the active one. The harness never
# becomes active, so it opens panels in exactly that situation, asks the window
# server whether they are on screen, and shows an untouched panel is not. The
# panels are almost transparent and let clicks through, so running this
# disturbs nobody.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-alert-on-screen.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import AppKit

@main
@MainActor
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("alert on screen harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static func open(_ configure: (NSPanel) -> Void) -> NSPanel {
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 440, height: 400),
                            styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        panel.isReleasedWhenClosed = false
        panel.level = .floating
        panel.alphaValue = 0.01
        panel.hasShadow = false
        panel.ignoresMouseEvents = true
        configure(panel)
        panel.orderFrontRegardless()
        return panel
    }

    /// Whether the window server lists the panel on screen. A panel that is
    /// shown is listed after a moment, so this waits for it, up to `limit`.
    static func isOnScreen(_ panel: NSPanel, within limit: TimeInterval) -> Bool {
        let end = Date().addingTimeInterval(limit)
        repeat {
            let listed = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
            if listed.contains(where: { ($0[kCGWindowNumber as String] as? Int) == panel.windowNumber }) { return true }
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        } while Date() < end
        return false
    }

    static func main() {
        NSApplication.shared.setActivationPolicy(.accessory)
        NSApp.finishLaunching()

        let everywhere = open { $0.keepAlertOnScreen(onAllSpaces: true) }
        let oneSpace = open { $0.keepAlertOnScreen(onAllSpaces: false) }
        let untouched = open { _ in }
        check("the alert is on screen while another app is in front", isOnScreen(everywhere, within: 20))
        check("the same with alerts on all Spaces off", isOnScreen(oneSpace, within: 20))
        check("a panel left at AppKit's default is not", !isOnScreen(untouched, within: 1))
        check("the harness never came to the front", !NSApp.isActive)

        check("alerts on all Spaces: the alert joins every Space",
              everywhere.collectionBehavior == [.canJoinAllSpaces, .fullScreenAuxiliary])
        check("alerts on all Spaces off: it opens on the current Space only",
              oneSpace.collectionBehavior == [.moveToActiveSpace, .fullScreenAuxiliary])
        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT

swiftc -parse-as-library "$ROOT/Sources/GUI/App/AlertPanelVisibility.swift" "$TMP/verify.swift" -o "$TMP/verify"
"$TMP/verify"

# The alert window has to use it.
if grep -q 'window\.keepAlertOnScreen(onAllSpaces: allSpaces)' "$ROOT/Sources/GUI/App/WindowManager.swift"; then
  echo "alert on screen harness: PASS: the connection alert uses it"
else
  echo "alert on screen harness: FAIL: WindowManager no longer keeps the alert on screen" >&2
  exit 1
fi
