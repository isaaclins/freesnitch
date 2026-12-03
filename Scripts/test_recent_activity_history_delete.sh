#!/usr/bin/env bash
# Deleting Insights history also takes the DNS lookups out of Settings >
# Recent activity (issue #295).
#
# The helper reports each lookup it answers or refuses to the app as a log
# line naming the domain, and Recent activity shows the newest 20 of them.
# Delete History promises to remove every DNS answer, but that list kept
# showing the names until enough other lines pushed them out. This replays the
# issue: a lookup is logged, the delete succeeds, and the name must be gone
# while FreeSnitch's own messages stay. Only a delete that worked cleans up.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-recent-activity.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf 'recent activity history delete: FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'recent activity history delete: PASS: %s\n' "$*"
}

SERVICE="$ROOT/Sources/Helper/HelperService.swift"
APPSTATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
RULE="$ROOT/Sources/GUI/ViewModels/RecentActivityHistoryDelete.swift"

# The levels the rule forgets are the ones the helper really sends for a
# lookup. A renamed level would quietly bring the leak back.
grep -q 'notifyLog(level: "resolve", message: "\\(domain)' "$SERVICE" || fail "the helper no longer logs answered lookups as \"resolve\""
grep -q 'notifyLog(level: "block", message: Self.blockLogMessage(domain:' "$SERVICE" || fail "the helper no longer logs refused lookups as \"block\""
pass "the helper still reports lookups with the levels the delete forgets"

# The app applies the rule when the helper says the delete worked, and only then.
body="$(awk '/func purgeInsightsHistory\(/{on=1} on{print} on&&/^    }$/{exit}' "$APPSTATE")"
[[ -n "$body" ]] || fail "purgeInsightsHistory was not found in AppState.swift"
grep -q 'if ok { self?.logs.removeAll { !RecentActivityHistoryDelete.keeps(level: $0.level) } }' <<<"$body" \
  || fail "a successful delete does not take the lookups out of Recent activity"
remove_line="$(grep -n 'logs.removeAll' <<<"$body" | head -1 | cut -d: -f1)"
completion_line="$(grep -n 'completion(ok, message)' <<<"$body" | head -1 | cut -d: -f1)"
(( remove_line < completion_line )) || fail "the Insights window hears the delete worked before Recent activity is cleaned"
pass "a successful delete cleans Recent activity before the window is told"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

struct Entry { let level: String; let message: String }

@main
struct Verify {
    static func main() {
        var failures = 0
        func check(_ label: String, _ ok: Bool) {
            if ok { print("  ok: \(label)") } else { print("  FAIL: \(label)"); failures += 1 }
        }

        // What Recent activity held in the issue's steps.
        var logs = [
            Entry(level: "info", message: "Registered the helper again from /Applications/FreeSnitch.app."),
            Entry(level: "resolve", message: "private-example.test -> 192.0.2.7"),
            Entry(level: "block", message: "blocked: tracker.example (via cdn.example)"),
            Entry(level: "error", message: "The helper rejected the remembered rule: refused"),
            Entry(level: "warning", message: "Allowed without asking"),
        ]
        func shown() -> String { logs.suffix(20).map(\.message).joined(separator: "\n") }
        check("before the delete the name is shown", shown().contains("private-example.test"))

        // The delete worked.
        logs.removeAll { !RecentActivityHistoryDelete.keeps(level: $0.level) }
        check("the answered lookup is gone", !shown().contains("private-example.test"))
        check("the refused lookup is gone", !shown().contains("tracker.example"))
        check("FreeSnitch's own messages stay", logs.map(\.level) == ["info", "error", "warning"])

        if failures > 0 {
            print("recent activity harness: \(failures) FAILURES")
            exit(1)
        }
        print("recent activity harness: PASS (all checks)")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$RULE" "$TMP/verify.swift"
"$TMP/run"
pass "the names leave Recent activity and nothing else does"
