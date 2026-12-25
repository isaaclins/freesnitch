#!/usr/bin/env bash
# Deleting Insights history also takes the lookups and connections it names out
# of Settings > Recent activity (issue #295).
#
# The helper reports each lookup it answers or refuses to the app as a log
# line naming the domain, the app notes each connection it let through without
# asking, and Recent activity shows the newest 20 lines.
# Delete History promises to remove every connection and DNS answer, but that
# list kept showing the names until newer lines pushed them out. This replays the
# issue: a lookup is logged, the delete succeeds, and the name must be gone
# while FreeFirewall's own messages stay. Only a delete that worked cleans up.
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
CLIENT="$ROOT/Sources/GUI/App/HelperClient.swift"

# The levels the rule forgets are the ones the helper really sends for a
# lookup. A renamed level would quietly bring the leak back.
grep -Eq 'notifyLog\(level: *"resolve"' "$SERVICE" || fail "the helper no longer logs answered lookups as \"resolve\""
grep -Eq 'notifyLog\(level: *"block"' "$SERVICE" || fail "the helper no longer logs refused lookups as \"block\""
pass "the helper still reports lookups with the levels the delete forgets"

# Every line the helper forwards is marked by that rule, and the app's own
# note of a connection it let through without asking is marked too.
notify_body="$(awk '/func notifyLog\(level:/{on=1} on{print} on&&/^    }$/{exit}' "$CLIENT")"
grep -Eq 'namesHistory: *RecentActivityHistoryDelete\.namesHistory\(helperLevel: *level\)' <<<"$notify_body" \
  || fail "lines the helper forwards are not checked for lookups"
silent_body="$(awk '/func logLine\(for c: Connection\)/{on=1} on{print} on&&/^    }$/{exit}' "$ROOT/Sources/GUI/ViewModels/AlertQuestionQueue.swift")"
grep -Eq 'AlertLogLine\(level: *"warning", *message: *message, *namesHistory: *true\)' <<<"$silent_body" \
  || fail "\"Allowed <app> to reach <host>\" lines are not removed with the history"
alert_log_body="$(awk '/private func appendAlertLog\(/{on=1} on{print} on&&/^    }$/{exit}' "$APPSTATE")"
grep -Eq 'appendLog\(level: *line\.level, *message: *line\.message, *namesHistory: *line\.namesHistory\)' <<<"$alert_log_body" \
  || fail "the app drops the history mark of the alert queue's lines"
pass "lookups and connections allowed without asking are marked as history"

# The app applies the rule when the helper says the delete worked, and only
# then, before the Insights window hears about it.
body="$(awk '/func purgeInsightsHistory\(/{on=1} on{print} on&&/^    }$/{exit}' "$APPSTATE")"
[[ -n "$body" ]] || fail "purgeInsightsHistory was not found in AppState.swift"
grep -Eq 'if ok,' <<<"$body" || fail "the cleanup does not wait for the delete to work"
grep -Eq 'RecentActivityHistoryDelete\.afterDelete\(self\.logs\)' <<<"$body" \
  || fail "a successful delete does not take history lines out of Recent activity"
remove_line="$(grep -n 'afterDelete' <<<"$body" | sed -n 1p | cut -d: -f1)"
completion_line="$(grep -n 'completion(ok, message)' <<<"$body" | sed -n 1p | cut -d: -f1)"
(( remove_line < completion_line )) || fail "the Insights window hears the delete worked before Recent activity is cleaned"
pass "a successful delete cleans Recent activity before the window is told"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

struct Entry { let level: String; let message: String; let namesHistory: Bool }

@main
struct Verify {
    static func main() {
        var failures = 0
        func check(_ label: String, _ ok: Bool) {
            if ok { print("  ok: \(label)") } else { print("  FAIL: \(label)"); failures += 1 }
        }
        // A line from the helper, marked the way HelperClient marks it.
        func helper(_ level: String, _ message: String) -> Entry {
            Entry(level: level, message: message,
                  namesHistory: RecentActivityHistoryDelete.namesHistory(helperLevel: level))
        }

        // What Recent activity held in the issue's steps.
        var logs = [
            Entry(level: "info", message: "Registered the helper again from /Applications/FreeFirewall.app.", namesHistory: false),
            helper("resolve", "private-example.test -> 192.0.2.7"),
            helper("block", "blocked: tracker.example (via cdn.example)"),
            helper("info", "The active profile changed."),
            Entry(level: "error", message: "The helper rejected the remembered rule: refused", namesHistory: false),
            Entry(level: "warning", message: "Allowed Safari to reach visited.example without asking, because this app already reaches it.", namesHistory: true),
            Entry(level: "warning", message: "The filter could not be saved for the next start.", namesHistory: false),
        ]
        func shown() -> String { logs.suffix(20).map(\.message).joined(separator: "\n") }
        check("before the delete the name is shown", shown().contains("private-example.test"))

        logs = RecentActivityHistoryDelete.afterDelete(logs) { $0.namesHistory }
        check("the answered lookup is gone", !shown().contains("private-example.test"))
        check("the refused lookup is gone", !shown().contains("tracker.example"))
        check("the connection allowed without asking is gone", !shown().contains("visited.example"))
        check("FreeFirewall's own messages stay, in order",
              logs.map(\.message) == ["Registered the helper again from /Applications/FreeFirewall.app.",
                                      "The active profile changed.",
                                      "The helper rejected the remembered rule: refused",
                                      "The filter could not be saved for the next start."])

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
