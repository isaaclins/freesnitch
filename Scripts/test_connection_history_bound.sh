#!/usr/bin/env bash
# The saved connection list in the policy database stays bounded (issue #544).
#
# The helper saves every open connection on every poll into the
# `connections` table of freesnitch.sqlite. Nothing trimmed that table, so it
# kept every connection since install. This replays the helper's recording
# against the shipping RuleStore and checks the table stays within its bound
# while recording continues, that old rows go, that the newest rows the live
# list reads survive, and that a backlog left by an older version is cleared.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-connection-bound.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf 'connection history bound: FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'connection history bound: PASS: %s\n' "$*"
}

SERVICE="$ROOT/Sources/Helper/HelperService.swift"
STORE="$ROOT/Sources/Shared/RuleStore.swift"

# The helper still records through recordConnection, which is what schedules
# the prune, and the prune runs later on the store's queue in chunks instead
# of inside the call that records a connection.
grep -q 'self.store.recordConnection(c)' "$SERVICE" || fail "the helper no longer records connections through recordConnection"
body="$(awk '/func scheduleConnectionPruneLocked\(/{on=1} on{print} on&&/^    }$/{exit}' "$STORE")"
grep -q 'queue.async' <<<"$body" || fail "the prune no longer runs asynchronously on the store queue"
pass "recording schedules the prune instead of running it inline"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct ConnectionBoundHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("connection history bound harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("connection history bound harness: FAIL: \(message)\n".utf8))
        }
    }

    static func connection(_ index: Int, seen: Date) -> Connection {
        Connection(pid: Int32(100 + index % 50), processName: "curl", processPath: "/usr/bin/curl",
                   remoteHost: "\(index).example", remoteIP: "203.0.113.\(index % 250)",
                   remotePort: 443, status: .established, firstSeen: seen, lastSeen: seen)
    }

    static func main() throws {
        let dir = CommandLine.arguments[1]
        let start = Date()

        // 1. Recording keeps going, the table stays within the bound.
        let limits = ConnectionHistoryLimits(maxRows: 300, retention: 14 * 24 * 60 * 60,
                                             pruneEvery: 50, pruneChunk: 40)
        let store = try RuleStore(path: dir + "/live.sqlite", connectionHistory: limits)
        var newest: [UUID] = []
        var worst = 0
        // 40 polls of 60 connections each, like the helper's two-second polls.
        for poll in 0..<40 {
            for slot in 0..<60 {
                let index = poll * 60 + slot
                let c = connection(index, seen: start.addingTimeInterval(Double(index)))
                try store.recordConnection(c)
                newest.append(c.id)
            }
            worst = max(worst, store.connectionRowCount())
        }
        store.waitForConnectionPrune()
        // A prune is due every `pruneEvery` rows, so between two prunes at
        // most that many rows above the cap can wait for the next one.
        let bound = limits.maxRows + limits.pruneEvery
        let settled = store.connectionRowCount()
        check(settled <= bound, "after 2400 recordings the table holds \(settled) rows, within \(bound)")
        check(worst <= bound, "while recording the table never held more than \(bound) rows (worst \(worst))")
        try store.pruneConnections()
        check(store.connectionRowCount() == limits.maxRows, "an explicit prune leaves exactly the \(limits.maxRows) newest rows")
        let kept = store.recentConnections(limit: limits.maxRows).map(\.id)
        check(kept == Array(newest.suffix(limits.maxRows).reversed()),
              "the rows kept are exactly the newest ones, newest first")

        // 2. Rows older than the retention go, even under the row cap.
        let aged = try RuleStore(path: dir + "/aged.sqlite", connectionHistory: limits)
        let old = connection(1, seen: start.addingTimeInterval(-20 * 24 * 60 * 60))
        let fresh = connection(2, seen: start.addingTimeInterval(-60))
        try aged.recordConnection(old)
        try aged.recordConnection(fresh)
        try aged.pruneConnections(now: start)
        check(aged.recentConnections(limit: 10).map(\.id) == [fresh.id],
              "a row last seen 20 days ago is deleted, one from a minute ago is kept")

        // 3. A backlog from a version that never trimmed is cleared as soon
        //    as the helper records again.
        let backlogPath = dir + "/backlog.sqlite"
        do {
            let unbounded = ConnectionHistoryLimits(maxRows: 1_000_000, retention: 10 * 365 * 24 * 60 * 60,
                                                    pruneEvery: 1_000_000, pruneChunk: 2_000)
            var older: RuleStore! = try RuleStore(path: backlogPath, connectionHistory: unbounded)
            for index in 0..<3_000 {
                try older.recordConnection(connection(index, seen: start.addingTimeInterval(Double(index))))
            }
            older.waitForConnectionPrune()
            check(older.connectionRowCount() == 3_000, "the backlog was written")
            RuleStore.closeForTesting(&older)
        }
        let upgraded = try RuleStore(path: backlogPath,
                                     connectionHistory: ConnectionHistoryLimits(maxRows: 500, retention: 14 * 24 * 60 * 60,
                                                                               pruneEvery: 200, pruneChunk: 300))
        let first = connection(5_000, seen: start.addingTimeInterval(5_000))
        try upgraded.recordConnection(first)
        upgraded.waitForConnectionPrune()
        check(upgraded.connectionRowCount() == 500, "the first recording after the update trims the backlog to 500 rows")
        check(upgraded.recentConnections(limit: 1).first?.id == first.id, "the connection just recorded is kept")

        // 4. The shipped limits cover what the readers ask for.
        check(ConnectionHistoryLimits.standard.maxRows >= 500, "the standard cap keeps the 500 rows the live list reads")
        check(ConnectionHistoryLimits.standard.retention == InsightsLimits.rawRetention,
              "the standard retention matches Insights' raw retention")

        if failures > 0 { exit(1) }
        print("connection history bound harness: PASS: all checks")
    }
}
SWIFT

mkdir -p "$TMP/build" "$TMP/db"
xcrun swiftc \
  -sdk "$(xcrun --show-sdk-path)" \
  -parse-as-library \
  -o "$TMP/build/run" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift" \
  -lsqlite3
"$TMP/build/run" "$TMP/db"
printf 'connection history bound verification: PASS\n'
