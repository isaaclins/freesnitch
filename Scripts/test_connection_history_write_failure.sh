#!/usr/bin/env bash
# Failed connection saves are reported, not dropped (#277). Saves connections
# into a real RuleStore, breaks the connections table from a second SQLite
# connection so the next saves fail the way a storage error would, and checks
# the helper's counter, the status payload it sends and what the command
# line's real formatters print and encode, including after saving works again.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-conn-history.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct ConnectionHistoryHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("connection history harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("connection history harness: FAIL: \(message)\n".utf8))
        }
    }

    static func sql(_ path: String, _ statement: String) {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else { fatalError("open \(path)") }
        defer { sqlite3_close(db) }
        guard sqlite3_exec(db, statement, nil, nil, nil) == SQLITE_OK else {
            fatalError("\(statement): \(String(cString: sqlite3_errmsg(db)))")
        }
    }

    static func connection(_ n: Int) -> Connection {
        Connection(pid: Int32(100 + n), processName: "curl", processPath: "/usr/bin/curl",
                   remoteHost: "example.com", remoteIP: "93.184.216.34", remotePort: 443)
    }

    /// The helper's save loop: every save outcome goes to the health tracker.
    static func save(_ conns: [Connection], into store: RuleStore, health: ConnectionHistoryHealth) -> [ConnectionHistoryHealth.Transition] {
        conns.map { c in
            do {
                try store.recordConnection(c)
                return health.recordSuccess()
            } catch {
                return health.recordFailure(error)
            }
        }
    }

    static func main() throws {
        let dir = CommandLine.arguments[1]
        let path = (dir as NSString).appendingPathComponent("store/rules.sqlite")
        let store = try RuleStore(path: path)
        let health = ConnectionHistoryHealth()

        _ = save([connection(1), connection(2)], into: store, health: health)
        check(health.snapshot() == nil, "no failure is reported while saves work")
        check(store.recentConnections().count == 2, "both connections were saved")

        // A storage error on the connections table, while monitoring goes on.
        sql(path, "ALTER TABLE connections RENAME TO connections_broken;")
        let transitions = save([connection(3), connection(4), connection(5)], into: store, health: health)
        check(transitions == [.startedFailing, .none, .none], "the start of the failure is reported once, not per connection")
        guard let failing = health.snapshot() else {
            check(false, "a failed save is reported"); exit(1)
        }
        check(failing.failingNow && failing.unsavedCount == 3, "three unsaved connections are counted (\(failing.unsavedCount))")
        check(failing.lastError.contains("connections"), "the SQLite reason is kept (\(failing.lastError))")
        check(failing.warning.contains("not the current ones") && failing.warning.contains("3 connection records not saved"),
              "the warning says the list is not current (\(failing.warning))")

        // The status payload the CLI reads carries it, and an older helper's
        // payload without the field still decodes.
        let status = HelperStatus(version: "1", running: true, pfctlActive: false, dnsProxyActive: false,
                                  dnsProxyPort: 53, activeRules: 0, blockedToday: 0,
                                  connectionHistoryWriteFailure: failing)
        let data = try FreeSnitchWireCodec.encode(status)
        let decoded = try FreeSnitchWireCodec.decode(HelperStatus.self, from: data)
        check(decoded.connectionHistoryWriteFailure == failing, "the failure survives the helper status encoding")
        var old = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        old.removeValue(forKey: "connectionHistoryWriteFailure")
        let oldStatus = try FreeSnitchWireCodec.decode(HelperStatus.self, from: try JSONSerialization.data(withJSONObject: old))
        check(oldStatus.connectionHistoryWriteFailure == nil, "a status from an older helper still decodes")

        // Saving works again: the gap is still reported, as a gap.
        sql(path, "ALTER TABLE connections_broken RENAME TO connections;")
        let recovered = save([connection(6), connection(7)], into: store, health: health)
        check(recovered == [.recovered(unsaved: 3), .none], "recovery is reported once with the unsaved count")
        let after = health.snapshot()
        check(after?.failingNow == false && after?.unsavedCount == 3, "the unsaved count is kept after recovery")
        check(after?.warning.contains("may be missing connections") == true, "the warning says rows may be missing (\(after?.warning ?? "nil"))")
        check(store.recentConnections().count == 4, "only the saved connections are in the table")

        let one = ConnectionHistoryHealth()
        one.recordFailure(NSError(domain: "t", code: 1, userInfo: [NSLocalizedDescriptionKey: "disk I/O error"]))
        check(one.snapshot()?.warning.contains("1 connection record not saved") == true, "a single unsaved record reads singular")

        // A second failure later on: "since" names when this one began, not
        // the first failure, because saving worked in between.
        let secondStart = Date().addingTimeInterval(3600)
        let tracker = ConnectionHistoryHealth()
        let early = Date().addingTimeInterval(-3600)
        tracker.recordFailure(NSError(domain: "t", code: 1), at: early)
        tracker.recordSuccess()
        tracker.recordFailure(NSError(domain: "t", code: 2), at: secondStart)
        let second = tracker.snapshot()!
        check(second.failingSince == secondStart && second.firstFailedAt == early,
              "a later failure keeps its own start and the first failure time")
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss zzz"
        check(second.warning.contains("since \(fmt.string(from: secondStart))"),
              "the warning says since when the current failure began (\(second.warning))")

        try cliOutput(failing: failing, recovered: after!, saved: store.recentConnections())
        if failures > 0 { exit(1) }
    }

    /// What the command line prints and encodes, through its real formatters.
    static func cliOutput(failing: ConnectionHistoryWriteFailure, recovered: ConnectionHistoryWriteFailure,
                          saved: [Connection]) throws {
        // While saves fail: a warning on a full list and on an empty one.
        let failingWarning = failing.warning(forSavedRows: saved, coversAllSaved: false)
        check(failingWarning == failing.warning, "while failing, saved rows always carry the warning")
        let report = ConnectionsReport(requestedLimit: 50, returned: saved.count, connections: saved, warning: failingWarning)
        let human = CLIRunner.humanConnections(report)
        check(human.hasPrefix("Warning: The helper has not been able to save"), "`monitor connections` prints the warning first")
        let empty = ConnectionsReport(requestedLimit: 50, returned: 0, connections: [],
                                      warning: failing.warning(forSavedRows: [], coversAllSaved: true))
        let emptyHuman = CLIRunner.humanConnections(empty, title: "Recently Denied")
        check(emptyHuman.hasPrefix("Warning: ") && emptyHuman.hasSuffix("Recently Denied: none."),
              "an empty list is not shown as current (\(emptyHuman))")
        let json = String(data: try JSONEncoder().encode(report), encoding: .utf8) ?? ""
        check(json.contains("\"warning\""), "the JSON report carries the warning")
        let clean = ConnectionsReport(requestedLimit: 50, returned: saved.count, connections: saved, warning: nil)
        check(!CLIRunner.humanConnections(clean).contains("Warning"), "no warning without a failure")

        var summary = AggregateSummary(requestedLimit: 5, topProcesses: [], topDomains: [], topCountries: [], countryData: "")
        summary.warning = failingWarning
        check(CLIRunner.humanSummary(summary).hasPrefix("Warning: "), "`monitor summary` prints the warning first")

        // After recovery the warning stays only while the gap is inside the
        // rows shown, so it cannot stay on forever.
        check(recovered.warning(forSavedRows: saved, coversAllSaved: false) != nil, "rows from before the failure still get the gap warning")
        let later = recovered.lastFailedAt.addingTimeInterval(60)
        let newer = (0..<3).map { _ in
            Connection(pid: 1, processName: "curl", processPath: "/usr/bin/curl", firstSeen: later, lastSeen: later)
        }
        check(recovered.warning(forSavedRows: newer, coversAllSaved: false) == nil,
              "a full list whose rows all postdate the gap gets no warning")
        check(recovered.warning(forSavedRows: newer, coversAllSaved: true) != nil,
              "a short list holds all saved history, so the gap is in it even when every row is newer")
        check(recovered.statusLine.hasPrefix("saving (3 connection records could not be saved"),
              "status says saving works again and what was lost (\(recovered.statusLine))")
        check(failing.statusLine.hasPrefix("not saving since ") && failing.statusLine.hasSuffix("saved connection lists are out of date"),
              "status says saving stopped while saves fail (\(failing.statusLine))")

        // `freefirewall status`: the helper part of the JSON and the human line
        // come from the helper status through the real mapping.
        let status = HelperStatus(version: "1", running: true, pfctlActive: false, dnsProxyActive: false,
                                  dnsProxyPort: 53, activeRules: 0, blockedToday: 0,
                                  connectionHistoryWriteFailure: failing)
        // The status mapping looks for the app around this program; outside
        // any app that search must end at the root (it looped on macOS 15).
        check(AppBundleIdentity.containingAppURL(for: URL(fileURLWithPath: "/tmp/no-app/verify")) == nil,
              "a program outside any app finds no app and returns")
        check(AppBundleIdentity.containingAppURL(for: URL(fileURLWithPath: "/Applications/FreeFirewall.app/Contents/MacOS/freesnitch"))?.path
              == "/Applications/FreeFirewall.app", "a program inside an app finds it")
        let helperReport = CLIRunner.helperReport(status)
        let helperJSON = String(data: try JSONEncoder().encode(helperReport), encoding: .utf8) ?? ""
        check(helperJSON.contains("\"connectionHistoryWriteFailure\"") && helperJSON.contains("\"failingNow\":true"),
              "the status JSON carries the save failure")
        check(CLIRunner.connectionHistoryLine(helperReport) == failing.statusLine, "the status line shows the failure while saves fail")
        let healthy = CLIRunner.helperReport(HelperStatus(version: "1", running: true, pfctlActive: false, dnsProxyActive: false,
                                                          dnsProxyPort: 53, activeRules: 0, blockedToday: 0))
        check(CLIRunner.connectionHistoryLine(healthy) == "saving", "the status line says saving without a failure")
        let summaryJSON = String(data: try JSONEncoder().encode(summary), encoding: .utf8) ?? ""
        check(summaryJSON.contains("\"warning\""), "the summary JSON carries the warning")

        if failures > 0 { exit(1) }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library \
  $(ls "$ROOT"/Sources/CLI/*.swift | grep -v '/CLIEntry.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift" \
  -lsqlite3 \
  -o "$TMP/verify"
"$TMP/verify" "$TMP"

# Every command that reads saved connections asks for the warning after it
# read the rows, so a failure that starts in between is not missed.
for fn in 'func connections(' 'func blocked(' 'func denied(' 'func summary('; do
  body="$(awk -v f="$fn" 'index($0, f) {p=1} p {print} p && /^    }$/ {exit}' "$ROOT/Sources/CLI/CLIRunner.swift")"
  rows_line="$(grep -n 'try await helper\.\(connections\|recentBlocked\|recentDenied\)' <<<"$body" | sed -n 1p | cut -d: -f1)"
  warn_line="$(grep -n 'savedRowsWarning(' <<<"$body" | sed -n 1p | cut -d: -f1)"
  if [ -z "$rows_line" ] || [ -z "$warn_line" ] || [ "$warn_line" -le "$rows_line" ]; then
    echo "connection history harness: FAIL: CLI $fn must read the save warning after the rows" >&2
    exit 1
  fi
done
grep -q 'refreshedStatus(' "$ROOT/Sources/CLI/CLIRunner.swift" \
  || { echo "connection history harness: FAIL: the warning is not read after the rows" >&2; exit 1; }
grep -q 'try? self.store.recordConnection' "$ROOT/Sources/Helper/HelperService.swift" \
  && { echo "connection history harness: FAIL: the helper still drops save errors" >&2; exit 1; }
echo "connection history harness: PASS: every saved-connection command reads the warning after its rows"
