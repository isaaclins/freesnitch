#!/usr/bin/env bash
# Failed connection saves are reported, not dropped (#277). Saves connections
# into a real RuleStore, breaks the connections table from a second SQLite
# connection so the next saves fail the way a storage error would, and checks
# the helper's counter, the status payload it sends and the warning the
# command line prints, including after saving works again.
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
        check(failing.warning.contains("not the current ones") && failing.warning.contains("3 connections not saved"),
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
        check(after?.warning.contains("missing from this list") == true, "the warning says rows are missing (\(after?.warning ?? "nil"))")
        check(store.recentConnections().count == 4, "only the saved connections are in the table")

        let one = ConnectionHistoryHealth()
        one.recordFailure(NSError(domain: "t", code: 1, userInfo: [NSLocalizedDescriptionKey: "disk I/O error"]))
        check(one.snapshot()?.warning.contains("1 connection not saved") == true, "a single unsaved connection reads singular")

        if failures > 0 { exit(1) }
    }
}
SWIFT

swiftc -parse-as-library \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift" \
  -lsqlite3 \
  -o "$TMP/verify"
"$TMP/verify" "$TMP"

# The command line puts the warning on every command that reads saved
# connections, and on status.
for fn in 'func connections(' 'func blocked(' 'func denied(' 'func summary('; do
  body="$(awk -v f="$fn" 'index($0, f) {p=1} p {print} p && /^    }$/ {exit}' "$ROOT/Sources/CLI/CLIRunner.swift")"
  if ! grep -q 'connectionHistoryWriteFailure?.warning' <<<"$body"; then
    echo "connection history harness: FAIL: CLI $fn does not carry the save warning" >&2
    exit 1
  fi
done
grep -q 'Connection history:' "$ROOT/Sources/CLI/CLIRunner.swift" \
  || { echo "connection history harness: FAIL: status does not show connection history" >&2; exit 1; }
grep -q 'try? self.store.recordConnection' "$ROOT/Sources/Helper/HelperService.swift" \
  && { echo "connection history harness: FAIL: the helper still drops save errors" >&2; exit 1; }
echo "connection history harness: PASS: the CLI and helper wiring is in place"
