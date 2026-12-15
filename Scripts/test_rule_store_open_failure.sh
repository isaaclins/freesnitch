#!/usr/bin/env bash
# The rules database keeps the reason it could not be opened (#282).
#
# The helper exits when its rules database does not open and logs the error.
# That error used to be a bare "open failed", and a folder that could not be
# created lost its system reason, so the log never said why the helper was gone.
#
# This checks, against real files:
#   - a support folder whose parent is a plain file names "Not a directory"
#   - a support folder under a read-only folder names "Permission denied"
#   - a refused sqlite3_open keeps SQLite's message, its result code and the
#     system error, and carries the result code for callers
#   - a healthy store still opens
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-rule-store-open.XXXXXX")"
trap 'chmod -R u+rwx "$TMP" 2>/dev/null || true; rm -rf "$TMP"' EXIT

# The helper logs the store's error itself when it cannot start. Since the log
# privacy change (8e686398) the error's domain and code are public and its
# description, which can name paths, is private (`\(error: error)`).
if ! grep -q 'PSLog.error(PSLog.helper, "service init failed: \\(error: error)")' "$ROOT/Sources/Helper/main.swift" \
   || ! grep -q 'self.store = try RuleStore(path: dbPath, owner: 0)' "$ROOT/Sources/Helper/HelperService.swift" \
   || ! grep -q 'appendLiteral("\[\\(ns.domain) \\(ns.code)\] ")' "$ROOT/Sources/Shared/LogMessage.swift" \
   || ! grep -q '%{public}@%{private}@%{public}@", log: log, type: type' "$ROOT/Sources/Shared/Logger.swift"; then
  echo "rule store open failure: FAIL: the helper no longer logs the store's open error at startup"
  exit 1
fi

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        print("rule store open failure: \(ok ? "PASS" : "FAIL"): \(label)")
        if !ok { failures += 1 }
    }

    static func openFailure(_ path: String) -> String? {
        do {
            _ = try RuleStore(path: path)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    static func main() throws {
        let base = CommandLine.arguments[1]

        // The support folder cannot exist: its parent is a plain file.
        FileManager.default.createFile(atPath: base + "/blocker", contents: Data("x".utf8))
        let notDir = openFailure(base + "/blocker/FreeFirewall/freesnitch.sqlite") ?? ""
        check(notDir.contains("Not a directory") && notDir.contains("/blocker/FreeFirewall"),
              "a folder under a plain file names the system reason (\(notDir))")

        // The support folder cannot be created: its parent is read-only.
        try FileManager.default.createDirectory(atPath: base + "/locked", withIntermediateDirectories: true)
        chmod(base + "/locked", 0o500)
        let denied = getuid() == 0 ? "skipped as root" : (openFailure(base + "/locked/FreeFirewall/freesnitch.sqlite") ?? "")
        check(getuid() == 0 || denied.contains("Permission denied"),
              "a folder under a read-only folder names the system reason (\(denied))")
        chmod(base + "/locked", 0o700)

        // sqlite3_open itself refuses. The store opens with create, as the
        // helper does; the reason, result code and system error survive.
        func refused(_ path: String) -> (rc: Int32, error: NSError) {
            var handle: OpaquePointer?
            let rc = sqlite3_open(path, &handle)
            let error = RuleStore.openError(handle, result: rc, path: path)
            if handle != nil { sqlite3_close(handle) }
            return (rc, error)
        }

        let missing = base + "/missing/freesnitch.sqlite"
        let gone = refused(missing)
        let text = gone.error.localizedDescription
        check(gone.rc == SQLITE_CANTOPEN, "a database in a missing folder is SQLITE_CANTOPEN (\(gone.rc))")
        check(!text.contains("open failed"), "the message is not the old bare 'open failed'")
        check(text.contains("unable to open database file"), "the message keeps SQLite's text (\(text))")
        check(text.contains("No such file or directory"), "the message names the missing folder (\(text))")
        check(text.contains("/missing/freesnitch.sqlite"), "the message names the database path")
        check(text.contains("SQLite result 14"), "the message names the SQLite result code")
        let code = gone.error.userInfo[RuleStore.sqliteResultCodeKey] as? Int ?? -1
        check(code & 0xff == Int(SQLITE_CANTOPEN), "the error carries the SQLite result code (\(code))")
        check(gone.error.domain == RuleStore.errorDomain, "the error uses the store's domain")

        // A folder SQLite cannot write in: macOS SQLite's own system error
        // says "No such file" here, the store must say "Permission denied".
        if getuid() != 0 {
            try FileManager.default.createDirectory(atPath: base + "/readonly", withIntermediateDirectories: true)
            chmod(base + "/readonly", 0o500)
            let ro = refused(base + "/readonly/freesnitch.sqlite")
            let roText = ro.error.localizedDescription
            check(ro.rc == SQLITE_CANTOPEN, "a database in a read-only folder is refused (\(ro.rc))")
            check(roText.contains("Permission denied") && !roText.contains("No such file"),
                  "a read-only folder names the real reason (\(roText))")
            chmod(base + "/readonly", 0o700)
        }

        // No handle at all: SQLite's text for the result code still comes through.
        let bare = RuleStore.openError(nil, result: SQLITE_NOMEM, path: missing).localizedDescription
        check(bare.contains("out of memory"), "an open without a handle keeps SQLite's text (\(bare))")
        check(!bare.contains("No such file"), "an error that is not about the file gets no file reason (\(bare))")

        // The helper's startup log writes "service init failed: \(error: error)"
        // (main.swift, checked above): with private data on it names the reason
        // and path; without it, the error's domain and code but not the path.
        do {
            _ = try RuleStore(path: base + "/blocker/FreeFirewall/freesnitch.sqlite", owner: geteuid())
            check(false, "the store under a plain file does not open")
        } catch {
            let logged: PSLogMessage = "service init failed: \(error: error)"
            let full = logged.unredacted
            let shared = logged.redacted
            check(full.contains("Not a directory") && full.contains("/blocker/FreeFirewall"),
                  "the helper's startup log line names the reason and path (\(full))")
            check(shared.contains("[RuleStore ") && !shared.contains("/blocker/FreeFirewall"),
                  "without private data it keeps the error's domain and code, not the path (\(shared))")
        }

        // A healthy store still opens.
        check(openFailure(base + "/good/FreeFirewall/freesnitch.sqlite") == nil, "a healthy store opens")

        if failures > 0 {
            print("rule store open failure: \(failures) check(s) failed")
            exit(1)
        }
        print("rule store open failure: all checks passed")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run" "$TMP"
