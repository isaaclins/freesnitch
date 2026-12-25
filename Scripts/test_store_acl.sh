#!/usr/bin/env bash
# The rules and Insights databases carry no ACL entries (#533).
#
# Both stores kept their folder at 0700 and their files at 0600, but chmod
# leaves ACL entries in place: an allow-read entry on the folder, or one
# inherited onto a database file, still let another account read the rules or
# the connection history.
#
# This checks, against real files with real ACL entries:
#   - an existing rules folder, database and leftover -journal carrying
#     allow-read entries are cleared on the next open, with the rules kept
#   - a new rules store made under a folder whose entries are inherited comes
#     out with none, the -wal and -shm files included
#   - the same two cases for the Insights store
#   - a file whose entry cannot be removed (locked with uchg) stops the open
#   - `ls -le` on the tightened installs lists no ACL entry
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-store-acl.XXXXXX")"
trap '/usr/bin/chflags -R nouchg "$TMP" 2>/dev/null || true; /bin/chmod -R -N "$TMP" 2>/dev/null || true; chmod -R u+rwx "$TMP" 2>/dev/null || true; rm -rf "$TMP"' EXIT

# macOS's own tools: a GNU chmod or ls earlier on PATH knows nothing of ACLs.
CHMOD=/bin/chmod
LS=/bin/ls
READ_ENTRY="group:everyone allow read"
INHERITED_ENTRY="group:everyone allow list,search,read,file_inherit,directory_inherit"

fail() { printf 'store ACL: FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'store ACL: PASS: %s\n' "$*"; }

has_acl() { grep -q . <<<"$("$LS" -lde "$1" | sed -n '2,$p')"; }

# Rules: an existing install, seeded by a first open, then given entries.
mkdir -p "$TMP/rules-old" "$TMP/build"
# Rules: a parent whose entries every new folder and file inherits.
mkdir -p "$TMP/rules-new-parent"
"$CHMOD" +a "$INHERITED_ENTRY" "$TMP/rules-new-parent"
# Insights: the same two cases. The shared parent is the rules folder in a real
# install; here it is a plain 0755 folder.
mkdir -p "$TMP/insights-old" "$TMP/insights-new"
chmod 0755 "$TMP/insights-old" "$TMP/insights-new"
"$CHMOD" +a "$INHERITED_ENTRY" "$TMP/insights-new"
mkdir -p "$TMP/locked-rules" "$TMP/locked-insights"
chmod 0755 "$TMP/locked-insights"

has_acl "$TMP/rules-new-parent" || fail "the test could not set an ACL entry"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        print("store ACL: \(ok ? "PASS" : "FAIL"): \(label)")
        if !ok { failures += 1 }
    }

    static func entries(_ path: String) -> Int { PrivateFileACL.entryCount(path) ?? -1 }

    /// Adds an entry the way `chmod +a` does, through the shell tool.
    static func addEntry(_ entry: String, _ path: String) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/chmod")
        task.arguments = ["+a", entry, path]
        try? task.run()
        task.waitUntilExit()
    }

    static func lock(_ path: String, _ on: Bool) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/chflags")
        task.arguments = [on ? "uchg" : "nouchg", path]
        try? task.run()
        task.waitUntilExit()
    }

    static func rule(_ host: String) -> Rule {
        Rule(processPath: "/Applications/Test.app/Contents/MacOS/Test", remoteHost: host, action: .allow)
    }

    static func observation() -> FlowObservation {
        FlowObservation(connection: Connection(pid: 42, processName: "Test",
                                               processPath: "/Applications/Test.app/Contents/MacOS/Test",
                                               processBundleId: "com.example.test", remoteHost: "acl.example",
                                               remoteIP: "192.0.2.1", remotePort: 443, direction: .outgoing))
    }

    static func main() throws {
        let base = CommandLine.arguments[1]
        let read = "group:everyone allow read"
        let uid = getuid()

        // Rules, existing install.
        let oldDir = base + "/rules-old/FreeFirewall"
        let oldDB = oldDir + "/freesnitch.sqlite"
        do {
            var store: RuleStore! = try RuleStore(path: oldDB)
            try store.mutatePolicy { $0.appendToActiveProfile(rule("kept.example")) }
            RuleStore.closeForTesting(&store)
        }
        // An empty rollback journal, as a crash can leave behind.
        FileManager.default.createFile(atPath: oldDB + "-journal", contents: nil,
                                       attributes: [.posixPermissions: 0o600])
        addEntry(read, oldDir)
        for suffix in ["", "-wal", "-shm", "-journal"] where FileManager.default.fileExists(atPath: oldDB + suffix) {
            addEntry(read, oldDB + suffix)
        }
        check(entries(oldDir) > 0 && entries(oldDB) > 0, "the older rules install carries ACL entries before the open")
        do {
            let store = try RuleStore(path: oldDB)
            check(entries(oldDir) == 0, "the rules folder's ACL entry is removed")
            check(entries(oldDB + "-journal") == 0, "a leftover freesnitch.sqlite-journal's ACL entry is removed")
            for suffix in ["", "-wal", "-shm"] where FileManager.default.fileExists(atPath: oldDB + suffix) {
                check(entries(oldDB + suffix) == 0, "freesnitch.sqlite\(suffix)'s ACL entry is removed")
            }
            let hosts = (try? store.allRules().map { $0.remoteHost ?? "" }) ?? []
            check(hosts.contains("kept.example"), "the rules are kept")
        }

        // Rules, new install under a folder whose entries are inherited.
        let newDir = base + "/rules-new-parent/FreeFirewall"
        let newDB = newDir + "/freesnitch.sqlite"
        do {
            var store: RuleStore! = try RuleStore(path: newDB)
            try store.mutatePolicy { $0.appendToActiveProfile(rule("new.example")) }
            check(entries(newDir) == 0, "a new rules folder keeps no inherited entry")
            for suffix in ["", "-wal", "-shm"] {
                check(FileManager.default.fileExists(atPath: newDB + suffix) && entries(newDB + suffix) == 0,
                      "a new freesnitch.sqlite\(suffix) has no ACL entry")
            }
            RuleStore.closeForTesting(&store)
        }

        // Insights, existing install.
        let insOldDir = base + "/insights-old/Insights"
        let insOldDB = insOldDir + "/insights.sqlite"
        do {
            let store = try InsightsStore(path: insOldDB, expectedUID: uid)
            try store.record([observation()])
        }
        // An empty rollback journal, as a crash can leave behind.
        FileManager.default.createFile(atPath: insOldDB + "-journal", contents: nil,
                                       attributes: [.posixPermissions: 0o600])
        addEntry(read, insOldDir)
        for suffix in ["", "-wal", "-shm", "-journal"] where FileManager.default.fileExists(atPath: insOldDB + suffix) {
            addEntry(read, insOldDB + suffix)
        }
        check(entries(insOldDir) > 0 && entries(insOldDB) > 0, "the older Insights install carries ACL entries before the open")
        do {
            let store = try InsightsStore(path: insOldDB, expectedUID: uid)
            check(entries(insOldDir) == 0, "the Insights folder's ACL entry is removed")
            check(entries(insOldDB + "-journal") == 0, "a leftover insights.sqlite-journal's ACL entry is removed")
            for suffix in ["", "-wal", "-shm"] where FileManager.default.fileExists(atPath: insOldDB + suffix) {
                check(entries(insOldDB + suffix) == 0, "insights.sqlite\(suffix)'s ACL entry is removed")
            }
            try store.record([observation()])
        }

        // Insights, new install under a folder whose entries are inherited.
        let insNewDir = base + "/insights-new/Insights"
        let insNewDB = insNewDir + "/insights.sqlite"
        do {
            let store = try InsightsStore(path: insNewDB, expectedUID: uid)
            try store.record([observation()])
            check(entries(insNewDir) == 0, "a new Insights folder keeps no inherited entry")
            for suffix in ["", "-wal", "-shm"] {
                check(FileManager.default.fileExists(atPath: insNewDB + suffix) && entries(insNewDB + suffix) == 0,
                      "a new insights.sqlite\(suffix) has no ACL entry")
            }
        }

        // An entry that cannot be removed stops the open.
        let lockedDir = base + "/locked-rules/FreeFirewall"
        let lockedDB = lockedDir + "/freesnitch.sqlite"
        var locked: RuleStore? = try RuleStore(path: lockedDB)
        RuleStore.closeForTesting(&locked)
        addEntry(read, lockedDB)
        lock(lockedDB, true)
        do {
            _ = try RuleStore(path: lockedDB)
            check(false, "a rules database whose ACL entry cannot be removed is refused")
        } catch {
            check("\(error.localizedDescription)".contains("cannot remove its ACL"),
                  "a rules database whose ACL entry cannot be removed is refused (\(error.localizedDescription))")
        }
        lock(lockedDB, false)

        let lockedInsDir = base + "/locked-insights/Insights"
        let lockedInsDB = lockedInsDir + "/insights.sqlite"
        _ = try InsightsStore(path: lockedInsDB, expectedUID: uid)
        addEntry(read, lockedInsDB)
        lock(lockedInsDB, true)
        let refused = InsightsStore.openForHelper { try InsightsStore(path: lockedInsDB, expectedUID: uid) }
        check(refused.store == nil && InsightsStore.unavailableMessage(refused.failure).contains("cannot remove its ACL"),
              "an Insights database whose ACL entry cannot be removed is refused (\(InsightsStore.unavailableMessage(refused.failure)))")
        lock(lockedInsDB, false)

        if failures > 0 {
            print("store ACL: \(failures) check(s) failed")
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/build/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift" -lsqlite3
"$TMP/build/run" "$TMP"

# What a user would look at on a tightened install.
for dir in "$TMP/rules-old/FreeFirewall" "$TMP/rules-new-parent/FreeFirewall" \
           "$TMP/insights-old/Insights" "$TMP/insights-new/Insights"; do
  for path in "$dir" "$dir"/*; do
    if has_acl "$path"; then
      "$LS" -lde "$path" >&2
      fail "ls -le still lists an ACL entry on ${path#$TMP/}"
    fi
  done
  pass "ls -le lists no ACL entry in ${dir#$TMP/}"
done
printf 'store ACL verification: PASS\n'
