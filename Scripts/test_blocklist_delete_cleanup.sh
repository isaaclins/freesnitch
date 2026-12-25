#!/usr/bin/env bash
# Deterministic harness for deleting a blocklist (issue #204).
#
# Compiled from the real shared sources against a real RuleStore. Deleting a
# list must take its stored names and its hand edits with it:
#
#   1. Deleting a local list with 2,000 names leaves none of its names and no
#      edit record, and other lists keep theirs.
#   2. Ten create/delete cycles leave the database holding exactly what it
#      held before them.
#   3. A downloaded list's names go too, and a download or a name replacement
#      that finishes after the delete stores nothing.
#   4. Names and edit records an earlier version left behind for deleted lists
#      are cleared the next time the store opens, and a real list's names and
#      edits survive that.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-blocklist-delete.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct Verify {
    static var failures: [String] = []
    static var passed = 0

    static func expect(_ condition: Bool, _ message: String) {
        if condition { passed += 1 } else { failures.append(message) }
    }

    /// Reads one number straight from the database file, on its own connection.
    static func count(_ path: String, _ query: String) -> Int {
        var db: OpaquePointer?
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt); sqlite3_close(db) }
        guard sqlite3_open(path, &db) == SQLITE_OK,
              sqlite3_prepare_v2(db, query, -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW else { return -1 }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    static func sql(_ path: String, _ statement: String) -> Bool {
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        return sqlite3_open(path, &db) == SQLITE_OK && sqlite3_exec(db, statement, nil, nil, nil) == SQLITE_OK
    }

    static func entries(_ path: String, _ id: UUID) -> Int {
        count(path, "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id='\(id.uuidString)';")
    }

    /// Names of a deleted list are cleared right after it, in short turns
    /// (#864). The limit only ends a run where that is stuck.
    static func waitUntilCleared(_ path: String) {
        let limit = Date().addingTimeInterval(60)
        while count(path, "SELECT COUNT(*) FROM dropped_blocklist_names;") > 0, Date() < limit { usleep(2_000) }
    }

    static func editRecords(_ path: String, _ id: UUID) -> Int {
        count(path, "SELECT COUNT(*) FROM settings WHERE key='blocklist_edits_\(id.uuidString)';")
    }

    static func retained(_ path: String) -> (entries: Int, settings: Int, pages: Int) {
        (count(path, "SELECT COUNT(*) FROM blocklist_entries;"),
         count(path, "SELECT COUNT(*) FROM settings;"),
         count(path, "SELECT COUNT(*) FROM blocklists;"))
    }

    static func domains(_ prefix: String, _ n: Int) -> [String] {
        (0..<n).map { "\(prefix)\($0).example" }
    }

    static func main() {
        // HARNESS_DIR is the script's trapped directory, which removes the
        // database and its -wal/-shm files however this process ends.
        let dir = ProcessInfo.processInfo.environment["HARNESS_DIR"] ?? NSTemporaryDirectory()
        let path = (dir as NSString)
            .appendingPathComponent("freesnitch-bldelete-\(UUID().uuidString).sqlite")
        var store: RuleStore! = try? RuleStore(path: path)
        guard store != nil else {
            FileHandle.standardError.write(Data("blocklist delete harness: FAIL: could not open a RuleStore\n".utf8))
            exit(1)
        }
        let profile = Profile.defaultName

        do {
            // A list that stays, with names and a hand edit of its own.
            let keep = try store.addLocalBlocklist(name: "Keep", domains: domains("keep", 50), profileName: profile)
            _ = try store.addBlocklistEntries(id: keep.id, domains: ["kept-extra.example"])
            let keepEntries = entries(path, keep.id)
            expect(keepEntries == 51, "the kept list should hold its 51 names, holds \(keepEntries)")
            expect(editRecords(path, keep.id) == 1, "the kept list should have an edit record")

            // 1. Deleting a local list with 2,000 names.
            let big = try store.addLocalBlocklist(name: "Big", domains: domains("big", 2000), profileName: profile)
            _ = try store.removeBlocklistEntries(id: big.id, domains: ["big0.example"])
            expect(entries(path, big.id) == 1999, "the new list should hold its names before the delete")
            expect(editRecords(path, big.id) == 1, "the new list should have an edit record before the delete")
            try store.deleteBlocklist(id: big.id)
            waitUntilCleared(path)
            expect(entries(path, big.id) == 0, "a deleted list's names stayed in the database")
            expect(editRecords(path, big.id) == 0, "a deleted list's edit record stayed in the database")
            expect((try? store.blocklistEdits(id: big.id)) == BlocklistEdits(), "a deleted list still reads edits")
            expect(entries(path, keep.id) == keepEntries, "deleting one list touched another list's names")
            expect((try? store.blocklistEdits(id: keep.id))?.added.contains("kept-extra.example") == true,
                   "deleting one list touched another list's edits")

            // 2. Repeated create/delete cycles do not grow what is kept.
            let baseline = retained(path)
            for round in 0..<10 {
                let list = try store.addLocalBlocklist(name: "Cycle \(round)", domains: domains("c\(round)-", 1999),
                                                       profileName: profile)
                _ = try store.addBlocklistEntries(id: list.id, domains: ["extra\(round).example"])
                try store.deleteBlocklist(id: list.id)
            }
            waitUntilCleared(path)
            let after = retained(path)
            expect(after.entries == baseline.entries,
                   "create/delete cycles grew the stored names from \(baseline.entries) to \(after.entries)")
            expect(after.settings == baseline.settings,
                   "create/delete cycles grew the settings from \(baseline.settings) to \(after.settings)")
            expect(after.pages == baseline.pages, "create/delete cycles left lists behind")

            // 3. A downloaded list, and writes that land after its delete.
            let url = "https://lists.example/hosts.txt"
            let remote = try store.addCustomBlocklist(name: "Remote", url: url, enabled: true, profileName: profile)
            let stored = try store.storeBlocklistDownload(id: remote.id, fromURL: url,
                                                          sourceDomains: Set(domains("remote", 300)), at: Date())
            expect(stored, "the download should be stored while the list exists")
            _ = try store.addBlocklistEntries(id: remote.id, domains: ["by-hand.example"])
            expect(entries(path, remote.id) == 301, "the downloaded list should hold its names")
            try store.deleteBlocklist(id: remote.id)
            waitUntilCleared(path)
            expect(entries(path, remote.id) == 0, "a deleted downloaded list's names stayed")
            expect(editRecords(path, remote.id) == 0, "a deleted downloaded list's edit record stayed")
            let late = try store.storeBlocklistDownload(id: remote.id, fromURL: url,
                                                        sourceDomains: Set(domains("late", 300)), at: Date())
            expect(!late, "a download finishing after the delete must not be stored")
            expect(entries(path, remote.id) == 0, "a download finishing after the delete stored names")
            do {
                try store.replaceBlocklistEntries(blocklistID: remote.id, domains: ["late.example"])
                failures.append("replacing the names of a deleted list must fail")
            } catch RuleStore.StoreError.blocklistNotFound {
                passed += 1
            }
            expect(entries(path, remote.id) == 0, "replacing a deleted list's names stored them")
        } catch {
            failures.append("blocklist commands must work, got \(error)")
        }

        // 4. What an earlier version left behind is cleared on the next open.
        let ghost = UUID()
        let keepID = store.allBlocklists().first { $0.name == "Keep" }?.id
        RuleStore.closeForTesting(&store)
        let keepBefore = keepID.map { entries(path, $0) } ?? -1
        expect(sql(path, """
        INSERT INTO blocklist_entries(blocklist_id, domain) VALUES('\(ghost.uuidString)', 'ghost1.example');
        INSERT INTO blocklist_entries(blocklist_id, domain) VALUES('\(ghost.uuidString)', 'ghost2.example');
        INSERT INTO settings(key, value) VALUES('blocklist_edits_\(ghost.uuidString)', '{"added":["ghost1.example"],"removed":[]}');
        INSERT INTO settings(key, value) VALUES('unrelated_setting', 'stays');
        DELETE FROM settings WHERE key='blocklist_orphans_removed';
        """), "could not plant the leftovers of an earlier version")
        expect(entries(path, ghost) == 2, "the planted leftovers should be there before reopening")
        guard let reopened = try? RuleStore(path: path) else {
            failures.append("the store must open with leftovers from an earlier version")
            finish()
        }
        expect(entries(path, ghost) == 0, "names left by an earlier version survived reopening")
        expect(editRecords(path, ghost) == 0, "an edit record left by an earlier version survived reopening")
        expect(count(path, "SELECT COUNT(*) FROM settings WHERE key='unrelated_setting';") == 1,
               "the cleanup removed a setting that is not a blocklist's")
        if let keepID {
            expect(entries(path, keepID) == keepBefore, "the cleanup removed a real list's names")
            expect((try? reopened.blocklistEdits(id: keepID))?.added.contains("kept-extra.example") == true,
                   "the cleanup removed a real list's edits")
        } else {
            failures.append("the kept list disappeared")
        }
        let bundled = reopened.allBlocklists().filter { !$0.url.isEmpty }
        expect(!bundled.isEmpty, "the bundled lists should still be there")
        finish()
    }

    static func finish() -> Never {
        if failures.isEmpty {
            print("blocklist delete harness: PASS (\(passed) checks)")
            exit(0)
        }
        for f in failures { FileHandle.standardError.write(Data("blocklist delete harness: FAIL: \(f)\n".utf8)) }
        exit(1)
    }
}
SWIFT

xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

# The harness puts its database in HARNESS_DIR, so the trap above removes it
# even though finish() exits without running main's defer.
HARNESS_DIR="$TMP" "$TMP/run"
