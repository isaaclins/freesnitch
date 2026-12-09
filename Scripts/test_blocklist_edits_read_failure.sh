#!/usr/bin/env bash
# A failed read of a list's hand edits is an error, never "no edits" (#647).
#
# The edits read answered an empty value when the settings query could not be
# prepared or its step failed. Adding or removing a name then saved that one
# change over every earlier hand edit, and a refresh applied no edits, so the
# names added by hand stopped blocking until the next good read.
#
# Compiled from the real helper and shared sources against a real RuleStore.
# A list gets a download and hand edits, then a second connection breaks the
# edits read, the way a damaged or changed table would:
#   - the settings query cannot be prepared (the table is gone)
#   - the settings query steps into an error on the edits rows, while writes
#     still reach the real table through a trigger, so an edit built on the
#     failed read would land
# The read must throw, every add, remove, reset and source change must roll
# back, a refresh must keep the saved copy (hand edits applied) and name the
# list as unsaved, and once the table is back nothing was lost. A read that
# fails only after a download was saved (while the published set is built)
# must fall back to that saved copy, so the hand edits still apply.
# A stored edits row that does not decode is a failed read the same way
# (#654), while an empty row, which a reset writes, is still no edits.
# Reset is the way out of a damaged row (#659): it clears the edits and every
# saved name of the list, so no name added by hand keeps blocking, and the next
# refresh rebuilds the list from its source. A query that fails still refuses
# the reset. A list with no source is only names the user typed, so there the
# reset rebuilds the edits from its saved names instead and nothing is lost
# (#765).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-blocklist-edits-read.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

final class Answers: @unchecked Sendable {
    private let lock = NSLock()
    private var byName: [String: Set<String>?] = [:]
    /// nil makes the download of that list fail.
    func set(_ name: String, _ value: Set<String>?) { lock.lock(); byName[name] = .some(value); lock.unlock() }
    func answer(_ list: BlocklistInfo) -> Set<String>? {
        lock.lock(); defer { lock.unlock() }
        // Lists the store seeds on its own are not under test.
        guard let known = byName[list.name] else { return [] }
        return known
    }
}

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        if ok {
            print("blocklist edits read failure: PASS: \(label)")
        } else {
            failures += 1
            print("blocklist edits read failure: FAIL: \(label)")
        }
    }

    static func isReadFailure(_ body: () throws -> Void) -> Bool {
        do {
            try body()
            return false
        } catch RuleStore.StoreError.blocklistEditsReadFailed {
            return true
        } catch {
            print("blocklist edits read failure: unexpected error \(error)")
            return false
        }
    }

    static func sql(_ path: String, _ statement: String) {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else { fatalError("open failed") }
        defer { sqlite3_close(db) }
        var err: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, statement, nil, nil, &err) != SQLITE_OK {
            fatalError("setup SQL failed: \(err.map { String(cString: $0) } ?? "unknown")")
        }
    }

    static func value(_ path: String, _ query: String) -> String? {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else { fatalError("open failed") }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, query, -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW,
              let c = sqlite3_column_text(stmt, 0) else { return nil }
        // By byte length, so a value with a NUL in it is compared whole.
        return String(decoding: UnsafeBufferPointer(start: c, count: Int(sqlite3_column_bytes(stmt, 0))),
                      as: UTF8.self)
    }

    static func names(_ store: RuleStore, _ id: UUID) -> Set<String> {
        Set(store.blocklistEntries(blocklistID: id, search: "", offset: 0, limit: 1000).entries)
    }

    static func main() async throws {
        let path = CommandLine.arguments[1]
        let store = try RuleStore(path: path)
        let alpha = try store.addCustomBlocklist(name: "Alpha", url: "https://example.com/alpha.txt",
                                                 profileName: Profile.defaultName)
        let answers = Answers()
        answers.set("Alpha", ["a.example", "gone.example"])
        let manager = BlocklistManager(store: store)
        manager.domainListFetcher = { list in answers.answer(list) }
        var published: Set<String> = []
        manager.onUpdate = { [unowned manager] _ in published = manager.domains }
        _ = await manager.refresh()
        try store.addBlocklistEntries(id: alpha.id, domains: ["hand.example", "hand2.example"])
        try store.removeBlocklistEntries(id: alpha.id, domains: ["gone.example"])
        manager.rebuildFromStore()

        let editsKey = "blocklist_edits_\(alpha.id.uuidString)"
        let editsBefore = try store.blocklistEdits(id: alpha.id)
        let savedBefore = names(store, alpha.id)
        let infoBefore = store.blocklist(id: alpha.id)
        check(editsBefore.added == ["hand.example", "hand2.example"] && editsBefore.removed == ["gone.example"],
              "the hand edits are saved before anything breaks")
        check(savedBefore == ["a.example", "hand.example", "hand2.example"] && published == savedBefore,
              "the saved copy and the published set carry the hand edits")

        func rawEdits() -> String? {
            ["settings_real", "settings_away", "settings"].lazy.compactMap {
                value(path, "SELECT value FROM \($0) WHERE key='\(editsKey)';")
            }.first
        }
        var rawBefore = rawEdits()

        func expectEditsReadFails(_ how: String, resetRefused: Bool = true) async {
            check(isReadFailure { _ = try store.blocklistEdits(id: alpha.id) },
                  "\(how): the edits read throws instead of answering no edits")
            check(isReadFailure { _ = try store.addBlocklistEntries(id: alpha.id, domains: ["new.example"]) },
                  "\(how): adding a name is refused")
            check(isReadFailure { _ = try store.removeBlocklistEntries(id: alpha.id, domains: ["hand.example"]) },
                  "\(how): removing a name is refused")
            if resetRefused {
                check(isReadFailure { try store.clearBlocklistEdits(id: alpha.id) },
                      "\(how): resetting the edits is refused")
            }
            check(isReadFailure { _ = try store.updateBlocklistURL(id: alpha.id, url: "https://example.com/other.txt") },
                  "\(how): changing the source is refused")
            check(rawEdits() == rawBefore, "\(how): the stored edits were not written over")
            check(names(store, alpha.id) == savedBefore, "\(how): the saved names did not change")
            check(store.blocklist(id: alpha.id)?.url == alpha.url, "\(how): the source did not change")

            // A refresh whose download lands while the edits cannot be read.
            answers.set("Alpha", ["a.example", "gone.example", "fresh.example"])
            let result = await manager.refresh()
            check(result.unsavedLists.contains("Alpha") && result.failedLists.isEmpty && result.failureMessage?.contains("Alpha") == true,
                  "\(how): the refresh names the list instead of reporting success")
            check(published.isSuperset(of: ["hand.example", "hand2.example"]),
                  "\(how): the names added by hand keep blocking")
            check(!published.contains("gone.example"), "\(how): the name removed by hand stays unblocked")
            check(names(store, alpha.id) == savedBefore, "\(how): the saved copy keeps the last good edits")
            check(store.blocklist(id: alpha.id)?.lastUpdated == infoBefore?.lastUpdated,
                  "\(how): the list does not look freshly updated")
        }

        // 1. The settings query cannot be prepared.
        sql(path, "ALTER TABLE settings RENAME TO settings_away;")
        await expectEditsReadFails("settings prepare fails")
        sql(path, "ALTER TABLE settings_away RENAME TO settings;")

        // 2. The settings query steps into an error on the edits rows, while
        //    writes still go through to the real table.
        sql(path, """
            ALTER TABLE settings RENAME TO settings_real;
            CREATE VIEW settings AS SELECT key,
              CASE WHEN key LIKE 'blocklist_edits_%' THEN json('{') ELSE value END AS value FROM settings_real;
            CREATE TRIGGER settings_write INSTEAD OF INSERT ON settings BEGIN
              INSERT OR REPLACE INTO settings_real(key, value) VALUES (NEW.key, NEW.value);
            END;
            """)
        await expectEditsReadFails("a settings step fails")
        sql(path, "DROP VIEW settings; ALTER TABLE settings_real RENAME TO settings;")

        // 3. The edits row is there but does not decode, the way a damaged
        //    database would leave it (#654). That is a failed read too.
        let goodRaw = rawBefore!
        func setRawEdits(_ raw: String) {
            sql(path, "UPDATE settings SET value='\(raw)' WHERE key='\(editsKey)';")
        }
        setRawEdits("{\"added\":[\"hand.example\"")
        rawBefore = rawEdits()
        await expectEditsReadFails("the stored edits do not decode", resetRefused: false)
        setRawEdits("not json")
        rawBefore = rawEdits()
        await expectEditsReadFails("the stored edits are not JSON at all", resetRefused: false)
        // A NUL in front of the saved edits must not cut the value down to
        // something that reads as empty.
        sql(path, "UPDATE settings SET value=char(0) || '\(goodRaw)' WHERE key='\(editsKey)';")
        rawBefore = rawEdits()
        await expectEditsReadFails("the stored edits start with a NUL", resetRefused: false)
        // An empty row is what resetting the edits writes: that is no edits.
        setRawEdits("")
        check((try? store.blocklistEdits(id: alpha.id)) == BlocklistEdits(),
              "an empty edits row still reads as no edits")
        setRawEdits(goodRaw)
        rawBefore = rawEdits()
        check(try store.blocklistEdits(id: alpha.id) == editsBefore, "the edits read again once the row decodes")

        // 2b. The edits read works while the download is saved, and fails
        //     only afterwards, when the published set is built: a trigger on
        //     the saved download flips the edits rows to an error. The set
        //     must come from the saved copy, which has the edits applied.
        sql(path, """
            CREATE TABLE break_edits(x);
            ALTER TABLE settings RENAME TO settings_real;
            CREATE VIEW settings AS SELECT key,
              CASE WHEN key LIKE 'blocklist_edits_%' AND EXISTS (SELECT 1 FROM break_edits) THEN json('{')
                   ELSE value END AS value FROM settings_real;
            CREATE TRIGGER settings_write INSTEAD OF INSERT ON settings BEGIN
              INSERT OR REPLACE INTO settings_real(key, value) VALUES (NEW.key, NEW.value);
            END;
            CREATE TRIGGER break_after_save AFTER UPDATE OF last_updated ON blocklists
              WHEN NEW.name = 'Alpha' BEGIN INSERT INTO break_edits VALUES (1); END;
            """)
        answers.set("Alpha", ["a.example", "gone.example", "late.example"])
        published = []
        let late = await manager.refresh()
        check(value(path, "SELECT count(*) FROM break_edits;") != "0",
              "late read fails: the edits read failed only after the download was saved")
        check(late.isComplete, "late read fails: the download itself was saved, so the refresh is complete")
        check(names(store, alpha.id) == ["a.example", "late.example", "hand.example", "hand2.example"],
              "late read fails: the saved copy has the new download with the edits applied")
        check(published.isSuperset(of: ["a.example", "late.example", "hand.example", "hand2.example"]),
              "late read fails: the names added by hand keep blocking")
        check(!published.contains("gone.example"), "late read fails: the name removed by hand stays unblocked")
        sql(path, """
            DROP TRIGGER break_after_save; DROP VIEW settings; DROP TABLE break_edits;
            ALTER TABLE settings_real RENAME TO settings;
            """)
        answers.set("Alpha", ["a.example", "gone.example", "fresh.example"])

        // 4. Back to normal: nothing was lost, and edits and refreshes work.
        check(try store.blocklistEdits(id: alpha.id) == editsBefore, "once readable the hand edits are all still there")
        try store.addBlocklistEntries(id: alpha.id, domains: ["new.example"])
        let after = try store.blocklistEdits(id: alpha.id)
        check(after.added == ["hand.example", "hand2.example", "new.example"] && after.removed == ["gone.example"],
              "the next edit is added to the earlier ones")
        let result = await manager.refresh()
        check(result.isComplete, "the next refresh is complete")
        check(published == ["a.example", "fresh.example", "hand.example", "hand2.example", "new.example"],
              "the next refresh applies every hand edit to the new download")

        // 5. Reset is the way out of damaged edits (#659). A list with a
        //    download and hand edits gets a row that does not decode.
        let beta = try store.addCustomBlocklist(name: "Beta", url: "https://example.com/beta.txt",
                                                profileName: Profile.defaultName)
        answers.set("Beta", ["b.example", "b-gone.example", "shared.example"])
        _ = await manager.refresh()
        try store.addBlocklistEntries(id: beta.id, domains: ["b-hand.example", "shared.example"])
        try store.removeBlocklistEntries(id: beta.id, domains: ["b-gone.example"])
        let betaKey = "blocklist_edits_\(beta.id.uuidString)"
        sql(path, "UPDATE settings SET value='{\"added\":[' WHERE key='\(betaKey)';")
        check(isReadFailure { _ = try store.addBlocklistEntries(id: beta.id, domains: ["x.example"]) },
              "damaged reset: the list is stuck before the reset")
        let betaBefore = store.blocklist(id: beta.id)
        do {
            try store.clearBlocklistEdits(id: beta.id)
            check(true, "damaged reset: resetting a list whose edits are damaged works")
        } catch {
            check(false, "damaged reset: resetting a list whose edits are damaged works, got \(error)")
        }
        check((try? store.blocklistEdits(id: beta.id)) == BlocklistEdits(), "damaged reset: the edits read as none afterwards")
        check(value(path, "SELECT value FROM settings WHERE key='\(betaKey)';") == "",
              "damaged reset: the damaged row is gone")
        check(names(store, beta.id).isEmpty && store.blocklist(id: beta.id)?.entryCount == 0,
              "damaged reset: no saved name is left that could have been added by hand")
        check(store.blocklist(id: beta.id)?.lastUpdated == betaBefore?.lastUpdated,
              "damaged reset: the list does not look freshly downloaded")
        check(names(store, alpha.id) == ["a.example", "fresh.example", "hand.example", "hand2.example", "new.example"],
              "damaged reset: another list keeps its saved names")

        // The next refresh fails for Beta: nothing added by hand blocks.
        answers.set("Beta", nil)
        let failedRound = await manager.refresh()
        check(failedRound.failedLists.contains("Beta"), "damaged reset: a failed download is reported")
        check(published.isDisjoint(with: ["b-hand.example", "b.example"]),
              "damaged reset: after a failed download no name of the list blocks, the one added by hand included")
        check(published.isSuperset(of: ["hand.example", "new.example", "a.example"]),
              "damaged reset: another list keeps blocking")

        // The next good refresh rebuilds the list from its source alone.
        answers.set("Beta", ["b.example", "b-gone.example", "shared.example"])
        let rebuilt = await manager.refresh()
        check(rebuilt.isComplete, "damaged reset: the next refresh is complete")
        check(names(store, beta.id) == ["b.example", "b-gone.example", "shared.example"],
              "damaged reset: the list is rebuilt from its source, no hand edits")
        check(published.isSuperset(of: ["b.example", "b-gone.example", "shared.example"]) && !published.contains("b-hand.example"),
              "damaged reset: the source's names block again and the name added by hand does not")
        try store.addBlocklistEntries(id: beta.id, domains: ["b-new.example"])
        check(try store.blocklistEdits(id: beta.id) == BlocklistEdits(added: ["b-new.example"]),
              "damaged reset: the list takes hand edits again")

        // A list with no source is only names the user typed (#765): a reset
        // of damaged edits rebuilds the edits from its saved names, so the
        // list keeps every name and blocks exactly what it did.
        let typed = try store.addLocalBlocklist(name: "Typed", domains: ["t1.example", "t2.example", "t3.example"],
                                                profileName: Profile.defaultName)
        try store.removeBlocklistEntries(id: typed.id, domains: ["t2.example"])
        try store.addBlocklistEntries(id: typed.id, domains: ["t4.example"])
        _ = await manager.refresh()
        let typedNames: Set<String> = ["t1.example", "t3.example", "t4.example"]
        check(names(store, typed.id) == typedNames && published.isSuperset(of: typedNames),
              "typed reset: the typed list blocks its names before the edits are damaged")
        let typedKey = "blocklist_edits_\(typed.id.uuidString)"
        sql(path, "UPDATE settings SET value='broken' WHERE key='\(typedKey)';")
        check(isReadFailure { _ = try store.addBlocklistEntries(id: typed.id, domains: ["x.example"]) },
              "typed reset: the list is stuck before the reset")
        func readFailureReason(_ id: UUID) -> String? {
            do { _ = try store.blocklistEdits(id: id); return nil }
            catch RuleStore.StoreError.blocklistEditsReadFailed(let reason) { return reason }
            catch { return nil }
        }
        check(readFailureReason(typed.id)?.contains("keeps the names you typed") == true,
              "typed reset: the message says the reset keeps the typed names")
        sql(path, "UPDATE settings SET value='broken' WHERE key='\(betaKey)';")
        check(readFailureReason(beta.id)?.contains("starts the list over from its source") == true,
              "typed reset: a list with a source is told it starts over from its source")
        sql(path, "UPDATE settings SET value='' WHERE key='\(betaKey)';")
        let typedBefore = store.blocklist(id: typed.id)

        // A saved-names read that fails refuses the reset and changes nothing.
        sql(path, "ALTER TABLE blocklist_entries RENAME TO blocklist_entries_away;")
        check((try? store.clearBlocklistEdits(id: typed.id)) == nil,
              "typed reset: a reset whose saved names cannot be read is refused")
        sql(path, "ALTER TABLE blocklist_entries_away RENAME TO blocklist_entries;")
        check(value(path, "SELECT value FROM settings WHERE key='\(typedKey)';") == "broken",
              "typed reset: a refused reset leaves the damaged row as it was")

        do {
            try store.clearBlocklistEdits(id: typed.id)
            check(true, "typed reset: a typed list with damaged edits can be reset")
        } catch {
            check(false, "typed reset: a typed list with damaged edits can be reset, got \(error)")
        }
        let rebuiltEdits = try? store.blocklistEdits(id: typed.id)
        check(rebuiltEdits.map { Set($0.added) } == typedNames && rebuiltEdits?.added.count == typedNames.count
                && rebuiltEdits?.removed.isEmpty == true,
              "typed reset: the edits decode again and hold the saved names, got \(String(describing: rebuiltEdits))")
        check(names(store, typed.id) == typedNames && store.blocklist(id: typed.id)?.entryCount == typedNames.count,
              "typed reset: the saved names are kept")
        check(store.blocklist(id: typed.id)?.lastUpdated == typedBefore?.lastUpdated,
              "typed reset: the list does not look freshly updated")
        let typedRound = await manager.refresh()
        check(!typedRound.failedLists.contains("Typed") && !typedRound.unsavedLists.contains("Typed"),
              "typed reset: the next refresh handles the list cleanly")
        check(names(store, typed.id) == typedNames && published.isSuperset(of: typedNames)
                && !published.contains("t2.example"),
              "typed reset: after the next refresh the list still blocks the names typed for it, and only those")
        try store.addBlocklistEntries(id: typed.id, domains: ["t5.example"])
        try store.removeBlocklistEntries(id: typed.id, domains: ["t1.example"])
        check(names(store, typed.id) == ["t3.example", "t4.example", "t5.example"],
              "typed reset: the list takes hand edits again")

        // A typed list whose damaged row and saved names are both empty ends
        // up empty, with edits that decode.
        let empty = try store.addLocalBlocklist(name: "Emptied", domains: ["e.example"],
                                                profileName: Profile.defaultName)
        try store.removeBlocklistEntries(id: empty.id, domains: ["e.example"])
        sql(path, "UPDATE settings SET value='broken' WHERE key='blocklist_edits_\(empty.id.uuidString)';")
        check((try? store.clearBlocklistEdits(id: empty.id)) != nil
                && (try? store.blocklistEdits(id: empty.id)) == BlocklistEdits()
                && names(store, empty.id).isEmpty,
              "typed reset: a typed list with no saved names resets to empty edits that decode")

        if failures == 0 {
            print("blocklist edits read failure: PASS (all checks)")
        } else {
            print("blocklist edits read failure: \(failures) FAILURES")
            exit(1)
        }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run" "$TMP/edits.sqlite"
