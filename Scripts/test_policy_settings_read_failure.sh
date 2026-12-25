#!/usr/bin/env bash
# A failed settings or blocklist-selection read is an error, never a default
# (#522).
#
# The settings query answered nil when it could not be prepared or its step
# failed. The policy reads then saw generation 0 and Silent Allow, a snapshot
# went out at generation 0, and the next policy change wrote generation 1 over
# the real value. The blocklist-selection query answered an empty set, so a
# profile looked like it selected no lists and the global sync turned them off.
#
# This saves a real policy and list selection, then breaks one read at a time
# from a second connection, the way a damaged or changed table would:
#   - the settings query cannot be prepared (the table is gone)
#   - the settings query steps into an error on the generation row, while
#     writes still reach the real table through a trigger, so a write built on
#     the failed read would land
#   - the selection query cannot be prepared, and steps into an error
# Every policy read must throw, every change built on the read must roll back,
# and once the table is back nothing was lost or rewound.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-settings-read-failure.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        if ok {
            print("settings read failure: PASS: \(label)")
        } else {
            failures += 1
            print("settings read failure: FAIL: \(label)")
        }
    }

    static func isReadFailure(_ body: () throws -> Void) -> Bool {
        do {
            try body()
            return false
        } catch RuleStore.StoreError.policyReadFailed {
            return true
        } catch {
            print("settings read failure: unexpected error \(error)")
            return false
        }
    }

    /// A second connection, like any other writer of the same file.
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
        return String(cString: c)
    }

    static func main() throws {
        let path = CommandLine.arguments[1]
        var store: RuleStore! = try RuleStore(path: path)
        _ = store.beginPolicySession()

        let rule = Rule(remoteHost: "tracker.example", direction: .outgoing, action: .deny,
                        scope: .domain, priority: 60, profile: Profile.defaultName)
        for _ in 0..<5 {
            _ = try store.mutatePolicy { draft in
                draft.mode = .silentDeny
                draft.rules = [rule]
            }
        }
        _ = try store.createProfile(name: "Work")
        _ = try store.createProfile(name: "Travel")
        let listA = try store.addLocalBlocklist(name: "Ads", domains: ["ads.example"], profileName: Profile.defaultName)
        let listB = try store.addLocalBlocklist(name: "Trackers", domains: ["t.example"], profileName: Profile.defaultName)
        try store.setProfileBlocklists(profileName: "Work", blocklistIDs: [listB.id])
        let healthy = try store.activePolicyState()
        // Read from a second connection, so a store answer that falls back to
        // "default" on a failed read cannot pass these checks by itself.
        func storedActiveProfile() -> String? {
            value(path, "SELECT name FROM profiles WHERE is_active=1 ORDER BY name LIMIT 1;")
        }
        let activeBefore = storedActiveProfile()
        let selectedBefore = try store.selectedBlocklistIDs(profileName: Profile.defaultName)
        let enabledBefore = Set(store.allBlocklists().filter(\.enabled).map(\.id))
        check(healthy.generation >= 5, "the saved generation is past zero before anything breaks")
        check(selectedBefore.isSuperset(of: [listA.id, listB.id]) && enabledBefore == selectedBefore,
              "the default profile selects both new lists and its lists are on")

        func storedGeneration() -> String? {
            ["settings_real", "settings_away", "settings"].lazy.compactMap {
                value(path, "SELECT value FROM \($0) WHERE key='policy_generation';")
            }.first
        }

        func expectSettingsReadsFail(_ how: String) {
            check(isReadFailure { _ = try store.activePolicyState() },
                  "\(how): the enforced policy read throws instead of publishing generation 0")
            check(isReadFailure { _ = try store.policyState() },
                  "\(how): the raw policy read throws instead of answering Silent Allow")
            check(isReadFailure { _ = try store.mutateActivePolicy { draft in draft.mode = .alert } },
                  "\(how): a policy change refuses to start from the failed read")
            check(isReadFailure { _ = try store.setActiveProfile(name: "Work") },
                  "\(how): a profile switch that cannot read the generation is refused")
            _ = store.beginPolicySession()
            check(storedGeneration() == String(healthy.generation),
                  "\(how): the stored generation was not rewritten")
        }

        // 1. The settings query cannot be prepared.
        sql(path, "ALTER TABLE settings RENAME TO settings_away;")
        expectSettingsReadsFail("settings prepare fails")
        sql(path, "ALTER TABLE settings_away RENAME TO settings;")

        // 2. The settings query steps into an error on the generation row,
        //    while writes still go through to the real table.
        sql(path, """
            ALTER TABLE settings RENAME TO settings_real;
            CREATE VIEW settings AS SELECT key,
              CASE WHEN key IN ('policy_generation', 'policy_epoch') THEN json('{') ELSE value END AS value FROM settings_real;
            CREATE TRIGGER settings_write INSTEAD OF INSERT ON settings BEGIN
              INSERT OR REPLACE INTO settings_real(key, value) VALUES (NEW.key, NEW.value);
            END;
            """)
        let epochBefore = value(path, "SELECT value FROM settings_real WHERE key='policy_epoch';")
        expectSettingsReadsFail("a settings step fails")
        check(epochBefore != nil && value(path, "SELECT value FROM settings_real WHERE key='policy_epoch';") == epochBefore,
              "a settings step fails: a session that cannot read the epoch does not write over it")
        check(storedActiveProfile() == activeBefore, "the refused switch left the active profile as it was")
        sql(path, "DROP VIEW settings; ALTER TABLE settings_real RENAME TO settings;")

        // 2b. Only the epoch row fails to read. The generation and everything
        //     else read fine, so nothing but the epoch can refuse publication.
        let storedEpoch = UInt64(value(path, "SELECT value FROM settings WHERE key='policy_epoch';") ?? "") ?? 0
        sql(path, """
            ALTER TABLE settings RENAME TO settings_real;
            CREATE VIEW settings AS SELECT key,
              CASE WHEN key = 'policy_epoch' THEN json('{') ELSE value END AS value FROM settings_real;
            CREATE TRIGGER settings_write INSTEAD OF INSERT ON settings BEGIN
              INSERT OR REPLACE INTO settings_real(key, value) VALUES (NEW.key, NEW.value);
            END;
            """)
        let epochOnly = store.beginPolicySession()
        check(!epochOnly.persisted, "epoch unreadable: the session reports it could not persist")
        check(isReadFailure { _ = try store.activePolicyState() },
              "epoch unreadable: the enforced policy is not handed out under a guessed epoch")
        check(isReadFailure { _ = try store.policyState() },
              "epoch unreadable: the raw policy is not handed out under a guessed epoch")
        check(value(path, "SELECT value FROM settings_real WHERE key='policy_epoch';") == String(storedEpoch),
              "epoch unreadable: the stored epoch was not written over")
        sql(path, "DROP VIEW settings; ALTER TABLE settings_real RENAME TO settings;")
        let afterEpoch = try store.activePolicyState()
        check(afterEpoch.epoch > storedEpoch,
              "epoch readable again: the policy goes out under an epoch past the stored one")
        check(value(path, "SELECT value FROM settings WHERE key='policy_epoch';") == String(afterEpoch.epoch),
              "epoch readable again: the new epoch is saved")
        check(afterEpoch.generation == healthy.generation, "epoch readable again: the generation is unchanged")

        // 3. The blocklist-selection query cannot be prepared.
        func expectSelectionReadsFail(_ how: String) {
            check(isReadFailure { _ = try store.selectedBlocklistIDs(profileName: Profile.defaultName) },
                  "\(how): the selection read throws instead of answering no lists")
            check(isReadFailure { _ = try store.activeProfilePolicy() },
                  "\(how): the active profile's policy read throws")
            check(isReadFailure { _ = try store.profiles() },
                  "\(how): the profile list sent to the app throws instead of showing no lists")
            check(isReadFailure { _ = try store.allBlocklists(forProfile: Profile.defaultName) },
                  "\(how): the per-profile list read throws")
            check(isReadFailure { _ = try store.setActiveProfile(name: "Work") },
                  "\(how): a profile switch whose selection cannot be read is refused")
            check(storedActiveProfile() == activeBefore,
                  "\(how): the refused switch left the active profile as it was")
            check(Set(store.allBlocklists().filter(\.enabled).map(\.id)) == enabledBefore,
                  "\(how): no list was turned off")
        }
        sql(path, "ALTER TABLE profile_blocklists RENAME TO profile_blocklists_away;")
        expectSelectionReadsFail("selection prepare fails")
        sql(path, "ALTER TABLE profile_blocklists_away RENAME TO profile_blocklists;")

        // 4. The selection query steps into an error on the rows of the active
        //    profile and of Work. Writes reach the real table through a
        //    trigger, so a change to Travel's selection is saved unless the
        //    failed sync after it rolls it back.
        sql(path, """
            ALTER TABLE profile_blocklists RENAME TO profile_blocklists_real;
            CREATE VIEW profile_blocklists AS SELECT profile_name,
              CASE WHEN profile_name IN ('\(Profile.defaultName)', 'Work') THEN json('{') ELSE blocklist_id END AS blocklist_id
              FROM profile_blocklists_real;
            CREATE TRIGGER profile_blocklists_add INSTEAD OF INSERT ON profile_blocklists BEGIN
              INSERT OR IGNORE INTO profile_blocklists_real(profile_name, blocklist_id) VALUES (NEW.profile_name, NEW.blocklist_id);
            END;
            CREATE TRIGGER profile_blocklists_remove INSTEAD OF DELETE ON profile_blocklists BEGIN
              DELETE FROM profile_blocklists_real WHERE profile_name = OLD.profile_name;
            END;
            """)
        expectSelectionReadsFail("a selection step fails")
        check(isReadFailure { try store.setBlocklistEnabled(id: listA.id, profileName: "Travel", enabled: true) },
              "a selection step fails: turning a list on is refused when the sync cannot read the selection")
        check(isReadFailure { try store.setProfileBlocklists(profileName: "Travel", blocklistIDs: [listB.id]) },
              "a selection step fails: replacing a selection is refused when the sync cannot read it")
        check(isReadFailure { _ = try store.addCustomBlocklist(name: "Extra", url: "https://lists.example/extra.txt",
                                                               profileName: "Travel") },
              "a selection step fails: adding a list for Travel is refused when the sync cannot read the selection")
        check(value(path, "SELECT count(*) FROM blocklists WHERE name='Extra';") == "0",
              "a selection step fails: the refused list was not left behind")
        check(value(path, "SELECT count(*) FROM profile_blocklists_real WHERE profile_name='Travel';") == "0",
              "a selection step fails: the refused changes were rolled back")
        sql(path, "DROP VIEW profile_blocklists; ALTER TABLE profile_blocklists_real RENAME TO profile_blocklists;")

        // 5. Back to normal: nothing was lost, rewound or turned off.
        let restored = try store.activePolicyState()
        check(restored.generation == healthy.generation && restored.mode == healthy.mode,
              "once the tables are readable the generation and mode are unchanged")
        check(try store.selectedBlocklistIDs(profileName: Profile.defaultName) == selectedBefore,
              "the default profile still selects both lists")
        check(Set(store.allBlocklists().filter(\.enabled).map(\.id)) == enabledBefore,
              "both lists are still on")
        let next = try store.mutateActivePolicy { draft in draft.mode = .alert }
        check(next.generation == healthy.generation + 1,
              "the next change advances from the real generation, not from zero")
        try store.setActiveProfile(name: "Work")
        check(store.activeProfileName() == "Work" && Set(store.allBlocklists().filter(\.enabled).map(\.id)) == [listB.id],
              "a working switch still syncs the lists of the new profile")

        // 6. With Work active, a failed selection read must not make the store
        //    answer "default" as the active name: that name is the undo target
        //    of the next switch and the profile a list toggle is saved to.
        sql(path, "ALTER TABLE profile_blocklists RENAME TO profile_blocklists_away;")
        check(store.activeProfileName() == "Work",
              "selection unreadable: the active name is still Work, not default")
        sql(path, "ALTER TABLE profile_blocklists_away RENAME TO profile_blocklists;")

        // 7. Reopening while a one-time migration's marker can't be read. Run
        //    again, the rules migration would move the default profile's rules
        //    into Always, and the seeding would give the default profile back
        //    the lists it no longer selects. Opening must fail instead.
        try store.setProfileBlocklists(profileName: Profile.defaultName, blocklistIDs: [])
        RuleStore.closeForTesting(&store)
        let defaultRules = value(path, "SELECT count(*) FROM rules WHERE profile='\(Profile.defaultName)';")
        check((Int(defaultRules ?? "") ?? 0) > 0, "the default profile has rules of its own before reopening")
        for marker in ["profiles_rules_migrated", "profiles_blocklists_seeded"] {
            sql(path, """
                ALTER TABLE settings RENAME TO settings_real;
                CREATE VIEW settings AS SELECT key,
                  CASE WHEN key = '\(marker)' THEN json('{') ELSE value END AS value FROM settings_real;
                CREATE TRIGGER settings_write INSTEAD OF INSERT ON settings BEGIN
                  INSERT OR REPLACE INTO settings_real(key, value) VALUES (NEW.key, NEW.value);
                END;
                """)
            var opened = true
            do { _ = try RuleStore(path: path) } catch { opened = false }
            check(!opened, "\(marker) unreadable: the store refuses to open instead of migrating again")
            sql(path, "DROP VIEW settings; ALTER TABLE settings_real RENAME TO settings;")
            check(value(path, "SELECT count(*) FROM rules WHERE profile='\(Profile.defaultName)';") == defaultRules,
                  "\(marker) unreadable: the default profile's rules were not moved into Always")
            check(value(path, "SELECT count(*) FROM profile_blocklists WHERE profile_name='\(Profile.defaultName)';") == "0",
                  "\(marker) unreadable: the default profile was not given its lists back")
        }
        let reopened = try RuleStore(path: path)
        check(try reopened.selectedBlocklistIDs(profileName: Profile.defaultName).isEmpty,
              "once the markers read again the store opens and keeps the default profile's choice")

        if failures == 0 {
            print("settings read failure: PASS (all checks)")
        } else {
            print("settings read failure: \(failures) FAILURES")
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run" "$TMP/settings.sqlite"
