#!/usr/bin/env bash
# A failed profiles query is an error, never "no such profile" (#673).
#
# The profile lookups answered nil when the query could not be prepared or its
# step failed, the full list stopped at the first failed step and returned what
# it had read, and the active name fell back to "default". With no profile
# marked active, the enforced policy then went out as the Always layer alone,
# edits answered "profile not found", a partial list let a delete think it was
# not removing the last profile, and a switch remembered "default" as the
# profile Undo goes back to.
#
# This breaks the profiles query from a second connection, the way a damaged
# or changed table would:
#   - the query cannot be prepared (the table is gone)
#   - the query steps into an error on one row, while writes still reach the
#     real table through triggers, so a change built on the failed read lands
# Every read must throw `policyReadFailed`, every change built on it must be
# refused or rolled back, and once the table is back nothing was lost.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-profile-lookup-failure.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

final class FixedGatewayProvider: GatewayMACProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?
    init(_ value: String?) { self.value = value }
    func currentGatewayMAC() -> String? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        if ok {
            print("profile lookup failure: PASS: \(label)")
        } else {
            failures += 1
            print("profile lookup failure: FAIL: \(label)")
        }
    }

    static func isReadFailure(_ body: () throws -> Void) -> Bool {
        do {
            try body()
            return false
        } catch RuleStore.StoreError.policyReadFailed {
            return true
        } catch {
            print("profile lookup failure: unexpected error \(error)")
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

    static func values(_ path: String, _ query: String) -> [String] {
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else { fatalError("open failed") }
        defer { sqlite3_close(db) }
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_prepare_v2(db, query, -1, &stmt, nil) == SQLITE_OK else { fatalError("query failed: \(query)") }
        var out: [String] = []
        while sqlite3_step(stmt) == SQLITE_ROW, let c = sqlite3_column_text(stmt, 0) {
            out.append(String(cString: c))
        }
        return out
    }

    /// Replaces `profiles` with a view whose `icon` column fails to read on
    /// the rows `failing` selects. Writes go to the real table.
    static func breakProfileRows(_ path: String, where failing: String) {
        sql(path, """
            ALTER TABLE profiles RENAME TO profiles_real;
            CREATE VIEW profiles AS SELECT id, name, mode,
              CASE WHEN \(failing) THEN json('{') ELSE icon END AS icon, is_active FROM profiles_real;
            CREATE TRIGGER profiles_add INSTEAD OF INSERT ON profiles BEGIN
              INSERT INTO profiles_real(id, name, mode, icon, is_active)
              VALUES (NEW.id, NEW.name, NEW.mode, NEW.icon, NEW.is_active);
            END;
            CREATE TRIGGER profiles_change INSTEAD OF UPDATE ON profiles BEGIN
              UPDATE profiles_real SET name = NEW.name, mode = NEW.mode, icon = NEW.icon,
                is_active = NEW.is_active WHERE id = OLD.id;
            END;
            CREATE TRIGGER profiles_remove INSTEAD OF DELETE ON profiles BEGIN
              DELETE FROM profiles_real WHERE id = OLD.id;
            END;
            """)
    }

    static func restoreProfiles(_ path: String) {
        sql(path, "DROP VIEW profiles; ALTER TABLE profiles_real RENAME TO profiles;")
    }

    static func main() throws {
        let path = CommandLine.arguments[1]
        let store = try RuleStore(path: path)
        _ = store.beginPolicySession()

        let work = try store.createProfile(name: "Work")
        _ = try store.createProfile(name: "Travel")
        let workRule = Rule(remoteHost: "work.example", direction: .outgoing, action: .deny,
                            scope: .domain, priority: 60, profile: "Work")
        let defaultRule = Rule(remoteHost: "home.example", direction: .outgoing, action: .deny,
                               scope: .domain, priority: 60, profile: Profile.defaultName)
        _ = try store.mutatePolicy { draft in draft.rules += [workRule, defaultRule] }
        let healthy = try store.activePolicyState()
        let healthyHosts = Set(healthy.rules.map(\.remoteHost))
        check(healthyHosts.contains("home.example"), "the enforced policy carries the default profile's rule")

        func profileNames() -> [String] {
            let table = values(path, "SELECT name FROM sqlite_master WHERE name='profiles_real';").isEmpty
                ? (values(path, "SELECT name FROM sqlite_master WHERE name='profiles_away';").isEmpty ? "profiles" : "profiles_away")
                : "profiles_real"
            return values(path, "SELECT name FROM \(table) ORDER BY name;")
        }
        let namesBefore = profileNames()

        // 1. The profiles query cannot be prepared.
        sql(path, "ALTER TABLE profiles RENAME TO profiles_away;")
        check(isReadFailure { _ = try store.profilePolicy(named: "Work") },
              "prepare fails: a profile's policy read throws instead of answering \"profile not found\"")
        check(isReadFailure { _ = try store.layeredRules(profileName: "Work") },
              "prepare fails: a profile's layered rules throw instead of \"profile not found\"")
        check(isReadFailure { _ = try store.updateProfile(work) },
              "prepare fails: an edit looked up by id throws instead of \"profile not found\"")
        check(isReadFailure { _ = try store.deleteProfile(name: "Travel") },
              "prepare fails: a delete throws instead of \"profile not found\"")
        check(isReadFailure { _ = try store.createProfile(name: "Lab") },
              "prepare fails: a create cannot take the failed lookup for a free name")
        check(isReadFailure { _ = try store.profiles() },
              "prepare fails: the profile list throws")
        check(isReadFailure { _ = try store.readActiveProfileName() },
              "prepare fails: the active name throws instead of answering default")
        do {
            _ = try store.readActiveProfileName()
        } catch {
            check(error.localizedDescription.hasPrefix("The saved rules could not be read"),
                  "prepare fails: the error reads as \"The saved rules could not be read\", not an enum case")
        }
        check(isReadFailure { _ = try store.activePolicyState() },
              "prepare fails: the enforced policy read throws")
        sql(path, "ALTER TABLE profiles_away RENAME TO profiles;")
        check(profileNames() == namesBefore, "prepare fails: no profile was added or removed")

        // 2. No profile is marked active, so the policy falls back to the
        //    default profile by name, and that lookup steps into an error.
        //    Answered nil, the policy went out as the Always layer alone.
        sql(path, "UPDATE profiles SET is_active=0;")
        breakProfileRows(path, where: "name = '\(Profile.defaultName)'")
        check(isReadFailure { _ = try store.activePolicyState() },
              "default lookup fails: the enforced policy throws instead of publishing the Always layer alone")
        check(isReadFailure { _ = try store.activeProfilePolicy() },
              "default lookup fails: the active profile's policy throws")
        check(isReadFailure { _ = try store.profilePolicy(named: Profile.defaultName) },
              "default lookup fails: the default profile's policy throws instead of \"profile not found\"")
        restoreProfiles(path)
        let fallback = try store.activePolicyState()
        check(Set(fallback.rules.map(\.remoteHost)).contains("home.example"),
              "default readable again: the policy carries the default profile's rules")
        sql(path, "UPDATE profiles SET is_active=1 WHERE name='\(Profile.defaultName)';")

        // 3. The step fails on Work's row only. The list reads Travel first
        //    (ORDER BY name), then fails: a partial list is not the list.
        breakProfileRows(path, where: "name = 'Work'")
        check(isReadFailure { _ = try store.profiles() },
              "a step fails part way: the profile list throws instead of a partial list")
        check(isReadFailure { _ = try store.deleteProfile(name: "Travel") },
              "a step fails part way: a delete that counts profiles is refused")
        check(isReadFailure { _ = try store.updateProfile(work) },
              "a step fails on the edited row: the edit throws instead of \"profile not found\"")
        check(isReadFailure { _ = try store.setActiveProfile(name: "Work") },
              "a step fails on the target row: a switch throws instead of \"profile not found\"")
        check(isReadFailure { _ = try store.profilePolicy(named: "Work") },
              "a step fails on the target row: its policy read throws")
        check(isReadFailure { _ = try store.createProfile(name: "work") },
              "a step fails on a matching row: a create cannot take it for a free name")
        check(values(path, "SELECT name FROM profiles_real WHERE is_active=1;") == [Profile.defaultName],
              "a step fails: the refused switch left the default profile active")
        restoreProfiles(path)
        check(profileNames() == namesBefore, "a step fails: no profile was added or removed")

        // 4. The active name. With Work active, a failed read of its row must
        //    not answer "default": a switch remembered that as its undo target.
        try store.setActiveProfile(name: "Work")
        let coordinator = ProfileCoordinator(store: store,
                                             watcher: GatewayMACWatcher(provider: FixedGatewayProvider(nil)))
        sql(path, """
            ALTER TABLE profiles RENAME TO profiles_real;
            CREATE VIEW profiles AS SELECT id,
              CASE WHEN is_active = 1 THEN json('{') ELSE name END AS name, mode, icon, is_active FROM profiles_real;
            CREATE TRIGGER profiles_change INSTEAD OF UPDATE ON profiles BEGIN
              UPDATE profiles_real SET name = NEW.name, mode = NEW.mode, icon = NEW.icon,
                is_active = NEW.is_active WHERE id = OLD.id;
            END;
            """)
        check(isReadFailure { _ = try store.readActiveProfileName() },
              "active name fails: the read throws instead of answering default")
        check(isReadFailure { _ = try coordinator.activate(profileName: "Travel") },
              "active name fails: a switch is refused instead of remembering default for Undo")
        check(!coordinator.canUndo, "active name fails: no undo target was recorded")
        restoreProfiles(path)
        check(values(path, "SELECT name FROM profiles WHERE is_active=1;") == ["Work"],
              "active name fails: Work is still the active profile")

        // 5. Back to normal: everything works and nothing was lost.
        check(try store.readActiveProfileName() == "Work", "readable again: the active name is Work")
        check(try store.profiles().map(\.name).sorted() == namesBefore.sorted(), "readable again: every profile is listed")
        let switched = try coordinator.activate(profileName: "Travel")
        check(switched.notice.activeProfile == "Travel" && coordinator.canUndo,
              "readable again: a switch works and can be undone")
        _ = try coordinator.undoLastSwitch()
        check(try store.readActiveProfileName() == "Work", "readable again: Undo goes back to Work, not default")

        if failures == 0 {
            print("profile lookup failure: PASS (all checks)")
        } else {
            print("profile lookup failure: \(failures) FAILURES")
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run" "$TMP/profiles.sqlite"
