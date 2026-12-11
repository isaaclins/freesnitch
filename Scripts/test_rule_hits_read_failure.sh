#!/usr/bin/env bash
# A failed usage-counters read makes a rule save fail, never lose counted hits (#521).
#
# A rule save keeps the hit counts and last-used times the helper stored after
# the caller took its copy of the rules (#434). It read those stored counters
# with a query that answered "no counters" when it could not be prepared and
# stopped quietly when a step failed. The save then wrote the caller's older
# counters, so every match counted in the meantime was lost without an error.
#
# This records real hits in a real database, then saves rules from an older
# copy while the counters read fails in two ways:
#   - the counters query cannot be prepared
#   - the counters query returns one row, then a step fails
# Each save must throw, roll back (the edit, the hits and the generation stay
# as they were), and once the read works again the same save goes through with
# the counted hits kept.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-rule-hits-read-failure.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct Verify {
    static var failures = 0

    static func check(_ ok: Bool, _ label: String) {
        if ok {
            print("rule hits read failure: PASS: \(label)")
        } else {
            failures += 1
            print("rule hits read failure: FAIL: \(label)")
        }
    }

    static func main() throws {
        let store = try RuleStore(path: CommandLine.arguments[1])
        let deny = Rule(remoteHost: "*.doubleclick.net", direction: .outgoing, action: .deny,
                        scope: .domain, priority: 60, profile: Profile.defaultName)
        let allow = Rule(remoteHost: "example.com", direction: .outgoing, action: .allow,
                         scope: .domain, priority: 50, profile: Profile.defaultName)
        _ = try store.mutatePolicy { draft in draft.rules = [deny, allow] }

        // The app takes its copy, then the helper counts matches.
        let staleCopy = try store.allRules()
        let matchedAt = Date().addingTimeInterval(-30)
        try store.recordRuleHits([RuleHit(ruleID: deny.id, count: 7, lastMatchedAt: matchedAt),
                                  RuleHit(ruleID: allow.id, count: 2, lastMatchedAt: matchedAt)])
        let before = try store.policyState()

        func saveEditedStaleCopy() throws {
            _ = try store.mutatePolicy { draft in
                draft.rules = staleCopy.map { rule in
                    var edited = rule
                    edited.notes = "Edited"
                    return edited
                }
            }
        }

        func expectRefused(_ how: String, query: String) throws {
            store.usageCountersQueryForTesting = query
            defer { store.usageCountersQueryForTesting = nil }
            var refused = false
            do { try saveEditedStaleCopy() }
            catch RuleStore.StoreError.policyReadFailed { refused = true }
            catch { print("rule hits read failure: unexpected error \(error)") }
            check(refused, "\(how): the save throws instead of treating the read as no stored counters")
            store.usageCountersQueryForTesting = nil
            let after = try store.policyState()
            let storedDeny = after.rules.first { $0.id == deny.id }
            let storedAllow = after.rules.first { $0.id == allow.id }
            check(storedDeny?.hitCount == 7 && storedAllow?.hitCount == 2,
                  "\(how): the counted hits are still stored (the old code saved 0 over them)")
            check(storedDeny?.lastUsedAt != nil, "\(how): Last used is still stored")
            check(after.rules.allSatisfy { $0.notes == nil }, "\(how): the edit rolled back with the save")
            check(after.generation == before.generation, "\(how): the policy generation did not move")
        }

        // 1. The counters query cannot be prepared.
        try expectRefused("prepare fails", query: "SELECT id, hit_count, last_used_at FROM rules_gone;")

        // 2. The counters query returns the allow rule, then the next step fails.
        //    UNION ALL streams its arms in order (no sorter), so the first step
        //    answers a row and only the second one evaluates the bad value.
        let stepFails = """
        SELECT id, hit_count, last_used_at FROM rules WHERE id = '\(allow.id.uuidString)'
        UNION ALL
        SELECT id, json('{'), last_used_at FROM rules WHERE id = '\(deny.id.uuidString)';
        """
        var probe: OpaquePointer?
        var stmt: OpaquePointer?
        guard sqlite3_open(CommandLine.arguments[1], &probe) == SQLITE_OK,
              sqlite3_prepare_v2(probe, stepFails, -1, &stmt, nil) == SQLITE_OK else { fatalError("probe setup failed") }
        let firstStep = sqlite3_step(stmt)
        let firstID = firstStep == SQLITE_ROW ? String(cString: sqlite3_column_text(stmt, 0)) : ""
        let secondStep = sqlite3_step(stmt)
        sqlite3_finalize(stmt)
        sqlite3_close(probe)
        check(firstStep == SQLITE_ROW && firstID == allow.id.uuidString
              && secondStep != SQLITE_ROW && secondStep != SQLITE_DONE,
              "the replayed read returns one row, then its next step fails")
        try expectRefused("a step fails after one row", query: stepFails)

        // 3. With the read working, the same save goes through and keeps the hits.
        try saveEditedStaleCopy()
        let saved = try store.policyState()
        check(saved.rules.allSatisfy { $0.notes == "Edited" }, "once the read works the edit is saved")
        check(saved.rules.first { $0.id == deny.id }?.hitCount == 7
              && saved.rules.first { $0.id == allow.id }?.hitCount == 2,
              "the saved rules keep the hits counted after the app took its copy")

        if failures == 0 {
            print("rule hits read failure: PASS (all checks)")
        } else {
            print("rule hits read failure: \(failures) FAILURES")
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run" "$TMP/rules.sqlite"
