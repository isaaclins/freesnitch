#!/usr/bin/env bash
# Deterministic harness for moving bundled lists off dead addresses (#698).
#
# Compiled from the real shared sources against a real RuleStore. A list is
# seeded only when its name is missing, so databases from before a seed change
# keep the old address:
#
#   1. A fresh store ends up with live addresses for URLhaus and HaGeZi.
#   2. An earlier database still on the dead URLhaus hostfile and the dead
#      HaGeZi GitHub file is moved to the mirrors on the next open, keeps the
#      list's id, switch, names and hand edits, and loses the old failure.
#   3. A list the user pointed elsewhere, or added with an address that only
#      looks like the old one, is left alone.
#   4. The move runs once: a later open leaves an address as it finds it.
#   5. A bundled list deleted after the move comes back on the live address.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-blocklist-move.XXXXXX")"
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

    static let oldURLhaus = "https://urlhaus.abuse.ch/downloads/hostfile/"
    static let newURLhaus = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"
    static let oldHaGeZi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/light.txt"
    static let newHaGeZi = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/light.txt"

    static func expect(_ condition: Bool, _ message: String) {
        if condition { passed += 1 } else { failures.append(message) }
    }

    static func value(_ path: String, _ query: String) -> String? {
        var db: OpaquePointer?
        var stmt: OpaquePointer?
        defer { sqlite3_finalize(stmt); sqlite3_close(db) }
        guard sqlite3_open(path, &db) == SQLITE_OK,
              sqlite3_prepare_v2(db, query, -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW,
              let text = sqlite3_column_text(stmt, 0) else { return nil }
        return String(cString: text)
    }

    static func sql(_ path: String, _ statement: String) -> Bool {
        var db: OpaquePointer?
        defer { sqlite3_close(db) }
        return sqlite3_open(path, &db) == SQLITE_OK && sqlite3_exec(db, statement, nil, nil, nil) == SQLITE_OK
    }

    static func url(_ path: String, _ name: String) -> String? {
        value(path, "SELECT url FROM blocklists WHERE name='\(name)';")
    }

    static func main() {
        let dir = ProcessInfo.processInfo.environment["HARNESS_DIR"] ?? NSTemporaryDirectory()
        let path = (dir as NSString).appendingPathComponent("freesnitch-blmove-\(UUID().uuidString).sqlite")

        // 1. A fresh store.
        var fresh: RuleStore! = try? RuleStore(path: path)
        guard fresh != nil else {
            FileHandle.standardError.write(Data("blocklist move harness: FAIL: could not open a RuleStore\n".utf8))
            exit(1)
        }
        expect(url(path, "URLhaus") == newURLhaus, "a fresh store's URLhaus list is \(url(path, "URLhaus") ?? "missing")")
        expect(url(path, "HaGeZi Multi Light") == newHaGeZi,
               "a fresh store's HaGeZi list is \(url(path, "HaGeZi Multi Light") ?? "missing")")

        // 2 and 3. Make it look like a database from an earlier version.
        guard let urlhaus = fresh.allBlocklists().first(where: { $0.name == "URLhaus" }) else {
            failures.append("the bundled URLhaus list is missing"); finish()
        }
        let id = urlhaus.id.uuidString
        do {
            _ = try fresh.addBlocklistEntries(id: urlhaus.id, domains: ["by-hand.example"])
            _ = try fresh.addCustomBlocklist(name: "Mine, renamed URLhaus", url: oldURLhaus + "?mine=1",
                                             enabled: true, profileName: Profile.defaultName)
            _ = try fresh.addCustomBlocklist(name: "Elsewhere", url: "https://lists.example/hosts.txt",
                                             enabled: true, profileName: Profile.defaultName)
        } catch {
            failures.append("could not set up the user's lists: \(error)"); finish()
        }
        RuleStore.closeForTesting(&fresh)
        expect(sql(path, """
        UPDATE blocklists SET url='\(oldURLhaus)', last_error='HTTP 410', enabled=0 WHERE name='URLhaus';
        UPDATE blocklists SET url='\(oldHaGeZi)', last_error='HTTP 404' WHERE name='HaGeZi Multi Light';
        INSERT OR IGNORE INTO blocklist_entries(blocklist_id, domain) VALUES('\(id)', 'old-malware.example');
        DELETE FROM settings WHERE key='blocklist_dead_urls_moved';
        """), "could not plant an earlier version's database")
        let entriesBefore = value(path, "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id='\(id)';")

        var reopened: RuleStore! = try? RuleStore(path: path)
        guard reopened != nil else {
            failures.append("the store must open an earlier version's database"); finish()
        }
        expect(url(path, "URLhaus") == newURLhaus, "URLhaus stayed on \(url(path, "URLhaus") ?? "nothing")")
        expect(url(path, "HaGeZi Multi Light") == newHaGeZi,
               "HaGeZi stayed on \(url(path, "HaGeZi Multi Light") ?? "nothing")")
        expect(value(path, "SELECT id FROM blocklists WHERE name='URLhaus';") == id, "the URLhaus list changed its id")
        expect(value(path, "SELECT enabled FROM blocklists WHERE name='URLhaus';") == "0",
               "moving the address switched the URLhaus list back on")
        expect(value(path, "SELECT last_error FROM blocklists WHERE name='URLhaus';") == nil,
               "URLhaus still shows the dead address's failure")
        expect(value(path, "SELECT last_error FROM blocklists WHERE name='HaGeZi Multi Light';") == nil,
               "HaGeZi still shows the dead address's failure")
        expect(value(path, "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id='\(id)';") == entriesBefore,
               "moving the address dropped the list's names before a new download")
        expect((try? reopened.blocklistEdits(id: urlhaus.id))?.added.contains("by-hand.example") == true,
               "moving the address dropped the list's hand edits")
        expect(url(path, "Mine, renamed URLhaus") == oldURLhaus + "?mine=1", "a user's own address was moved")
        expect(url(path, "Elsewhere") == "https://lists.example/hosts.txt", "an unrelated list was moved")

        // 4. Once only.
        RuleStore.closeForTesting(&reopened)
        expect(sql(path, "UPDATE blocklists SET url='\(oldURLhaus)' WHERE name='URLhaus';"),
               "could not set the address back")
        var third = try? RuleStore(path: path)
        guard third != nil else {
            failures.append("the store must open a third time"); finish()
        }
        RuleStore.closeForTesting(&third)
        expect(url(path, "URLhaus") == oldURLhaus, "the move ran a second time")

        // 5. Deleted after the move, the bundled list is seeded again on the
        // next open, and not on the dead address.
        expect(sql(path, "DELETE FROM blocklists WHERE name IN ('URLhaus', 'HaGeZi Multi Light');"),
               "could not delete the bundled lists")
        var fourth = try? RuleStore(path: path)
        guard fourth != nil else {
            failures.append("the store must open a fourth time"); finish()
        }
        RuleStore.closeForTesting(&fourth)
        expect(url(path, "URLhaus") == newURLhaus, "a re-added URLhaus list is on \(url(path, "URLhaus") ?? "nothing")")
        expect(url(path, "HaGeZi Multi Light") == newHaGeZi,
               "a re-added HaGeZi list is on \(url(path, "HaGeZi Multi Light") ?? "nothing")")
        finish()
    }

    static func finish() -> Never {
        if failures.isEmpty {
            print("blocklist move harness: PASS (\(passed) checks)")
            exit(0)
        }
        for f in failures { FileHandle.standardError.write(Data("blocklist move harness: FAIL: \(f)\n".utf8)) }
        exit(1)
    }
}
SWIFT

xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

HARNESS_DIR="$TMP" "$TMP/run"
