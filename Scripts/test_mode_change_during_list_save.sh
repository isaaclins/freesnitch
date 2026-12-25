#!/usr/bin/env bash
# A mode change stays instant with big blocklists (issue #859).
#
# Changing the mode downloaded every blocklist again, and saving a big list
# held the store in one piece for seconds. The mode, the rules and the status
# all wait on that store, so the app ran into its 5 second limit and reported
# "FreeFirewall is not filtering traffic".
#
# Compiled from the shipping shared sources against a real RuleStore:
#   1. A mode, name or icon change downloads nothing. A change that turns a
#      list on or off for the active profile still does, whichever way.
#   2. While a big list is saved, mode changes and policy reads get their turn
#      between the turns of the save, instead of after all of it. The check
#      counts them, so it does not depend on how fast the machine is.
#   3. What the turns must not break, each replayed at an exact turn: a new
#      address, a deleted list, a reset, a name added or removed by hand, and
#      a write that fails half way.
#   4. A new address, a delete and a reset of damaged edits take a big list's
#      names away at once, and the rows are cleared in short turns that mode
#      changes get between (issue #864). Clearing that was cut short goes on
#      at the next start, and a database from an earlier version keeps its
#      names.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-mode-during-save.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation
import SQLite3

var failures: [String] = []
func expect(_ ok: Bool, _ what: String) {
    print((ok ? "ok   " : "FAIL ") + what)
    if !ok { failures.append(what) }
}

func sql(_ path: String, _ text: String) {
    var db: OpaquePointer?
    guard sqlite3_open(path, &db) == SQLITE_OK, sqlite3_exec(db, text, nil, nil, nil) == SQLITE_OK else {
        fatalError("harness SQL failed: \(String(cString: sqlite3_errmsg(db)))")
    }
    sqlite3_close(db)
}

/// One number from the database file, read past the store.
func number(_ path: String, _ query: String) -> Int {
    var db: OpaquePointer?
    var stmt: OpaquePointer?
    defer { sqlite3_finalize(stmt); sqlite3_close(db) }
    guard sqlite3_open(path, &db) == SQLITE_OK, sqlite3_prepare_v2(db, query, -1, &stmt, nil) == SQLITE_OK,
          sqlite3_step(stmt) == SQLITE_ROW else { return -1 }
    return Int(sqlite3_column_int64(stmt, 0))
}

/// Runs `meanwhile` until the store has cleared every dropped name, and says
/// how often. The limit only ends a run where the clearing is stuck.
@discardableResult
func untilCleared(_ path: String, _ meanwhile: () throws -> Void = { usleep(2_000) }) throws -> Int {
    var rounds = 0
    let limit = Date().addingTimeInterval(120)
    while number(path, "SELECT COUNT(*) FROM dropped_blocklist_names;") > 0, Date() < limit {
        try meanwhile()
        rounds += 1
    }
    return rounds
}

let path = CommandLine.arguments[1]
let store = try RuleStore(path: path)
let source = "https://example.com/big.txt"

func names(_ id: UUID) throws -> Set<String> {
    var out: Set<String> = []
    try store.forEachBlocklistEntryPage(id: id) { out.formUnion($0) }
    return out
}

// 1. What downloads the lists again.
do {
    let service = ProfileCommandService(store: store, coordinator: ProfileCoordinator(store: store))
    var downloads = 0, policies = 0
    service.onBlocklistsChanged = { downloads += 1 }
    service.onPolicyChanged = { _ in policies += 1 }
    func downloaded(_ command: ProfileCommand) throws -> Int {
        downloads = 0
        _ = try service.execute(command)
        return downloads
    }
    let id = try store.addCustomBlocklist(name: "Applied", url: "https://example.com/applied.txt",
                                          profileName: Profile.defaultName).id
    var active = store.activeProfile()!
    expect(active.blocklistIDs.contains(id), "the list applies in the active profile")
    for mode in [AppMode.silentAllow, .silentDeny, .alert] {
        active.mode = mode
        policies = 0
        expect(try downloaded(.updateProfile(active)) == 0, "changing the mode to \(mode.rawValue) downloads nothing")
        expect(policies == 1, "the \(mode.rawValue) mode is still published")
    }
    active.blocklistIDs.remove(id)
    expect(try downloaded(.updateProfile(active)) == 1, "turning a list off in the active profile refreshes the lists")
    active.blocklistIDs.insert(id)
    expect(try downloaded(.updateProfile(active)) == 1, "turning it on again refreshes the lists")

    // A new profile starts with the lists it is given; give it the same ones.
    _ = try service.execute(.createProfile(name: "Same", mode: .silentDeny, icon: "house"))
    var same = store.allProfiles().first { $0.name == "Same" }!
    same.blocklistIDs = active.blocklistIDs
    expect(try downloaded(.updateProfile(same)) == 0, "editing a profile that is not active downloads nothing")
    expect(try downloaded(.setActiveProfile(name: "Same")) == 0, "switching to a profile with the same lists downloads nothing")
    _ = try service.execute(.setActiveProfile(name: Profile.defaultName))
    same.blocklistIDs = []
    _ = try service.execute(.updateProfile(same))
    expect(try downloaded(.setActiveProfile(name: "Same")) == 1, "switching to a profile with other lists refreshes the lists")
    expect(try downloaded(.deleteProfile(name: "Same")) == 1, "deleting the active profile refreshes them when the lists change")
}

// 2. Mode changes while a big list is saved.
do {
    let id = try store.addCustomBlocklist(name: "Big", url: source, profileName: nil).id
    let first = Set((0..<200_000).map { "host\($0).example" })
    // The next version of the list: a few names changed.
    let second = first.subtracting(["host7.example"]).union(["new.example"])
    for (what, version, least) in [("first save", first, 50), ("daily refresh", second, 10)] {
        let lock = NSLock()
        var done = false
        var turns = 0
        var slowest = 0.0
        let finished = DispatchSemaphore(value: 0)
        let started = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            started.signal()
            var mode = AppMode.alert
            while true {
                lock.lock(); let stop = done; lock.unlock()
                if stop { break }
                mode = mode == .alert ? .silentDeny : .alert
                let began = Date()
                let state = try? store.mutateActivePolicy { $0.mode = mode; $0.activeProfileMode = mode }
                let read = try? store.activePolicyState()
                guard state?.mode == mode, read?.mode == mode else { fatalError("a mode change was lost") }
                lock.lock()
                if !done { turns += 1; slowest = max(slowest, Date().timeIntervalSince(began)) }
                lock.unlock()
            }
            finished.signal()
        }
        started.wait()
        let began = Date()
        let stored = try store.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: version, at: Date())
        lock.lock(); done = true; lock.unlock()
        finished.wait()
        print(String(format: "     %@: %.2f s, %d mode changes meanwhile, slowest %.0f ms",
                     what, Date().timeIntervalSince(began), turns, slowest * 1000))
        expect(stored, "\(what): the list is saved")
        expect(turns >= least, "\(what): mode changes go through while it is saved")
        expect(try names(id) == version, "\(what): the saved copy is the download")
        expect(store.blocklist(id: id)?.entryCount == version.count, "\(what): the count is right")
    }
    try store.deleteBlocklist(id: id)
}

// 3. Changes that land between two turns.
let old = Set((0..<12_000).map { "old\($0).example" }).union(["kept.example"])
let new = Set((0..<12_000).map { "new\($0).example" }).union(["kept.example"])
/// Saves `old`, then `new` with `change` run after turn number `turn`.
func save(_ label: String, turn: Int, _ change: @escaping (UUID) throws -> Void) throws -> (UUID, Bool?) {
    let id = try store.addCustomBlocklist(name: label, url: source, profileName: nil).id
    _ = try store.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: old, at: Date(timeIntervalSince1970: 1))
    var count = 0
    store.blocklistSaveTurnHookForTesting = {
        count += 1
        if count == turn { do { try change(id) } catch { fatalError("\(label): \(error)") } }
    }
    defer { store.blocklistSaveTurnHookForTesting = nil }
    let stored = try? store.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: new, at: Date(timeIntervalSince1970: 2))
    expect(count >= turn, "\(label): the change landed inside the save (\(count) turns)")
    return (id, stored)
}

// Turn 1 is while the saved copy is read, 6 while names are added, 20 while
// old ones are removed.
for turn in [1, 6, 20] {
    var (id, stored) = try save("address \(turn)", turn: turn) { _ = try store.updateBlocklistURL(id: $0, url: "https://example.com/other.txt") }
    expect(stored == false, "a new address stops the save (turn \(turn))")
    expect(try names(id).isEmpty, "none of the old address's names stay (turn \(turn))")

    (id, stored) = try save("address back \(turn)", turn: turn) {
        _ = try store.updateBlocklistURL(id: $0, url: "https://example.com/other.txt")
        _ = try store.updateBlocklistURL(id: $0, url: source)
    }
    expect(try stored == true && names(id) == new, "an address changed and changed back still ends with the whole download (turn \(turn))")

    (id, stored) = try save("deleted \(turn)", turn: turn) { try store.deleteBlocklist(id: $0) }
    expect(try stored == false && names(id).isEmpty, "a list deleted meanwhile leaves no names (turn \(turn))")

    (id, stored) = try save("edited \(turn)", turn: turn) {
        _ = try store.addBlocklistEntries(id: $0, domains: ["mine.example", "old5.example"])
        _ = try store.removeBlocklistEntries(id: $0, domains: ["kept.example", "new5.example", "new11999.example"])
    }
    let edited = new.union(["mine.example", "old5.example"]).subtracting(["kept.example", "new5.example", "new11999.example"])
    expect(try stored == true && names(id) == edited, "hand edits made meanwhile hold (turn \(turn))")
    expect(store.blocklist(id: id)?.entryCount == edited.count, "and are counted (turn \(turn))")

    (id, stored) = try save("reset \(turn)", turn: turn) {
        _ = try store.addBlocklistEntries(id: $0, domains: ["mine.example", "new5.example"])
        _ = try store.removeBlocklistEntries(id: $0, domains: ["kept.example"])
        try store.clearBlocklistEdits(id: $0)
    }
    expect(try stored == true && names(id) == new, "a reset made meanwhile ends with what the source carries (turn \(turn))")
}

// A write that fails half way.
do {
    try untilCleared(path) // the harness writes to the file itself below
    let (id, stored) = try save("broken", turn: 6) { _ in
        sql(path, "CREATE TRIGGER broken BEFORE INSERT ON blocklist_entries BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;")
    }
    let saved = try names(id)
    expect(stored == nil, "a failed write fails the save")
    expect(saved.isSuperset(of: old), "a save that failed half way keeps every name it had")
    expect(saved.isSubset(of: old.union(new)), "and adds only names the source carries")
    expect(store.blocklist(id: id)?.lastUpdated == Date(timeIntervalSince1970: 1), "and does not look freshly updated")
    sql(path, "DROP TRIGGER broken;")
    expect(try store.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: new, at: Date()), "the next download saves")
    expect(try names(id) == new, "and repairs the saved copy")
}

// 4. Taking a big list's names away.
do {
    let big = Set((0..<200_000).map { "host\($0).example" })
    let changes: [(String, Set<String>, (UUID) throws -> Void)] = [
        ("new address", ["mine.example"], { _ = try store.updateBlocklistURL(id: $0, url: "https://example.com/other.txt") }),
        ("delete", [], { try store.deleteBlocklist(id: $0) }),
        ("reset of damaged edits", [], {
            sql(path, "UPDATE settings SET value='{broken' WHERE key='blocklist_edits_\($0.uuidString)';")
            try store.clearBlocklistEdits(id: $0)
        }),
    ]
    let other = try store.addLocalBlocklist(name: "Other", domains: ["other.example"]).id
    for (what, left, change) in changes {
        let id = try store.addCustomBlocklist(name: "Emptied", url: source, profileName: nil).id
        _ = try store.addBlocklistEntries(id: id, domains: ["mine.example"])
        _ = try store.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: big, at: Date())
        try untilCleared(path)
        try change(id)
        expect(try names(id) == left, "\(what): the old names are gone at once")
        expect(store.blocklistEntries(blocklistID: id, search: "host", offset: 0, limit: 10).total == 0,
               "\(what): and are not found in the list")
        if what != "delete" { expect(store.blocklist(id: id)?.entryCount == left.count, "\(what): the count is right") }
        var mode = AppMode.alert
        let turns = try untilCleared(path) {
            mode = mode == .alert ? .silentDeny : .alert
            _ = try store.mutateActivePolicy { $0.mode = mode; $0.activeProfileMode = mode }
        }
        print("     \(what): \(turns) mode changes while the names were cleared")
        expect(turns >= 20, "\(what): mode changes go through while the names are cleared")
        expect(number(path, "SELECT COUNT(*) FROM blocklist_entries WHERE domain LIKE 'host%';") == 0,
               "\(what): no old name stays in the database")
        expect(try names(other) == ["other.example"], "\(what): another list keeps its names")
        if what != "delete" {
            let url = store.blocklist(id: id)!.url
            expect(try store.storeBlocklistDownload(id: id, fromURL: url, sourceDomains: ["next.example"], at: Date()),
                   "\(what): the next download is saved")
            expect(try names(id) == left.union(["next.example"]), "\(what): and is what the list holds")
            try store.deleteBlocklist(id: id)
        }
    }
}

// Clearing that was cut short, and a database from an earlier version.
do {
    let path = path + "-restart"
    var store: RuleStore? = try RuleStore(path: path)
    let id = try store!.addCustomBlocklist(name: "Cut short", url: source, profileName: nil).id
    _ = try store!.storeBlocklistDownload(id: id, fromURL: source, sourceDomains: old, at: Date())
    let kept = try store!.addLocalBlocklist(name: "Kept", domains: ["kept.example"]).id
    sql(path, "CREATE TRIGGER stuck BEFORE DELETE ON blocklist_entries BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;")
    _ = try store!.updateBlocklistURL(id: id, url: "https://example.com/other.txt")
    // Waits its turn, so the clearing has run into the failure after it.
    expect(store!.blocklist(id: id)?.entryCount == 0, "a failure to clear the names does not fail the change")
    RuleStore.closeForTesting(&store)
    sql(path, "DROP TRIGGER stuck;")
    expect(number(path, "SELECT COUNT(*) FROM blocklist_entries;") == old.count + 1, "clearing cut short leaves the names on disk")
    store = try RuleStore(path: path)
    var entries = 0
    try store!.forEachBlocklistEntryPage(id: id) { entries += $0.count }
    expect(entries == 0, "but the list does not get them back")
    try untilCleared(path)
    expect(number(path, "SELECT COUNT(*) FROM blocklist_entries;") == 1, "the next start clears them")

    RuleStore.closeForTesting(&store)
    sql(path, "DROP TABLE dropped_blocklist_names; ALTER TABLE blocklists DROP COLUMN names_key;")
    store = try RuleStore(path: path)
    expect(store!.blocklistEntries(blocklistID: kept, search: "", offset: 0, limit: 10).entries == ["kept.example"],
           "a database from an earlier version keeps its names")
    try store!.deleteBlocklist(id: kept)
    try untilCleared(path)
    expect(number(path, "SELECT COUNT(*) FROM blocklist_entries;") == 0, "and deleting such a list clears them")
}

if !failures.isEmpty {
    print("mode change during list save: FAIL (\(failures.count))")
    exit(1)
}
print("mode change during list save: PASS")
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/main.swift" -lsqlite3
"$TMP/run" "$TMP/store/freesnitch.sqlite"
