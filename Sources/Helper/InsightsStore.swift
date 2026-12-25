import Foundation
import SQLite3
import Darwin

private let insightsSQLiteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Orders version names so that runs of digits compare as numbers: 9.0
/// before 10.0, 1.9.2 before 1.10.0 (#778). Other text compares byte by byte,
/// and names that only differ in leading zeros fall back to their bytes, so
/// the order is total and the same on every read.
func insightsCompareVersionNames(_ lhs: UnsafeBufferPointer<UInt8>, _ rhs: UnsafeBufferPointer<UInt8>) -> Int32 {
    func isDigit(_ byte: UInt8) -> Bool { byte >= 0x30 && byte <= 0x39 }
    var i = 0
    var j = 0
    while i < lhs.count, j < rhs.count {
        if isDigit(lhs[i]), isDigit(rhs[j]) {
            var iEnd = i
            while iEnd < lhs.count, isDigit(lhs[iEnd]) { iEnd += 1 }
            var jEnd = j
            while jEnd < rhs.count, isDigit(rhs[jEnd]) { jEnd += 1 }
            var iStart = i
            while iStart < iEnd - 1, lhs[iStart] == 0x30 { iStart += 1 }
            var jStart = j
            while jStart < jEnd - 1, rhs[jStart] == 0x30 { jStart += 1 }
            let iLength = iEnd - iStart
            let jLength = jEnd - jStart
            if iLength != jLength { return iLength < jLength ? -1 : 1 }
            for offset in 0..<iLength where lhs[iStart + offset] != rhs[jStart + offset] {
                return lhs[iStart + offset] < rhs[jStart + offset] ? -1 : 1
            }
            i = iEnd
            j = jEnd
        } else {
            if lhs[i] != rhs[j] { return lhs[i] < rhs[j] ? -1 : 1 }
            i += 1
            j += 1
        }
    }
    if i < lhs.count || j < rhs.count { return i < lhs.count ? 1 : -1 }
    // Equal as numbers ("1.01" and "1.1"): the bytes still tell them apart.
    let common = min(lhs.count, rhs.count)
    for index in 0..<common where lhs[index] != rhs[index] {
        return lhs[index] < rhs[index] ? -1 : 1
    }
    return lhs.count == rhs.count ? 0 : (lhs.count < rhs.count ? -1 : 1)
}

/// Root-owned evidence storage. Evidence is separate from RuleStore and is not
/// placed in the user's app-group state.
final class InsightsStore: @unchecked Sendable {
    static let defaultPath = "/Library/Application Support/FreeSnitch/Insights/insights.sqlite"

    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.insights-store")
    private let fileManager = FileManager.default
    private let expectedUID: uid_t
    let path: String
    /// The hard ceiling on the database file (#228). Injected only by tests.
    let maxDatabaseBytes: Int64
    /// How many grouped rows one Changed page may read (#574). Injected only
    /// by tests.
    let maxFindingsScanRows: Int
    /// How many name lookups the log keeps (#888). Injected only by tests.
    let maxLookupRows: Int
    /// How often a write hit the ceiling and was retried after trimming.
    /// Read by tests only; touched on `queue`.
    private(set) var fullRetryCount = 0
    /// Calls waiting for `queue` right now (#566). Maintenance compacts the
    /// file only while this is zero, so a long rewrite never starts in front
    /// of a read or a recording batch that is already waiting.
    private let waitingLock = NSLock()
    private var waitingCalls = 0
    /// Runs on the maintenance thread between two trim transactions, with
    /// the store free. Tests only.
    var betweenTrimStepsForTesting: (() -> Void)?
    /// Runs on `queue` right before maintenance decides whether to compact.
    /// Tests only.
    var beforeCompactionForTesting: (() -> Void)?
    /// How often maintenance put off compacting because a call was waiting.
    /// Read by tests only.
    private(set) var deferredCompactionCount = 0
    /// When the history was last deleted (#569). Observations and DNS
    /// mappings are recorded on their own queue, so one stamped before the
    /// delete can reach the store after it. Anything stamped at or before this
    /// moment is dropped, so it cannot make its destination known again.
    /// Touched on `queue` and kept in memory only: an observation from before
    /// the delete that the extension still holds when the helper restarts in
    /// those milliseconds is not caught. A clock set back right after a
    /// delete leaves out new history for as long as the jump, until the
    /// helper restarts; that only means alert mode asks, it never allows.
    private var deletedThrough: Date?
    /// The most contacts a snapshot holds. Injected only by tests.
    let maxContactCount: Int
    /// The known contacts as the last `updatedContactSnapshot` left them, or
    /// nil when they have to be read from the whole history again. Anything
    /// that deletes history sets it to nil. Touched on `queue`.
    private var preparedContacts: PreparedContacts?
    /// How often the contacts were read from the whole history. Read by tests
    /// only; touched on `queue`.
    private(set) var contactRebuildCount = 0

    init(path: String = InsightsStore.defaultPath, expectedUID: uid_t = 0,
         maxDatabaseBytes: Int64 = InsightsLimits.maxDatabaseBytes,
         maxFindingsScanRows: Int = InsightsLimits.maxFindingsScanRows,
         maxLookupRows: Int = InsightsLimits.maxDNSLookupRows,
         maxContactCount: Int = InsightsLimits.maxContactCount) throws {
        self.maxContactCount = maxContactCount
        self.maxLookupRows = maxLookupRows
        self.path = URL(fileURLWithPath: path).standardizedFileURL.path
        self.expectedUID = expectedUID
        self.maxDatabaseBytes = maxDatabaseBytes
        self.maxFindingsScanRows = max(1, maxFindingsScanRows)
        try open()
    }

    deinit {
        if let db { sqlite3_close(db) }
    }

    /// Opens the store at helper start and keeps the concrete reason when it
    /// cannot (#266): a wrong owner, an insecure mode or a corrupt database
    /// each need a different repair, and "unavailable" alone names none.
    static func openForHelper(_ open: () throws -> InsightsStore = { try InsightsStore() })
        -> (store: InsightsStore?, failure: String?) {
        do {
            return (try open(), nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    /// What every helper reply says while the store could not be opened, so a
    /// failed call names the repair instead of a generic refusal (#266).
    static func unavailableMessage(_ failure: String?) -> String {
        guard let failure, !failure.isEmpty else { return "insights store is unavailable" }
        return "insights store is unavailable: \(failure)"
    }

    /// Whether history is being recorded. Only a missing setting means the
    /// default (on); a failed read throws, so nobody is told recording is on
    /// while the store cannot even answer the question (#267).
    func recordingEnabled() throws -> Bool {
        try onQueue { try recordingEnabledLocked() }
    }

    /// Every call from outside runs here, so maintenance can tell when
    /// someone is waiting for the store (#566).
    private func onQueue<T>(_ body: () throws -> T) rethrows -> T {
        waitingLock.lock()
        waitingCalls += 1
        waitingLock.unlock()
        return try queue.sync {
            waitingLock.lock()
            waitingCalls -= 1
            waitingLock.unlock()
            return try body()
        }
    }

    private func othersAreWaiting() -> Bool { waitingCallCount > 0 }

    /// Calls waiting for the store right now. Read by tests only.
    var waitingCallCount: Int {
        waitingLock.lock()
        defer { waitingLock.unlock() }
        return waitingCalls
    }

    private func recordingEnabledLocked() throws -> Bool {
        try settingLocked("recording_enabled") != "0"
    }

    func setRecordingEnabled(_ enabled: Bool) throws {
        try onQueue {
            try executeLocked("INSERT OR REPLACE INTO settings(key,value) VALUES('recording_enabled',?);") { statement in
                try self.bindText(statement, index: 1, value: enabled ? "1" : "0")
            }
        }
    }

    func record(_ observations: [FlowObservation]) throws {
        guard !observations.isEmpty else { return }
        try onQueue {
            guard try recordingEnabledLocked() else { return }
            let observations = observations.filter { !self.predatesDeleteLocked($0.observedAt) }
            guard !observations.isEmpty else { return }
            for observation in observations { try observation.validate() }
            var newFlows: [UUID] = []
            var newTeam = false
            do {
                try writeWithinBudgetLocked {
                    newFlows = []
                    newTeam = false
                    for observation in observations {
                        // A flow ID already on record (sent twice) adds no
                        // second connection to its day's totals (#793).
                        if try self.insertLocked(observation) {
                            try self.rollupLocked(observation)
                            newFlows.append(observation.id)
                        }
                        if try self.recordSigningTeamLocked(observation) { newTeam = true }
                    }
                }
            } catch {
                // The rows can be saved even so: the file check runs after
                // the commit.
                preparedContacts = nil
                throw error
            }
            noteForContactsLocked(newFlows, newTeam: newTeam)
        }
    }

    /// Adds what flows already on record have moved since (#467). Each count
    /// is the flow's total so far, so only the part above what the record
    /// already holds is added, to the record and to its day's rollup. A count
    /// for a flow with no record (never recorded, trimmed, or purged) is
    /// dropped: there is nothing it could be attributed to.
    func recordByteCounts(_ counts: [FlowByteCount]) throws {
        let counts = counts.filter(\.isValid)
        guard !counts.isEmpty else { return }
        try onQueue {
            guard try recordingEnabledLocked() else { return }
            try writeWithinBudgetLocked {
                for count in counts { try self.addBytesLocked(count) }
            }
        }
    }

    func recordDNSMappings(_ mappings: [DNSMapping]) throws {
        guard !mappings.isEmpty else { return }
        try onQueue {
            guard try recordingEnabledLocked() else { return }
            let mappings = mappings.filter { !self.predatesDeleteLocked($0.observedAt) }
            guard !mappings.isEmpty else { return }
            for mapping in mappings { try mapping.validate() }
            try writeWithinBudgetLocked {
                for mapping in mappings { try self.upsertDNSMappingLocked(mapping) }
            }
        }
    }

    /// Adds finished name lookups to the log (#888). The oldest go once there
    /// are more than `maxDNSLookupRows`. A name that could not be shown (empty,
    /// too long, control characters) is left out rather than refusing the rest.
    func recordLookups(_ lookups: [DNSLookup]) throws {
        try onQueue {
            guard try recordingEnabledLocked() else { return }
            let lookups = lookups.filter {
                !self.predatesDeleteLocked($0.observedAt) && !$0.domain.isEmpty
                    && $0.domain.utf8.count <= InsightsLimits.maxHostLength
                    && !$0.domain.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
            }
            guard !lookups.isEmpty else { return }
            try writeWithinBudgetLocked {
                for lookup in lookups { try self.insertLookupLocked(lookup) }
                try self.executeLocked("DELETE FROM dns_lookups WHERE id <= (SELECT MAX(id) FROM dns_lookups) - ?;") { statement in
                    try self.bindInt64(statement, index: 1, value: Int64(self.maxLookupRows))
                }
            }
        }
    }

    private func insertLookupLocked(_ lookup: DNSLookup) throws {
        try executeLocked("""
            INSERT INTO dns_lookups(observed_at,domain,decision,cause,detail,target,blocklists) VALUES (?,?,?,?,?,?,?);
            """) { statement in
                try self.bindDouble(statement, index: 1, value: lookup.observedAt.timeIntervalSince1970)
                try self.bindText(statement, index: 2, value: lookup.domain)
                try self.bindText(statement, index: 3, value: (lookup.blocked ? FlowDecision.blocked : .allowed).rawValue)
                try self.bindOptionalText(statement, index: 4, value: lookup.cause?.rawValue)
                try self.bindOptionalText(statement, index: 5, value: lookup.detail.map { String($0.prefix(InsightsLimits.maxHostLength)) })
                try self.bindOptionalText(statement, index: 6, value: lookup.target.map { String($0.prefix(InsightsLimits.maxHostLength)) })
                let lists = lookup.blocklists.prefix(InsightsLimits.maxLookupLists)
                    .map { String($0.replacingOccurrences(of: "\n", with: " ").prefix(InsightsLimits.maxNameLength)) }
                try self.bindOptionalText(statement, index: 7, value: lists.isEmpty ? nil : lists.joined(separator: "\n"))
            }
    }

    /// Runs one write transaction and keeps the file under its ceiling (#228).
    /// If SQLite refuses the write because the file is full, the oldest
    /// history is dropped and the batch is tried once more. After a write that
    /// lands, the oldest history is trimmed once the file is nine tenths full,
    /// so the ceiling is normally never reached at all.
    private func writeWithinBudgetLocked(_ body: () throws -> Void) throws {
        var retried = false
        while true {
            try executeLocked("BEGIN IMMEDIATE;")
            do {
                try body()
                try executeLocked("COMMIT;")
            } catch {
                let full = db.map { sqlite3_errcode($0) & 0xff } == SQLITE_FULL
                _ = try? executeLocked("ROLLBACK;")
                // Only the ceiling is answered by trimming. When the disk
                // itself is full, dropping rows frees nothing on it and would
                // only erase the history alerts rely on, batch after batch.
                guard full, !retried, !volumeIsFull() else { throw error }
                retried = true
                fullRetryCount += 1
                try trimToBudgetLocked(force: true)
                continue
            }
            break
        }
        try trimToBudgetLocked(force: false)
        try verifyDatabaseFilesLocked()
    }

    /// True when the volume holding the store has almost no room left, so a
    /// refused write came from the disk and not from the ceiling.
    private func volumeIsFull() -> Bool {
        var info = statfs()
        guard statfs((path as NSString).deletingLastPathComponent, &info) == 0 else { return true }
        return Int64(info.f_bavail) * Int64(info.f_bsize) < InsightsLimits.maxJournalBytes
    }

    /// Bytes the stored rows take, without the free pages SQLite keeps for reuse.
    private func usedBytesLocked() throws -> Int64 {
        let pageSize = try pragmaIntLocked("page_size")
        let pages = try pragmaIntLocked("page_count")
        let free = try pragmaIntLocked("freelist_count")
        return (pages - free) * pageSize
    }

    private func pragmaIntLocked(_ name: String) throws -> Int64 {
        var value: Int64 = 0
        try queryLocked("PRAGMA \(name);") { statement in value = self.columnInt64(statement, index: 0) }
        return value
    }

    /// Caps the file at `maxDatabaseBytes`. SQLite never lowers this below
    /// the file's current size, so a store that grew larger before #228
    /// keeps its size until maintenance compacts it, and never grows further.
    private func applyPageLimitLocked() throws {
        let pageSize = max(try pragmaIntLocked("page_size"), 512)
        try execLocked("PRAGMA max_page_count=\(max(maxDatabaseBytes / pageSize, 1));")
        try execLocked("PRAGMA journal_size_limit=\(InsightsLimits.maxJournalBytes);")
    }

    /// Drops the oldest history until the rows fit in three quarters of the
    /// ceiling. Nothing runs while they fit in nine tenths, unless `force`.
    /// Oldest goes first, whatever table it is in: a day's raw events go
    /// before that day's rollup, which keeps the day's totals. The one
    /// exception is the batch just written: it is kept even past older
    /// rollups, so a store that had to trim still records (#579). The DNS names
    /// learned before the cut go with the raw events they explained. Signing
    /// teams and settings are never trimmed: they are one small row per app,
    /// and a team dropped here would let another team's process claim an
    /// app's history. Losing history can only make a contact look new, which
    /// asks again; it never allows anything.
    ///
    /// Each transaction drops at most `trimSlicesPerTransaction` slices, so
    /// the write-ahead log stays small even when a store that grew huge before
    /// #228 is cut down on a nearly full disk. Every call runs one such
    /// transaction. Maintenance calls it again with `continuing` while it
    /// returns true, and gives the store back in between (#566).
    @discardableResult
    private func trimToBudgetLocked(force: Bool, continuing: Bool = false) throws -> Bool {
        let start = maxDatabaseBytes / 10 * 9
        let target = maxDatabaseBytes / 4 * 3
        var used = try usedBytesLocked()
        guard force || used > (continuing ? target : start) else { return false }
        // A forced pass drops at least one slice: the write that was just
        // refused needs room, wherever the free pages stand.
        var mustTrim = force
        var progressed = false
        try executeLocked("BEGIN IMMEDIATE;")
        do {
            for _ in 0..<Self.trimSlicesPerTransaction {
                guard mustTrim || used > target, try trimOldestLocked() else { break }
                mustTrim = false
                progressed = true
                preparedContacts = nil
                used = try usedBytesLocked()
            }
            try executeLocked("COMMIT;")
        } catch {
            _ = try? executeLocked("ROLLBACK;")
            throw error
        }
        return progressed && used > target
    }

    private static let trimSlicesPerTransaction = 64

    /// Deletes the oldest slice of history. Returns false when nothing is left.
    ///
    /// The newest batch of raw events is never trimmed, unless nothing else
    /// is left (#579). Once a single day fills the budget, the oldest raw
    /// events are that day's, and "raw before its day's rollup" would
    /// otherwise delete the batch that was just written, so recording would
    /// keep going and the last 14 days would show nothing new. Past that point
    /// the DNS answers of that day or older go, then the day's rollups, and
    /// the newest batch only when nothing else is left.
    private func trimOldestLocked() throws -> Bool {
        // Raw events at or after this time are the newest batch and stay.
        var keepFrom: Double?
        try queryLocked("SELECT observed_at FROM flow_observations ORDER BY observed_at DESC LIMIT 1 OFFSET ?;",
                        bind: { statement in try self.bindInt(statement, index: 1, value: Int32(InsightsLimits.maxBatchCount - 1)) }) { statement in
            keepFrom = sqlite3_column_double(statement, 0)
        }
        var oldestAnyRaw: Double?
        try queryLocked("SELECT MIN(observed_at) FROM flow_observations;") { statement in
            if sqlite3_column_type(statement, 0) != SQLITE_NULL { oldestAnyRaw = sqlite3_column_double(statement, 0) }
        }
        var oldestRaw: Double?
        if let keepFrom {
            try queryLocked("SELECT MIN(observed_at) FROM flow_observations WHERE observed_at < ?;",
                            bind: { statement in try self.bindDouble(statement, index: 1, value: keepFrom) }) { statement in
                if sqlite3_column_type(statement, 0) != SQLITE_NULL { oldestRaw = sqlite3_column_double(statement, 0) }
            }
        }
        var oldestDay: String?
        try queryLocked("""
            SELECT MIN(day) FROM (SELECT MIN(utc_day) AS day FROM daily_rollups
                                  UNION ALL SELECT MIN(utc_day) FROM versioned_rollups);
            """) { statement in oldestDay = self.columnText(statement, index: 0) }

        var oldestDNS: Double?
        try queryLocked("SELECT MIN(observed_at) FROM dns_mappings;") { statement in
            if sqlite3_column_type(statement, 0) != SQLITE_NULL { oldestDNS = sqlite3_column_double(statement, 0) }
        }

        // DNS answers older than every event go first, and like raw events
        // they go before the rollup of their own day, so a flood of lookups
        // never costs newer connection history. Compared with every raw
        // event, so the answers that name the newest batch stay with it.
        if let oldestDNS,
           oldestAnyRaw.map({ oldestDNS < $0 }) ?? true,
           oldestDay.map({ utcDay(for: Date(timeIntervalSince1970: oldestDNS)) <= $0 }) ?? true {
            try executeLocked("""
                DELETE FROM dns_mappings WHERE rowid IN
                    (SELECT rowid FROM dns_mappings ORDER BY observed_at LIMIT ?);
                """) { statement in try self.bindInt(statement, index: 1, value: self.trimSliceRows) }
            return true
        }
        if let oldestRaw,
           oldestDay.map({ utcDay(for: Date(timeIntervalSince1970: oldestRaw)) <= $0 }) ?? true {
            // A slice of the oldest raw events. Everything at the cut's
            // timestamp goes too, so each pass makes progress.
            var cut = oldestRaw
            try queryLocked("SELECT observed_at FROM flow_observations ORDER BY observed_at LIMIT 1 OFFSET ?;",
                            bind: { statement in try self.bindInt(statement, index: 1, value: self.trimSliceRows - 1) }) { statement in
                cut = sqlite3_column_double(statement, 0)
            }
            // Never into the newest batch: stop just before it.
            if let keepFrom, cut >= keepFrom { cut = keepFrom.nextDown }
            for table in ["flow_observations", "dns_mappings"] {
                try executeLocked("DELETE FROM \(table) WHERE observed_at <= ?;") { statement in
                    try self.bindDouble(statement, index: 1, value: cut)
                }
            }
            return true
        }
        // Only the newest batch, DNS answers newer than its first event and
        // rollups are left. Like everywhere else, the DNS answers go before
        // the rollups of their own or a later day (#588), so a DNS flood with
        // almost no connections never costs today's totals first.
        if let oldestDNS,
           oldestDay.map({ utcDay(for: Date(timeIntervalSince1970: oldestDNS)) <= $0 }) ?? true {
            try executeLocked("""
                DELETE FROM dns_mappings WHERE rowid IN
                    (SELECT rowid FROM dns_mappings ORDER BY observed_at LIMIT ?);
                """) { statement in try self.bindInt(statement, index: 1, value: self.trimSliceRows) }
            return true
        }
        if let oldestDay {
            // At most a slice per table, so a day with very many rollups is
            // spread over several passes like the raw events.
            for table in ["daily_rollups", "versioned_rollups"] {
                try executeLocked("""
                    DELETE FROM \(table) WHERE rowid IN
                        (SELECT rowid FROM \(table) WHERE utc_day <= ? LIMIT ?);
                    """) { statement in
                    try self.bindText(statement, index: 1, value: oldestDay)
                    try self.bindInt(statement, index: 2, value: self.trimSliceRows)
                }
            }
            return true
        }
        // Never refuse every write over the newest batch: as a last resort
        // it goes too.
        if oldestAnyRaw != nil {
            try executeLocked("""
                DELETE FROM flow_observations WHERE rowid IN
                    (SELECT rowid FROM flow_observations ORDER BY observed_at LIMIT ?);
                """) { statement in try self.bindInt(statement, index: 1, value: self.trimSliceRows) }
            return true
        }
        // The log's lookups have their own, much smaller limit, so they only
        // go here when nothing else is left to make room with (#888).
        try executeLocked("DELETE FROM dns_lookups WHERE id IN (SELECT id FROM dns_lookups ORDER BY id LIMIT ?);") { statement in
            try self.bindInt(statement, index: 1, value: self.trimSliceRows)
        }
        return sqlite3_changes(db) > 0
    }

    /// Rows dropped per pass: a few thousand at the real ceiling (about a
    /// megabyte), fewer for a small one, so a pass never takes far more than
    /// the room that was needed.
    private var trimSliceRows: Int32 {
        Int32(min(max(maxDatabaseBytes / (64 * 1024), 16), 2_000))
    }

    /// Deletes expired raw evidence and old UTC-day rollups, then cuts the
    /// history down to its budget. Call this from a helper maintenance queue,
    /// never from an XPC reply callback.
    ///
    /// The store is held for one transaction at a time, never for the whole
    /// pass (#566): cutting down a history of several gigabytes from before
    /// #562 takes many transactions, and reads and recording batches that
    /// queue up meanwhile run between them instead of waiting, or being
    /// dropped, until the cut is done.
    func prune(now: Date = Date()) throws {
        try queue.sync {
            preparedContacts = nil
            let rawCutoff = now.timeIntervalSince1970 - InsightsLimits.rawRetention
            let dayCutoff = utcDay(for: now.addingTimeInterval(-Double(InsightsLimits.rollupRetentionDays) * 24 * 60 * 60))
            try executeLocked("BEGIN IMMEDIATE;")
            do {
                try executeLocked("DELETE FROM flow_observations WHERE observed_at < ?;") { statement in
                    try self.bindDouble(statement, index: 1, value: rawCutoff)
                }
                // The DNS answer map is evidence, not a resolver cache. Its
                // TTL says when the answer stops being routable, not when the
                // observation stops being true, and deleting it at TTL would
                // erase every destination name minutes after it was learned and
                // make almost every address look unresolved. It therefore ages
                // out with the raw events it explains.
                try executeLocked("DELETE FROM dns_mappings WHERE observed_at < ?;") { statement in
                    try self.bindDouble(statement, index: 1, value: rawCutoff)
                }
                try executeLocked("DELETE FROM dns_lookups WHERE observed_at < ?;") { statement in
                    try self.bindDouble(statement, index: 1, value: rawCutoff)
                }
                try executeLocked("DELETE FROM daily_rollups WHERE utc_day < ?;") { statement in
                    try self.bindText(statement, index: 1, value: dayCutoff)
                }
                try executeLocked("DELETE FROM versioned_rollups WHERE utc_day < ?;") { statement in
                    try self.bindText(statement, index: 1, value: dayCutoff)
                }
                // A team is only kept while the app still has history for it
                // to guard. Once every contact has aged out there is nothing
                // left that it could make known.
                try executeLocked("""
                    DELETE FROM app_signing_teams
                    WHERE app_identity NOT IN (SELECT app_identity FROM daily_rollups)
                      AND app_identity NOT IN (SELECT \(Self.appIdentitySQL) FROM flow_observations);
                    """)
                try executeLocked("COMMIT;")
            } catch {
                _ = try? executeLocked("ROLLBACK;")
                throw error
            }
            try verifyDatabaseFilesLocked()
        }
        var more = try queue.sync { try trimToBudgetLocked(force: false) }
        while more {
            betweenTrimStepsForTesting?()
            more = try queue.sync {
                let more = try trimToBudgetLocked(force: false, continuing: true)
                try verifyDatabaseFilesLocked()
                return more
            }
        }
        try compactWhenIdle()
    }

    /// Compacts an oversized file only at a moment nobody is waiting for the
    /// store, because the rewrite holds it from start to end (#566). A busy
    /// store is tried again shortly; if it never goes quiet, the next
    /// maintenance run tries again. Meanwhile the file cannot grow: the
    /// page limit stays at its current size.
    private func compactWhenIdle() throws {
        for attempt in 0..<Self.compactionAttempts {
            if attempt > 0 { Thread.sleep(forTimeInterval: Self.compactionRetryDelay) }
            let done: Bool = try queue.sync {
                guard try fileIsOversizedLocked() else { return true }
                beforeCompactionForTesting?()
                guard !othersAreWaiting() else {
                    deferredCompactionCount += 1
                    return false
                }
                try compactIfOversizedLocked()
                try verifyDatabaseFilesLocked()
                return true
            }
            if done { return }
        }
        PSLog.notice(PSLog.helper, "Insights store stayed busy; compacting the oversized file is put off until the next maintenance run")
    }

    private static let compactionAttempts = 50
    private static let compactionRetryDelay: TimeInterval = 0.1

    /// A store that grew past the ceiling before #228 keeps its size, because
    /// SQLite only reuses freed pages and never shrinks the file by itself.
    /// Once trimming has made the rows fit, rewrite the file at its real size
    /// and put the ceiling back at `maxDatabaseBytes`. This runs from
    /// maintenance only, never on the recording path.
    private func compactIfOversizedLocked() throws {
        guard try fileIsOversizedLocked() else { return }
        try execLocked("VACUUM;")
        try execLocked("PRAGMA wal_checkpoint(TRUNCATE);")
        try applyPageLimitLocked()
    }

    private func fileIsOversizedLocked() throws -> Bool {
        try pragmaIntLocked("page_count") * pragmaIntLocked("page_size") > maxDatabaseBytes
    }

    private func predatesDeleteLocked(_ observedAt: Date) -> Bool {
        guard let deletedThrough else { return false }
        return observedAt <= deletedThrough
    }

    /// Close first so SQLite releases WAL/SHM handles, remove all three files,
    /// and reopen a clean schema.
    func purge() throws {
        try onQueue {
            // Taken before the files go, so it is never earlier than the
            // moment the user pressed Delete History.
            deletedThrough = Date()
            preparedContacts = nil
            guard let current = db else { throw storeError("database is closed") }
            let result = sqlite3_close(current)
            guard result == SQLITE_OK else { throw storeError("database close failed: \(result)") }
            db = nil
            do {
                for suffix in ["", "-wal", "-shm"] {
                    let file = path + suffix
                    var info = stat()
                    if lstat(file, &info) == 0 {
                        guard (info.st_mode & S_IFMT) == S_IFREG,
                              info.st_uid == expectedUID,
                              (info.st_mode & 0o7777) == 0o600 else {
                            throw storeError("refusing insecure purge path: \(file)")
                        }
                        try fileManager.removeItem(atPath: file)
                    } else if errno != ENOENT {
                        throw systemError("cannot inspect purge path", file)
                    }
                }
                try openLocked()
            } catch {
                db = nil
                throw error
            }
        }
    }

    private func open() throws {
        try queue.sync { try openLocked() }
    }

    private func openLocked() throws {
        let directory = (path as NSString).deletingLastPathComponent
        let sharedParent = (directory as NSString).deletingLastPathComponent
        try secureSharedParent(sharedParent)
        try secureDirectory(directory)
        let existingFiles = try inspectExistingDatabaseFiles()

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let openResult = sqlite3_open_v2(path, &handle, flags, nil)
        guard openResult == SQLITE_OK, let handle else {
            // Without a handle SQLite still names the result code (#631).
            var message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? String(cString: sqlite3_errstr(openResult))
            // "unable to open database file" alone doesn't say why; the OS does.
            if let handle, (openResult & 0xff) == SQLITE_CANTOPEN {
                let systemCode = sqlite3_system_errno(handle)
                if systemCode != 0 { message += " (\(String(cString: strerror(systemCode))))" }
            }
            if let handle { sqlite3_close(handle) }
            throw storeError("\(message): \(path) (sqlite code \(openResult))")
        }
        db = handle
        do {
            guard sqlite3_create_function_v2(handle, "freesnitch_rollup_destination", 2,
                                             SQLITE_UTF8 | SQLITE_DETERMINISTIC, nil,
                                             Self.rollupDestinationFunction, nil, nil, nil) == SQLITE_OK else {
                throw storeError("cannot register the rollup destination function")
            }
            guard sqlite3_create_function_v2(handle, "freesnitch_is_address", 1,
                                             SQLITE_UTF8 | SQLITE_DETERMINISTIC, nil,
                                             Self.isAddressFunction, nil, nil, nil) == SQLITE_OK else {
                throw storeError("cannot register the address test function")
            }
            if !existingFiles.contains(path) { try secureNewPath(path, mode: 0o600) }
            let collation = sqlite3_create_collation_v2(handle, "FS_VERSION", SQLITE_UTF8, nil, { _, lhsCount, lhs, rhsCount, rhs in
                let left = UnsafeBufferPointer(start: lhs?.assumingMemoryBound(to: UInt8.self), count: Int(lhsCount))
                let right = UnsafeBufferPointer(start: rhs?.assumingMemoryBound(to: UInt8.self), count: Int(rhsCount))
                return insightsCompareVersionNames(left, right)
            }, nil)
            guard collation == SQLITE_OK else {
                throw storeError("could not register the version order (sqlite code \(collation))")
            }
            try execLocked("PRAGMA journal_mode=WAL;")
            try execLocked("PRAGMA synchronous=NORMAL;")
            try execLocked("""
                CREATE TABLE IF NOT EXISTS flow_observations (
                    id TEXT PRIMARY KEY,
                    observed_at REAL NOT NULL,
                    pid INTEGER NOT NULL,
                    process_bundle_id TEXT,
                    process_path TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    process_version TEXT,
                    remote_host TEXT NOT NULL,
                    remote_ip TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    protocol_name TEXT NOT NULL,
                    bytes_in INTEGER,
                    bytes_out INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_insights_observed_at ON flow_observations(observed_at);
                CREATE TABLE IF NOT EXISTS dns_mappings (
                    domain TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    observed_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY(domain, ip)
                );
                CREATE INDEX IF NOT EXISTS idx_insights_dns_domain ON dns_mappings(domain);
                CREATE INDEX IF NOT EXISTS idx_insights_dns_expiry ON dns_mappings(expires_at);
                CREATE INDEX IF NOT EXISTS idx_insights_dns_ip ON dns_mappings(ip);
                CREATE INDEX IF NOT EXISTS idx_insights_dns_observed_at ON dns_mappings(observed_at);
                CREATE INDEX IF NOT EXISTS idx_insights_destination ON flow_observations(remote_host, remote_ip);
                CREATE TABLE IF NOT EXISTS versioned_rollups (
                    app_identity TEXT NOT NULL,
                    app_version TEXT NOT NULL,
                    destination_key TEXT NOT NULL,
                    utc_day TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    PRIMARY KEY(app_identity, app_version, destination_key, utc_day)
                );
                CREATE INDEX IF NOT EXISTS idx_insights_versioned_rollup_app ON versioned_rollups(app_identity, app_version);
                -- Trimming to the size ceiling (#228) finds and deletes the
                -- oldest DNS answers and rollup days without scanning.
                CREATE INDEX IF NOT EXISTS idx_insights_versioned_rollup_day ON versioned_rollups(utc_day);
                CREATE TABLE IF NOT EXISTS daily_rollups (
                    app_identity TEXT NOT NULL,
                    destination_key TEXT NOT NULL,
                    utc_day TEXT NOT NULL,
                    connection_count INTEGER NOT NULL,
                    PRIMARY KEY(app_identity, destination_key, utc_day)
                );
                CREATE INDEX IF NOT EXISTS idx_insights_rollup_day ON daily_rollups(utc_day);
                CREATE TABLE IF NOT EXISTS app_signing_teams (
                    app_identity TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL,
                    first_seen REAL NOT NULL
                );
                -- One row per settled name lookup, for the log (#888).
                CREATE TABLE IF NOT EXISTS dns_lookups (
                    id INTEGER PRIMARY KEY,
                    observed_at REAL NOT NULL,
                    domain TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    cause TEXT,
                    detail TEXT,
                    target TEXT,
                    blocklists TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_insights_lookup_time ON dns_lookups(observed_at);
                CREATE INDEX IF NOT EXISTS idx_insights_lookup_domain ON dns_lookups(domain, observed_at);
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO settings(key,value) VALUES('recording_enabled','1');
                """)
            // Rollups carry bytes as well as counts. Older stores were created
            // before those columns existed, so they are added in place rather
            // than requiring a purge.
            try addColumnIfMissingLocked(table: "flow_observations", column: "process_version")
            try addColumnIfMissingLocked(table: "daily_rollups", column: "bytes_in")
            try addColumnIfMissingLocked(table: "daily_rollups", column: "bytes_out")
            // What the filter did with each connection (#447). NULL on rows
            // recorded before this, which stay "unknown" and are never
            // counted as allowed or blocked.
            try addColumnIfMissingLocked(table: "flow_observations", column: "decision", definition: "TEXT")
            for column in ["allowed_count", "blocked_count", "unfiltered_count"] {
                try addColumnIfMissingLocked(table: "daily_rollups", column: column)
            }
            // When each versioned rollup row was first seen (#739). A day alone
            // cannot tell which of two versions first seen on the same day
            // came first. NULL on rows recorded before this, and it stays
            // NULL when such a row is seen again: SQLite's MIN() of NULL and a
            // time is NULL, so an old row never gets a later time than it has.
            try addColumnIfMissingLocked(table: "versioned_rollups", column: "first_seen", definition: "REAL")
            // Only after the schema and its migrations: on a store that grew
            // past the ceiling before #228, SQLite pins the limit at the
            // current size, and new indexes would then have no room.
            try applyPageLimitLocked()
            try verifyDatabaseFilesLocked()
        } catch {
            sqlite3_close(handle)
            db = nil
            throw error
        }
    }

    /// Whether the flow was new: `INSERT OR IGNORE` adds no row for a flow ID
    /// that is already on record.
    private func insertLocked(_ observation: FlowObservation) throws -> Bool {
        try executeLocked("""
            INSERT OR IGNORE INTO flow_observations(
                id,observed_at,pid,process_bundle_id,process_path,process_name,process_version,
                remote_host,remote_ip,remote_port,direction,protocol_name,bytes_in,bytes_out,decision
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
            """) { statement in
                try self.bindText(statement, index: 1, value: observation.id.uuidString)
                try self.bindDouble(statement, index: 2, value: observation.observedAt.timeIntervalSince1970)
                try self.bindInt(statement, index: 3, value: observation.pid)
                try self.bindOptionalText(statement, index: 4, value: observation.processBundleId)
                try self.bindText(statement, index: 5, value: observation.processPath)
                try self.bindText(statement, index: 6, value: observation.processName)
                try self.bindOptionalText(statement, index: 7, value: observation.processVersion)
                try self.bindText(statement, index: 8, value: observation.remoteHost)
                try self.bindText(statement, index: 9, value: observation.remoteIP)
                try self.bindInt(statement, index: 10, value: Int32(observation.remotePort))
                try self.bindText(statement, index: 11, value: observation.direction.rawValue)
                try self.bindText(statement, index: 12, value: observation.protocolName)
                try self.bindOptionalInt64(statement, index: 13, value: observation.bytesIn)
                try self.bindOptionalInt64(statement, index: 14, value: observation.bytesOut)
                try self.bindOptionalText(statement, index: 15, value: observation.decision?.rawValue)
            }
        return sqlite3_changes(db) > 0
    }

    private func upsertDNSMappingLocked(_ mapping: DNSMapping) throws {
        try executeLocked("""
            INSERT INTO dns_mappings(domain,ip,observed_at,expires_at) VALUES(?,?,?,?)
            ON CONFLICT(domain,ip) DO UPDATE SET
                observed_at=excluded.observed_at,
                expires_at=excluded.expires_at
            WHERE excluded.expires_at > dns_mappings.expires_at;
            """) { statement in
                try self.bindText(statement, index: 1, value: mapping.domain)
                try self.bindText(statement, index: 2, value: mapping.ip)
                try self.bindDouble(statement, index: 3, value: mapping.observedAt.timeIntervalSince1970)
                try self.bindDouble(statement, index: 4, value: mapping.expiresAt.timeIntervalSince1970)
            }
    }

    /// The daily rollup row a flow counts toward, or nil when it has none.
    /// Lookups stay in the raw events only. The daily rollups carry no port,
    /// so a lookup there would read as a contact with the DNS server that
    /// ranges past 14 days propose blocking, or under an old update's
    /// findings (#167).
    private func rollupKey(bundleId: String?, path: String, host: String, ip: String,
                           port: Int) -> (app: String, destination: String)? {
        guard port != 53 else { return nil }
        let app = bundleId?.isEmpty == false ? bundleId! : path
        let destination = Self.rollupDestination(host: host, ip: ip)
        guard !app.isEmpty, !destination.isEmpty else { return nil }
        return (app, destination)
    }

    /// The destination a flow is rolled up under: the name when it was a
    /// valid one, otherwise the address. Also registered with SQLite as
    /// `freesnitch_rollup_destination(host, ip)`, so a read can tell which
    /// rollup a raw event went into (#752).
    static func rollupDestination(host: String, ip: String) -> String {
        PFHostValidator.kind(for: host) == .hostname ? host : ip
    }

    private static let rollupDestinationFunction: @convention(c) (OpaquePointer?, Int32, UnsafeMutablePointer<OpaquePointer?>?) -> Void = { context, count, values in
        guard count == 2, let values else { sqlite3_result_null(context); return }
        let host = sqlite3_value_text(values[0]).map { String(cString: $0) } ?? ""
        let ip = sqlite3_value_text(values[1]).map { String(cString: $0) } ?? ""
        sqlite3_result_text(context, InsightsStore.rollupDestination(host: host, ip: ip), -1,
                            unsafeBitCast(-1, to: sqlite3_destructor_type.self))
    }

    /// `freesnitch_is_address(key)`: 1 when a rollup key is an address
    /// rather than a name, by the same test the rollup used. No Name filters
    /// the daily totals with it before the page is cut, so names ranked above
    /// the addresses can't leave a page short or empty (#784).
    private static let isAddressFunction: @convention(c) (OpaquePointer?, Int32, UnsafeMutablePointer<OpaquePointer?>?) -> Void = { context, count, values in
        guard count == 1, let values else { sqlite3_result_null(context); return }
        let key = sqlite3_value_text(values[0]).map { String(cString: $0) } ?? ""
        sqlite3_result_int(context, PFHostValidator.kind(for: key) == .ip ? 1 : 0)
    }

    private struct RecordedFlow {
        let observedAt: Double
        let bundleId: String?
        let path: String
        let host: String
        let ip: String
        let port: Int
        let bytesIn: Int64
        let bytesOut: Int64
    }

    private func addBytesLocked(_ count: FlowByteCount) throws {
        var found: RecordedFlow?
        try queryLocked("""
            SELECT observed_at,process_bundle_id,process_path,remote_host,remote_ip,remote_port,
                   COALESCE(bytes_in,0),COALESCE(bytes_out,0)
            FROM flow_observations WHERE id=?;
            """, bind: { statement in
                try self.bindText(statement, index: 1, value: count.flowID.uuidString)
            }) { statement in
                found = RecordedFlow(observedAt: sqlite3_column_double(statement, 0),
                                     bundleId: self.columnText(statement, index: 1),
                                     path: self.columnText(statement, index: 2) ?? "",
                                     host: self.columnText(statement, index: 3) ?? "",
                                     ip: self.columnText(statement, index: 4) ?? "",
                                     port: Int(sqlite3_column_int(statement, 5)),
                                     bytesIn: self.columnInt64(statement, index: 6),
                                     bytesOut: self.columnInt64(statement, index: 7))
            }
        guard let row = found else { return }
        let addIn = max(count.bytesIn - row.bytesIn, 0)
        let addOut = max(count.bytesOut - row.bytesOut, 0)
        guard addIn > 0 || addOut > 0 else { return }
        try executeLocked("UPDATE flow_observations SET bytes_in=?, bytes_out=? WHERE id=?;") { statement in
            try self.bindInt64(statement, index: 1, value: row.bytesIn + addIn)
            try self.bindInt64(statement, index: 2, value: row.bytesOut + addOut)
            try self.bindText(statement, index: 3, value: count.flowID.uuidString)
        }
        guard let key = rollupKey(bundleId: row.bundleId, path: row.path, host: row.host, ip: row.ip,
                                  port: row.port) else { return }
        try executeLocked("""
            UPDATE daily_rollups SET bytes_in=bytes_in+?, bytes_out=bytes_out+?
            WHERE app_identity=? AND destination_key=? AND utc_day=?;
            """) { statement in
                try self.bindInt64(statement, index: 1, value: addIn)
                try self.bindInt64(statement, index: 2, value: addOut)
                try self.bindText(statement, index: 3, value: key.app)
                try self.bindText(statement, index: 4, value: key.destination)
                try self.bindText(statement, index: 5,
                                  value: self.utcDay(for: Date(timeIntervalSince1970: row.observedAt)))
            }
    }

    private func rollupLocked(_ observation: FlowObservation) throws {
        guard let key = rollupKey(bundleId: observation.processBundleId, path: observation.processPath,
                                  host: observation.remoteHost, ip: observation.remoteIP,
                                  port: observation.remotePort) else { return }
        let app = key.app
        let destination = key.destination
        try executeLocked("""
            INSERT INTO daily_rollups(app_identity,destination_key,utc_day,connection_count,bytes_in,bytes_out,
                                      allowed_count,blocked_count,unfiltered_count)
            VALUES (?,?,?,1,?,?,?,?,?)
            ON CONFLICT(app_identity,destination_key,utc_day)
            DO UPDATE SET connection_count=connection_count+1,
                          bytes_in=bytes_in+excluded.bytes_in,
                          bytes_out=bytes_out+excluded.bytes_out,
                          allowed_count=allowed_count+excluded.allowed_count,
                          blocked_count=blocked_count+excluded.blocked_count,
                          unfiltered_count=unfiltered_count+excluded.unfiltered_count;
            """) { statement in
                try self.bindText(statement, index: 1, value: app)
                try self.bindText(statement, index: 2, value: destination)
                try self.bindText(statement, index: 3, value: self.utcDay(for: observation.observedAt))
                try self.bindInt64(statement, index: 4, value: observation.bytesIn ?? 0)
                try self.bindInt64(statement, index: 5, value: observation.bytesOut ?? 0)
                try self.bindInt64(statement, index: 6, value: observation.decision == .allowed ? 1 : 0)
                try self.bindInt64(statement, index: 7, value: observation.decision == .blocked ? 1 : 0)
                try self.bindInt64(statement, index: 8, value: observation.decision == .unfiltered ? 1 : 0)
            }
        if let version = observation.processVersion {
            try executeLocked("""
                INSERT INTO versioned_rollups(app_identity,app_version,destination_key,utc_day,connection_count,first_seen)
                VALUES (?,?,?,?,1,?)
                ON CONFLICT(app_identity,app_version,destination_key,utc_day)
                DO UPDATE SET connection_count=connection_count+1,
                              first_seen=MIN(first_seen, excluded.first_seen);
                """) { statement in
                    try self.bindText(statement, index: 1, value: app)
                    try self.bindText(statement, index: 2, value: version)
                    try self.bindText(statement, index: 3, value: destination)
                    try self.bindText(statement, index: 4, value: self.utcDay(for: observation.observedAt))
                    try self.bindDouble(statement, index: 5, value: observation.observedAt.timeIntervalSince1970)
                }
        }
    }

    /// Keeps the first team seen signing each bundle id (#372), the same
    /// first-sighting rule bundle-id rules learn their team by (#364). A
    /// later process with that id from another team never replaces it, so its
    /// own flows cannot make the app's destinations its own. Returns whether
    /// the team was new.
    private func recordSigningTeamLocked(_ observation: FlowObservation) throws -> Bool {
        guard let bundleId = observation.processBundleId, !bundleId.isEmpty,
              let team = observation.processTeamId, !team.isEmpty else { return false }
        try executeLocked("""
            INSERT OR IGNORE INTO app_signing_teams(app_identity,team_id,first_seen) VALUES (?,?,?);
            """) { statement in
                try self.bindText(statement, index: 1, value: bundleId)
                try self.bindText(statement, index: 2, value: team)
                try self.bindDouble(statement, index: 3, value: observation.observedAt.timeIntervalSince1970)
            }
        return sqlite3_changes(db) > 0
    }

    /// Three columns in the order `rawDecisionSQL` and `rollupDecisionSQL`
    /// select them.
    private func decisionCounts(_ statement: OpaquePointer?, firstIndex: Int32) -> InsightsDecisionCounts {
        InsightsDecisionCounts(allowed: Int(columnInt64(statement, index: firstIndex)),
                               blocked: Int(columnInt64(statement, index: firstIndex + 1)),
                               unfiltered: Int(columnInt64(statement, index: firstIndex + 2)))
    }

    private func addColumnIfMissingLocked(table: String, column: String,
                                          definition: String = "INTEGER NOT NULL DEFAULT 0") throws {
        var present = false
        try queryLocked("PRAGMA table_info(\(table));") { statement in
            if let name = self.columnText(statement, index: 1), name == column { present = true }
        }
        guard !present else { return }
        try execLocked("ALTER TABLE \(table) ADD COLUMN \(column) \(definition);")
    }

    private func settingLocked(_ key: String) throws -> String? {
        var statement: OpaquePointer?
        defer { if let statement { sqlite3_finalize(statement) } }
        try prepareLocked("SELECT value FROM settings WHERE key=?;", statement: &statement)
        try bindText(statement, index: 1, value: key)
        let result = sqlite3_step(statement)
        if result == SQLITE_DONE { return nil }
        guard result == SQLITE_ROW else { throw storeError(sqliteMessage()) }
        guard let value = sqlite3_column_text(statement, 0) else { throw storeError("setting value is null") }
        return String(cString: value)
    }

    private func executeLocked(_ sql: String, bind: ((OpaquePointer?) throws -> Void)? = nil) throws {
        var statement: OpaquePointer?
        defer { if let statement { sqlite3_finalize(statement) } }
        try prepareLocked(sql, statement: &statement)
        try bind?(statement)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw storeError(sqliteMessage()) }
    }

    private func prepareLocked(_ sql: String, statement: inout OpaquePointer?) throws {
        let result = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard result == SQLITE_OK else { throw storeError(sqliteMessage(code: result)) }
    }

    private func execLocked(_ sql: String) throws {
        var error: UnsafeMutablePointer<CChar>?
        let result = sqlite3_exec(db, sql, nil, nil, &error)
        guard result == SQLITE_OK else {
            let message = error.map { String(cString: $0) } ?? sqliteMessage(code: result)
            sqlite3_free(error)
            throw storeError(message)
        }
    }

    private func bindText(_ statement: OpaquePointer?, index: Int32, value: String) throws {
        guard sqlite3_bind_text(statement, index, value, -1, insightsSQLiteTransient) == SQLITE_OK else {
            throw storeError(sqliteMessage())
        }
    }

    private func bindOptionalText(_ statement: OpaquePointer?, index: Int32, value: String?) throws {
        if let value { try bindText(statement, index: index, value: value) }
        else { try bindNull(statement, index: index) }
    }

    private func bindDouble(_ statement: OpaquePointer?, index: Int32, value: Double) throws {
        guard sqlite3_bind_double(statement, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func bindInt(_ statement: OpaquePointer?, index: Int32, value: Int32) throws {
        guard sqlite3_bind_int(statement, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func bindOptionalInt64(_ statement: OpaquePointer?, index: Int32, value: Int64?) throws {
        if let value { try bindInt64(statement, index: index, value: value) }
        else { try bindNull(statement, index: index) }
    }

    private func bindInt64(_ statement: OpaquePointer?, index: Int32, value: Int64) throws {
        guard sqlite3_bind_int64(statement, index, value) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func bindNull(_ statement: OpaquePointer?, index: Int32) throws {
        guard sqlite3_bind_null(statement, index) == SQLITE_OK else { throw storeError(sqliteMessage()) }
    }

    private func secureSharedParent(_ directory: String) throws {
        var info = stat()
        guard lstat(directory, &info) == 0 else {
            throw systemError("cannot inspect shared support directory", directory)
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == expectedUID,
              (info.st_mode & 0o022) == 0 else {
            throw storeError("insecure shared support directory: \(directory)")
        }
    }

    private func secureDirectory(_ directory: String) throws {
        var info = stat()
        if lstat(directory, &info) == 0 {
            try securePath(directory, info: info, kind: S_IFDIR, mode: 0o700)
            return
        }
        guard errno == ENOENT else { throw systemError("cannot inspect Insights directory", directory) }
        try fileManager.createDirectory(atPath: directory, withIntermediateDirectories: false,
                                        attributes: [.posixPermissions: 0o700])
        try secureNewPath(directory, mode: 0o700, kind: S_IFDIR)
    }

    /// The database and every sidecar SQLite may leave next to it; a
    /// rollback journal left by a crash holds the same rows (#533).
    private static let databaseSuffixes = ["", "-wal", "-shm", "-journal"]

    private func inspectExistingDatabaseFiles() throws -> Set<String> {
        var existing = Set<String>()
        for suffix in Self.databaseSuffixes {
            let file = path + suffix
            var info = stat()
            if lstat(file, &info) == 0 {
                try securePath(file, info: info, kind: S_IFREG, mode: 0o600)
                existing.insert(file)
            } else if errno != ENOENT {
                throw systemError("cannot inspect store file", file)
            }
        }
        return existing
    }

    private func secureNewPath(_ file: String, mode: Int16, kind: mode_t? = nil) throws {
        guard chown(file, expectedUID, gid_t.max) == 0 else { throw systemError("cannot set owner", file) }
        guard chmod(file, mode_t(mode)) == 0 else { throw systemError("cannot set mode", file) }
        var info = stat()
        guard lstat(file, &info) == 0 else { throw systemError("cannot verify path", file) }
        try securePath(file, info: info, kind: kind ?? S_IFREG, mode: mode)
    }

    /// Checks `file` is a `kind` owned by the store with exactly `mode`, and
    /// removes any extended ACL entry from it (#533), or throws.
    private func securePath(_ file: String, info: stat, kind: mode_t, mode: Int16) throws {
        guard (info.st_mode & S_IFMT) == kind,
              info.st_uid == expectedUID,
              (info.st_mode & 0o7777) == mode_t(mode) else {
            throw storeError("insecure owner, type, or mode: \(file)")
        }
        // chmod leaves ACL entries in place, and one (set directly or
        // inherited from the folder) would still let others read (#533).
        if let reason = PrivateFileACL.clear(file) { throw storeError("\(reason): \(file)") }
    }

    private func verifyDatabaseFilesLocked() throws {
        for suffix in Self.databaseSuffixes {
            let file = path + suffix
            var info = stat()
            if lstat(file, &info) == 0 {
                try securePath(file, info: info, kind: S_IFREG, mode: 0o600)
            } else if errno != ENOENT {
                throw systemError("cannot inspect database companion", file)
            }
        }
    }

    private func sqliteMessage(code: Int32? = nil) -> String {
        if let db { return String(cString: sqlite3_errmsg(db)) }
        return "sqlite error\(code.map { " (code \($0))" } ?? "")"
    }

    private func utcDay(for date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: date)
    }

    private func storeError(_ message: String) -> NSError {
        NSError(domain: "InsightsStore", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    /// A failed system call on `file`, with the system's own reason (#631).
    /// `code` defaults to `errno` as it stands at the call, so call this
    /// straight after the call that failed.
    private func systemError(_ message: String, _ file: String, code: Int32 = errno) -> NSError {
        storeError("\(message): \(file) (\(String(cString: strerror(code))))")
    }
}

// MARK: - Bounded read API
//
// Every query here is paginated and every range is bounded by the caller's
// validated `InsightsQuery`. A year of rollups is never materialised: rows are
// aggregated by SQLite and one page at a time is handed back.
//
// Nothing in this section re-validates the CONTENT of stored rows. Bounds are
// enforced on the request and on the encoded payload; judging stored content on
// the way out is what hid every rule from the user in #57.
extension InsightsStore {
    /// Raw events carry per-flow detail for 14 days. Older ranges can only be
    /// answered by the daily rollups.
    private static func source(for query: InsightsQuery, now: Date) -> InsightsDataSource {
        query.since >= now.addingTimeInterval(-InsightsLimits.rawRetention) ? .rawEvents : .dailyRollups
    }

    private static let appIdentitySQL = "COALESCE(NULLIF(process_bundle_id,''), process_path)"
    /// Allowed, blocked and unfiltered counts over raw events (#447). Rows
    /// with no recorded decision fall in none of them.
    private static let rawDecisionSQL =
        "COALESCE(SUM(decision = 'allowed'),0), COALESCE(SUM(decision = 'blocked'),0), COALESCE(SUM(decision = 'unfiltered'),0)"
    private static let rollupDecisionSQL =
        "COALESCE(SUM(allowed_count),0), COALESCE(SUM(blocked_count),0), COALESCE(SUM(unfiltered_count),0)"
    /// The hostname the app asked for when one was recorded, otherwise the
    /// address it connected to. A flow to port 53 is a lookup: its hostname is
    /// the name being looked up and its address is the resolver, so it counts
    /// as a contact with the resolver, never with the name (#167). Rows
    /// recorded before that rule are read the same way.
    private static let destinationSQL =
        "CASE WHEN remote_port <> 53 AND remote_host <> '' AND remote_host <> remote_ip THEN remote_host ELSE remote_ip END"

    /// The raw events recorded after the first page's history line (`?3`)
    /// whose day falls in the range (`?1` to `?2`), keyed the way
    /// `rollupLocked` rolled each one up. Lookups were never rolled up, so
    /// they are left out here too.
    private static let lateFlowsSQL = """
        SELECT \(appIdentitySQL) AS app,
               freesnitch_rollup_destination(remote_host, remote_ip) AS destination,
               process_version AS version,
               strftime('%Y-%m-%d', observed_at, 'unixepoch') AS day,
               COALESCE(bytes_in,0) AS bytes_in, COALESCE(bytes_out,0) AS bytes_out, decision, observed_at
        FROM flow_observations
        WHERE flow_observations.rowid > ?3 AND remote_port <> 53
        """

    /// The daily rollups of the range as the list's first page read them.
    /// Every flow is counted into its day's rollup as it is recorded, and
    /// today's (or a late batch's) totals keep growing while a list is paged.
    /// So whatever was recorded after the first page's history line is taken
    /// back out, and the pages after it rank and count the rows exactly as the
    /// first one did, instead of a row that grew moving into the rows already
    /// loaded and being skipped (#752). A pair recorded only after the line is
    /// left out until the list is reloaded. The first page reads up to the
    /// last row there is, so nothing is taken out of it.
    /// Binds `?1`/`?2` (the days) and `?3` (the line): `bindDayRange`.
    private static let pinnedDailyRollupsSQL = """
        (SELECT r.app_identity AS app_identity, r.destination_key AS destination_key, r.utc_day AS utc_day,
                r.connection_count - COALESCE(l.connections,0) AS connection_count,
                MAX(r.bytes_in - COALESCE(l.bytes_in,0), 0) AS bytes_in,
                MAX(r.bytes_out - COALESCE(l.bytes_out,0), 0) AS bytes_out,
                MAX(r.allowed_count - COALESCE(l.allowed,0), 0) AS allowed_count,
                MAX(r.blocked_count - COALESCE(l.blocked,0), 0) AS blocked_count,
                MAX(r.unfiltered_count - COALESCE(l.unfiltered,0), 0) AS unfiltered_count
         FROM daily_rollups AS r
         LEFT JOIN (SELECT app, destination, day, COUNT(*) AS connections,
                           SUM(bytes_in) AS bytes_in, SUM(bytes_out) AS bytes_out,
                           SUM(decision = 'allowed') AS allowed, SUM(decision = 'blocked') AS blocked,
                           SUM(decision = 'unfiltered') AS unfiltered
                    FROM (\(lateFlowsSQL))
                    WHERE day >= ?1 AND day <= ?2
                    GROUP BY app, destination, day) AS l
           ON l.app = r.app_identity AND l.destination = r.destination_key AND l.day = r.utc_day
         WHERE r.utc_day >= ?1 AND r.utc_day <= ?2
           AND r.connection_count - COALESCE(l.connections,0) > 0) AS daily_rollups
        """

    /// The same for the per-version rollups behind New Since Update (#752).
    /// That list also orders rows by the time each was first seen, and a late
    /// flow carrying an earlier time lowers it. Where a late flow is what set
    /// it, the time is read back from the events the first page could see,
    /// within that one day; if those were trimmed meanwhile, the stored time
    /// is kept.
    private static let pinnedVersionedRollupsSQL = """
        (SELECT r.app_identity AS app_identity, r.app_version AS app_version,
                r.destination_key AS destination_key, r.utc_day AS utc_day,
                r.connection_count - COALESCE(l.connections,0) AS connection_count,
                CASE WHEN r.first_seen IS NOT NULL AND l.first_seen IS NOT NULL AND l.first_seen <= r.first_seen
                     THEN COALESCE((SELECT MIN(f.observed_at) FROM flow_observations AS f
                                    WHERE f.observed_at >= CAST(strftime('%s', r.utc_day) AS REAL)
                                      AND f.observed_at < CAST(strftime('%s', r.utc_day) AS REAL) + 86400
                                      AND f.rowid <= ?3 AND f.remote_port <> 53
                                      AND f.process_version = r.app_version
                                      AND COALESCE(NULLIF(f.process_bundle_id,''), f.process_path) = r.app_identity
                                      AND freesnitch_rollup_destination(f.remote_host, f.remote_ip) = r.destination_key),
                                   r.first_seen)
                     ELSE r.first_seen END AS first_seen
         FROM versioned_rollups AS r
         LEFT JOIN (SELECT app, version, destination, day, COUNT(*) AS connections, MIN(observed_at) AS first_seen
                    FROM (\(lateFlowsSQL))
                    WHERE version IS NOT NULL AND day >= ?1 AND day <= ?2
                    GROUP BY app, version, destination, day) AS l
           ON l.app = r.app_identity AND l.version = r.app_version
              AND l.destination = r.destination_key AND l.day = r.utc_day
         WHERE r.utc_day >= ?1 AND r.utc_day <= ?2
           AND r.connection_count - COALESCE(l.connections,0) > 0) AS versioned_rollups
        """

    func report(for request: InsightsQuery, now: Date = Date()) throws -> InsightsReport {
        try request.validate(now: now)
        return try onQueue {
            // A first page reads everything recorded so far and says how far
            // that was; the pages after it read no further (#576).
            let recordedThrough = try request.recordedThrough ?? lastRowLocked(in: "flow_observations")
            // No Name hides an address once a DNS answer named it, so the
            // answers are read only as far as the first page read them.
            let namesRecordedThrough = try request.namesRecordedThrough ?? lastRowLocked(in: request.kind == .log ? "dns_lookups" : "dns_mappings")
            let query = InsightsQuery(kind: request.kind,
                                      appIdentity: request.appIdentity,
                                      destinationKey: request.destinationKey,
                                      excludesLookups: request.excludesLookups,
                                      since: request.since,
                                      until: request.until,
                                      limit: request.limit,
                                      offset: request.offset,
                                      recordedThrough: recordedThrough,
                                      namesRecordedThrough: namesRecordedThrough,
                                      log: request.log)
            // Single requests are only in the raw events, whatever the range.
            let source = query.kind == .log ? .rawEvents : Self.source(for: query, now: now)
            let recording = try recordingEnabledLocked()
            let page: (apps: [InsightsAppSummary],
                       destinations: [InsightsDestinationSummary],
                       unresolved: [InsightsUnresolvedDestination],
                       proposals: [InsightsProposedRule],
                       findings: [InsightsBehaviourFinding],
                       overview: InsightsOverview?,
                       hasMore: Bool)
            var incomplete = false
            var rowsRead: Int?
            var log: [InsightsLogEntry] = []
            switch query.kind {
            case .apps:
                let result = try appsLocked(query, source: source)
                page = (result.rows, [], [], [], [], nil, result.hasMore)
            case .destinations:
                let result = try destinationsLocked(query, source: source)
                page = ([], result.rows, [], [], [], nil, result.hasMore)
            case .unresolved:
                let result = try unresolvedLocked(query, source: source)
                page = ([], [], result.rows, [], [], nil, result.hasMore)
            case .proposals:
                let result = try proposalsLocked(query, source: source)
                page = ([], [], [], result.rows, [], nil, result.hasMore)
                rowsRead = result.rowsRead
            case .findings:
                let result = try findingsLocked(query, source: source)
                page = ([], [], [], [], result.rows, nil, result.hasMore)
                incomplete = result.incomplete
            case .log:
                let result = try logLocked(query)
                log = result.rows
                page = ([], [], [], [], [], nil, result.hasMore)
            case .overview:
                page = ([], [], [], [], [], try overviewLocked(recordingEnabled: recording), false)
            }
            return InsightsReport(kind: query.kind,
                                  generatedAt: now,
                                  rangeStart: query.since,
                                  rangeEnd: query.until,
                                  source: source,
                                  recordingEnabled: recording,
                                  limit: query.limit,
                                  offset: query.offset,
                                  hasMore: page.hasMore,
                                  apps: page.apps,
                                  destinations: page.destinations,
                                  unresolved: page.unresolved,
                                  proposals: page.proposals,
                                  findings: page.findings,
                                  overview: page.overview,
                                  log: log,
                                  destinationKey: query.destinationKey,
                                  incomplete: incomplete,
                                  recordedThrough: recordedThrough,
                                  namesRecordedThrough: namesRecordedThrough,
                                  rowsRead: rowsRead)
        }
    }

    /// SQLite gives each new row a rowid past the highest one in the table,
    /// so a row recorded after this is past it, however late it arrived or
    /// whatever time it carries. An update keeps a row's rowid. The line
    /// covers rows added, not rows removed: compacting the store (VACUUM)
    /// may renumber the rows, and the size trim and the 14-day prune delete
    /// the oldest rows, which can sit inside the range being paged. Either
    /// brings back the old shift for that one list until it is reloaded.
    /// `table` is a fixed name from the caller, never input.
    private func lastRowLocked(in table: String) throws -> Int64 {
        var last: Int64 = 0
        try queryLocked("SELECT COALESCE(MAX(rowid),0) FROM \(table);") { statement in
            last = self.columnInt64(statement, index: 0)
        }
        return last
    }

    // MARK: Apps

    private func appsLocked(_ query: InsightsQuery,
                            source: InsightsDataSource) throws -> (rows: [InsightsAppSummary], hasMore: Bool) {
        var rows: [InsightsAppSummary] = []
        // With a destination, the same list narrowed to the apps that reached
        // it, so a shared address names every app behind it in any range
        // (#435). Bound, never spliced into the SQL. From No Name, the same
        // test as that row's own count: flows that carried a name (lookups
        // to a resolver among them) are left out. From the Apps tab they
        // stay, matching its own counts (#167).
        let destination = query.destinationKey
        switch source {
        case .rawEvents:
            let sql = """
                SELECT \(Self.appIdentitySQL) AS app,
                       MAX(process_name), MAX(process_bundle_id), MAX(process_path),
                       COUNT(DISTINCT \(Self.destinationSQL)),
                       COUNT(*), COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(observed_at),
                       \(Self.rawDecisionSQL)
                FROM flow_observations
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ?
                  \(destination == nil ? "" : "AND \(Self.destinationSQL) = ?")
                  \(destination != nil && query.excludesLookups == true ? "AND (remote_host = '' OR remote_host = remote_ip)" : "")
                GROUP BY app
                HAVING app <> ''
                ORDER BY COUNT(*) DESC, app ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                if let destination { try self.bindText(statement, index: 4, value: destination) }
                try self.bindPage(statement, query: query, firstIndex: destination == nil ? 4 : 5)
            }) { statement in
                guard let identity = self.columnText(statement, index: 0), !identity.isEmpty else { return }
                rows.append(InsightsAppSummary(
                    appIdentity: identity,
                    displayName: self.columnText(statement, index: 1) ?? Self.fallbackName(for: identity),
                    processBundleId: self.columnText(statement, index: 2),
                    processPath: self.columnText(statement, index: 3),
                    destinationCount: Int(self.columnInt64(statement, index: 4)),
                    connectionCount: Int(self.columnInt64(statement, index: 5)),
                    bytesIn: self.columnInt64(statement, index: 6),
                    bytesOut: self.columnInt64(statement, index: 7),
                    lastSeen: self.columnDate(statement, index: 8),
                    decisions: self.decisionCounts(statement, firstIndex: 9)))
            }
        case .dailyRollups:
            let sql = """
                SELECT app_identity, COUNT(DISTINCT destination_key), SUM(connection_count),
                       COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(utc_day),
                       \(Self.rollupDecisionSQL)
                FROM \(Self.pinnedDailyRollupsSQL)
                \(destination == nil ? "" : "WHERE destination_key = ?")
                GROUP BY app_identity
                ORDER BY SUM(connection_count) DESC, app_identity ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindDayRange(statement, query: query)
                if let destination { try self.bindText(statement, index: 4, value: destination) }
                try self.bindPage(statement, query: query, firstIndex: destination == nil ? 4 : 5)
            }) { statement in
                guard let identity = self.columnText(statement, index: 0), !identity.isEmpty else { return }
                rows.append(InsightsAppSummary(
                    appIdentity: identity,
                    displayName: Self.fallbackName(for: identity),
                    processBundleId: identity.hasPrefix("/") ? nil : identity,
                    processPath: identity.hasPrefix("/") ? identity : nil,
                    destinationCount: Int(self.columnInt64(statement, index: 1)),
                    connectionCount: Int(self.columnInt64(statement, index: 2)),
                    bytesIn: self.columnInt64(statement, index: 3),
                    bytesOut: self.columnInt64(statement, index: 4),
                    lastSeen: self.columnText(statement, index: 5).flatMap(self.date(fromUTCDay:)),
                    decisions: self.decisionCounts(statement, firstIndex: 6)))
            }
        }
        return trim(rows, limit: query.limit)
    }

    // MARK: Destinations

    private func destinationsLocked(_ query: InsightsQuery,
                                    source: InsightsDataSource) throws -> (rows: [InsightsDestinationSummary], hasMore: Bool) {
        guard let app = query.appIdentity else { return ([], false) }
        var raw: [(key: String, ip: String?, count: Int, bytesIn: Int64, bytesOut: Int64, lastSeen: Date?,
                   decisions: InsightsDecisionCounts)] = []
        switch source {
        case .rawEvents:
            let sql = """
                -- remote_ip is a bare column on purpose: with exactly one MAX()
                -- in the query, SQLite takes it from the row of the latest
                -- observation, so a name shows the address it was last
                -- reached at. MAX(remote_ip) was a text maximum (#167).
                SELECT \(Self.destinationSQL) AS dest, remote_ip,
                       COUNT(*), COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(observed_at),
                       \(Self.rawDecisionSQL)
                FROM flow_observations
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ? AND \(Self.appIdentitySQL) = ?
                GROUP BY dest
                HAVING dest <> ''
                ORDER BY COUNT(*) DESC, dest ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                try self.bindText(statement, index: 4, value: app)
                try self.bindPage(statement, query: query, firstIndex: 5)
            }) { statement in
                guard let key = self.columnText(statement, index: 0), !key.isEmpty else { return }
                raw.append((key,
                            self.columnText(statement, index: 1),
                            Int(self.columnInt64(statement, index: 2)),
                            self.columnInt64(statement, index: 3),
                            self.columnInt64(statement, index: 4),
                            self.columnDate(statement, index: 5),
                            self.decisionCounts(statement, firstIndex: 6)))
            }
        case .dailyRollups:
            let sql = """
                SELECT destination_key, SUM(connection_count),
                       COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(utc_day),
                       \(Self.rollupDecisionSQL)
                FROM \(Self.pinnedDailyRollupsSQL)
                WHERE app_identity = ?
                GROUP BY destination_key
                ORDER BY SUM(connection_count) DESC, destination_key ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindDayRange(statement, query: query)
                try self.bindText(statement, index: 4, value: app)
                try self.bindPage(statement, query: query, firstIndex: 5)
            }) { statement in
                guard let key = self.columnText(statement, index: 0), !key.isEmpty else { return }
                raw.append((key,
                            nil,
                            Int(self.columnInt64(statement, index: 1)),
                            self.columnInt64(statement, index: 2),
                            self.columnInt64(statement, index: 3),
                            self.columnText(statement, index: 4).flatMap(self.date(fromUTCDay:)),
                            self.decisionCounts(statement, firstIndex: 5)))
            }
        }

        var rows: [InsightsDestinationSummary] = []
        rows.reserveCapacity(raw.count)
        for entry in raw {
            rows.append(InsightsDestinationSummary(
                appIdentity: app,
                destinationKey: entry.key,
                resolvedDomain: try resolvedDomainLocked(key: entry.key, remoteIP: entry.ip),
                remoteIP: entry.ip?.isEmpty == false ? entry.ip : (PFHostValidator.kind(for: entry.key) == .ip ? entry.key : nil),
                connectionCount: entry.count,
                bytesIn: entry.bytesIn,
                bytesOut: entry.bytesOut,
                otherAppCount: try otherAppCountLocked(destination: entry.key, excluding: app, query: query, source: source),
                lastSeen: entry.lastSeen,
                decisions: entry.decisions))
        }
        return trim(rows, limit: query.limit)
    }

    /// Co-occurrence only: how many OTHER apps reached the same destination in
    /// the same range. It reports what was observed and claims nothing else.
    private func otherAppCountLocked(destination: String,
                                     excluding app: String,
                                     query: InsightsQuery,
                                     source: InsightsDataSource) throws -> Int {
        var count = 0
        switch source {
        case .rawEvents:
            let sql = """
                SELECT COUNT(DISTINCT \(Self.appIdentitySQL))
                FROM flow_observations
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ?
                  AND \(Self.destinationSQL) = ? AND \(Self.appIdentitySQL) <> ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                try self.bindText(statement, index: 4, value: destination)
                try self.bindText(statement, index: 5, value: app)
            }) { statement in
                count = Int(self.columnInt64(statement, index: 0))
            }
        case .dailyRollups:
            let sql = """
                SELECT COUNT(DISTINCT app_identity)
                FROM \(Self.pinnedDailyRollupsSQL)
                WHERE destination_key = ? AND app_identity <> ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindDayRange(statement, query: query)
                try self.bindText(statement, index: 4, value: destination)
                try self.bindText(statement, index: 5, value: app)
            }) { statement in
                count = Int(self.columnInt64(statement, index: 0))
            }
        }
        return count
    }

    // MARK: Unresolved addresses

    private func unresolvedLocked(_ query: InsightsQuery,
                                  source: InsightsDataSource) throws -> (rows: [InsightsUnresolvedDestination], hasMore: Bool) {
        var rows: [InsightsUnresolvedDestination] = []
        switch source {
        case .rawEvents:
            let sql = """
                SELECT remote_ip, COUNT(*), COUNT(DISTINCT \(Self.appIdentitySQL)),
                       COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(observed_at)
                FROM flow_observations
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ?
                  AND remote_ip <> ''
                  AND (remote_host = '' OR remote_host = remote_ip)
                  AND NOT EXISTS (SELECT 1 FROM dns_mappings WHERE dns_mappings.ip = flow_observations.remote_ip
                                  AND dns_mappings.rowid <= ?)
                GROUP BY remote_ip
                ORDER BY COUNT(*) DESC, remote_ip ASC
                LIMIT ? OFFSET ?;
                """
            var pending: [(ip: String, count: Int, apps: Int, bytesIn: Int64, bytesOut: Int64, lastSeen: Date?)] = []
            try queryLocked(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                try self.bindInt64(statement, index: 4, value: query.namesRecordedThrough ?? Int64.max)
                try self.bindPage(statement, query: query, firstIndex: 5)
            }) { statement in
                guard let ip = self.columnText(statement, index: 0), !ip.isEmpty else { return }
                pending.append((ip,
                                Int(self.columnInt64(statement, index: 1)),
                                Int(self.columnInt64(statement, index: 2)),
                                self.columnInt64(statement, index: 3),
                                self.columnInt64(statement, index: 4),
                                self.columnDate(statement, index: 5)))
            }
            for entry in pending {
                rows.append(InsightsUnresolvedDestination(
                    remoteIP: entry.ip,
                    connectionCount: entry.count,
                    appCount: entry.apps,
                    appNames: try unresolvedAppNamesLocked(ip: entry.ip, query: query),
                    bytesIn: entry.bytesIn,
                    bytesOut: entry.bytesOut,
                    lastSeen: entry.lastSeen))
            }
        case .dailyRollups:
            let sql = """
                SELECT destination_key, SUM(connection_count), COUNT(DISTINCT app_identity),
                       COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0), MAX(utc_day)
                FROM \(Self.pinnedDailyRollupsSQL)
                WHERE NOT EXISTS (SELECT 1 FROM dns_mappings WHERE dns_mappings.ip = daily_rollups.destination_key
                                  AND dns_mappings.rowid <= ?)
                GROUP BY destination_key
                HAVING freesnitch_is_address(destination_key)
                ORDER BY SUM(connection_count) DESC, destination_key ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindDayRange(statement, query: query)
                try self.bindInt64(statement, index: 4, value: query.namesRecordedThrough ?? Int64.max)
                try self.bindPage(statement, query: query, firstIndex: 5)
            }) { statement in
                // A rollup key is a name when one was known; the HAVING above
                // keeps only addresses, so the page is cut after them (#784).
                guard let key = self.columnText(statement, index: 0), !key.isEmpty else { return }
                rows.append(InsightsUnresolvedDestination(
                    remoteIP: key,
                    connectionCount: Int(self.columnInt64(statement, index: 1)),
                    appCount: Int(self.columnInt64(statement, index: 2)),
                    appNames: [],
                    bytesIn: self.columnInt64(statement, index: 3),
                    bytesOut: self.columnInt64(statement, index: 4),
                    lastSeen: self.columnText(statement, index: 5).flatMap(self.date(fromUTCDay:))))
            }
        }
        return trim(rows, limit: query.limit)
    }

    private func unresolvedAppNamesLocked(ip: String, query: InsightsQuery) throws -> [String] {
        var names: [String] = []
        let sql = """
            SELECT DISTINCT process_name FROM flow_observations
            WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ? AND remote_ip = ?
            ORDER BY process_name ASC LIMIT ?;
            """
        try queryLocked(sql, bind: { statement in
            try self.bindRawRange(statement, query: query)
            try self.bindText(statement, index: 4, value: ip)
            try self.bindInt(statement, index: 5, value: Int32(InsightsLimits.maxUnresolvedAppNames))
        }) { statement in
            if let name = self.columnText(statement, index: 0), !name.isEmpty { names.append(name) }
        }
        return names
    }

    // MARK: Proposals

    private func proposalsLocked(_ query: InsightsQuery,
                                 source: InsightsDataSource) throws -> (rows: [InsightsProposedRule], hasMore: Bool, rowsRead: Int) {
        var candidates: [(app: String, name: String?, bundle: String?, path: String?,
                          key: String, ip: String?, count: Int, lastSeen: Date?)] = []
        // Some pairs read below make no suggestion (no app, no destination,
        // or neither a name nor an address). Whether more follow and where
        // the next page starts are counted in pairs read, not suggestions
        // made, so a dropped pair neither ends paging nor makes the next
        // page read this one's pairs again (#777). The query reads one pair
        // past the page only to tell whether more follow.
        var read = 0
        switch source {
        case .rawEvents:
            let sql = """
                SELECT \(Self.appIdentitySQL) AS app, MAX(process_name), MAX(process_bundle_id), MAX(process_path),
                       \(Self.destinationSQL) AS dest, MAX(remote_ip), COUNT(*), MAX(observed_at)
                FROM flow_observations
                -- A proposal is a block suggestion, and one against the DNS
                -- server an app uses would cut its lookups (#167).
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ? AND remote_port <> 53
                GROUP BY app, dest
                ORDER BY COUNT(*) DESC, app ASC, dest ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                try self.bindPage(statement, query: query, firstIndex: 4)
            }) { statement in
                read += 1
                guard read <= query.limit,
                      let app = self.columnText(statement, index: 0), !app.isEmpty,
                      let key = self.columnText(statement, index: 4), !key.isEmpty else { return }
                candidates.append((app,
                                   self.columnText(statement, index: 1),
                                   self.columnText(statement, index: 2),
                                   self.columnText(statement, index: 3),
                                   key,
                                   self.columnText(statement, index: 5),
                                   Int(self.columnInt64(statement, index: 6)),
                                   self.columnDate(statement, index: 7)))
            }
        case .dailyRollups:
            let sql = """
                SELECT app_identity, destination_key, SUM(connection_count), MAX(utc_day)
                FROM \(Self.pinnedDailyRollupsSQL)
                GROUP BY app_identity, destination_key
                ORDER BY SUM(connection_count) DESC, app_identity ASC, destination_key ASC
                LIMIT ? OFFSET ?;
                """
            try queryLocked(sql, bind: { statement in
                try self.bindDayRange(statement, query: query)
                try self.bindPage(statement, query: query, firstIndex: 4)
            }) { statement in
                read += 1
                guard read <= query.limit,
                      let app = self.columnText(statement, index: 0), !app.isEmpty,
                      let key = self.columnText(statement, index: 1), !key.isEmpty else { return }
                candidates.append((app,
                                   nil,
                                   app.hasPrefix("/") ? nil : app,
                                   app.hasPrefix("/") ? app : nil,
                                   key,
                                   nil,
                                   Int(self.columnInt64(statement, index: 2)),
                                   self.columnText(statement, index: 3).flatMap(self.date(fromUTCDay:))))
            }
        }

        var rows: [InsightsProposedRule] = []
        rows.reserveCapacity(candidates.count)
        for candidate in candidates {
            let domain = try resolvedDomainLocked(key: candidate.key, remoteIP: candidate.ip)
            let address = candidate.ip?.isEmpty == false
                ? candidate.ip
                : (PFHostValidator.kind(for: candidate.key) == .ip ? candidate.key : nil)
            // An address-pinned proposal is only offered when no name was ever
            // seen. With neither a name nor a usable address there is nothing
            // a rule could match, so no proposal is made at all.
            guard domain != nil || address != nil else { continue }
            rows.append(InsightsProposedRule(
                appIdentity: candidate.app,
                appDisplayName: candidate.name ?? Self.fallbackName(for: candidate.app),
                processBundleId: candidate.bundle?.isEmpty == false ? candidate.bundle : nil,
                processPath: candidate.path?.isEmpty == false ? candidate.path : nil,
                domain: domain,
                remoteIP: address,
                connectionCount: candidate.count,
                otherAppCount: try otherAppCountLocked(destination: candidate.key,
                                                       excluding: candidate.app,
                                                       query: query,
                                                       source: source),
                lastSeen: candidate.lastSeen))
        }
        // Breadth first: a destination several apps reach is the one worth
        // looking at, and the page itself is already bounded.
        let ordered = rows.sorted {
            if $0.otherAppCount != $1.otherAppCount { return $0.otherAppCount > $1.otherAppCount }
            if $0.connectionCount != $1.connectionCount { return $0.connectionCount > $1.connectionCount }
            if $0.appIdentity != $1.appIdentity { return $0.appIdentity < $1.appIdentity }
            return $0.destinationLabel < $1.destinationLabel
        }
        return (ordered, read > query.limit, min(read, query.limit))
    }

    // MARK: Prepared contact history

    /// Builds the bounded evidence set used by Alert mode. This method is only
    /// called by helper background work or a helper query, never by the
    /// extension's verdict callback.
    ///
    /// A connection FreeFirewall blocked is not evidence that the app may reach
    /// that destination (#451), and neither is one it let through without a
    /// decision (#640): an alert nobody answered, or no rules loaded yet. A
    /// pair counts only once one of its connections was allowed, or was
    /// recorded before decisions were kept (#447), so upgrading does not
    /// start asking about every known pair. Name lookups are the exception:
    /// a lookup through a DNS server the app already uses is let through
    /// unfiltered while only the boot rules are loaded, and it still makes
    /// that server known. Lookups are kept as raw events only, never rolled
    /// up, so the rollups need no such exception.
    ///
    /// This reads the whole retained history. After a recorded batch the helper
    /// calls `updatedContactSnapshot`, which gives the same answer.
    func contactSnapshot(now: Date = Date()) throws -> InsightsContactSnapshot {
        try onQueue { try readContactsLocked(now: now).snapshot(limit: maxContactCount) }
    }

    /// The same contacts as `contactSnapshot`, but reading only the flows
    /// recorded since the last call. The whole history is read again when
    /// some of it was deleted, when a contact's last evidence got too old, and
    /// after any error, so nothing stays known that the history no longer
    /// shows.
    func updatedContactSnapshot(now: Date = Date()) throws -> InsightsContactSnapshot {
        try onQueue {
            // With the clock set back, evidence that had aged out counts again.
            if var prepared = preparedContacts, now >= prepared.preparedAt {
                // Put back only when it worked, so an error leaves nothing
                // prepared.
                preparedContacts = nil
                if try addNewFlowsLocked(to: &prepared, now: now) {
                    preparedContacts = prepared
                    return prepared.snapshot(limit: maxContactCount)
                }
            }
            preparedContacts = nil
            contactRebuildCount += 1
            let prepared = try readContactsLocked(now: now)
            preparedContacts = prepared
            return prepared.snapshot(limit: maxContactCount)
        }
    }

    /// One known contact as the store spells it, in the store's order. The
    /// spelling matters: SQLite orders and tells apart text by its bytes.
    private struct ContactRow {
        let app: String
        let destination: String
        /// When the newest raw event behind it was seen, or infinity when a
        /// daily rollup backs it, which only a prune or a trim can delete.
        var lastSeen: Double

        func precedes(_ other: ContactRow) -> Bool {
            app.utf8.elementsEqual(other.app.utf8)
                ? destination.utf8.lexicographicallyPrecedes(other.destination.utf8)
                : app.utf8.lexicographicallyPrecedes(other.app.utf8)
        }
    }

    private struct PreparedContacts {
        /// Up to one more than the limit: the extra one says there are more.
        var rows: [ContactRow]
        /// `rows` without the extra one, as Alert mode compares them.
        var contacts: [InsightsContact]
        var appTeams: [String: String]
        var preparedAt: Date
        /// Recorded since, and not in `rows` yet.
        var newFlows: [UUID] = []
        var hasNewTeam = false

        func snapshot(limit: Int) -> InsightsContactSnapshot {
            InsightsContactSnapshot(contacts: contacts, appTeams: appTeams,
                                    preparedAt: preparedAt, truncated: rows.count > limit)
        }
    }

    private static let rawContactEvidenceSQL = """
        (decision IS NULL OR decision = 'allowed' OR (decision = 'unfiltered' AND remote_port = 53))
        """
    private static let rollupContactEvidenceSQL =
        "(allowed_count > 0 OR allowed_count + blocked_count + unfiltered_count < connection_count)"

    private func noteForContactsLocked(_ flows: [UUID], newTeam: Bool) {
        guard preparedContacts != nil else { return }
        preparedContacts!.newFlows += flows
        if newTeam { preparedContacts!.hasNewTeam = true }
        // Nobody asked for a long time: reading everything is cheaper by now.
        if preparedContacts!.newFlows.count > InsightsLimits.maxContactCount { preparedContacts = nil }
    }

    private func readContactsLocked(now: Date) throws -> PreparedContacts {
        var rows: [ContactRow] = []
        try queryLocked("""
            SELECT app_identity, destination, MAX(last_seen) FROM (
                SELECT \(Self.appIdentitySQL) AS app_identity, \(Self.destinationSQL) AS destination,
                       observed_at AS last_seen
                FROM flow_observations
                WHERE observed_at >= ? AND \(Self.rawContactEvidenceSQL)
                UNION ALL
                SELECT app_identity, destination_key, 9e999
                FROM daily_rollups
                WHERE \(Self.rollupContactEvidenceSQL)
            )
            WHERE app_identity <> '' AND destination <> ''
            GROUP BY app_identity, destination
            ORDER BY app_identity ASC, destination ASC
            LIMIT ?;
            """, bind: { statement in
            try self.bindDouble(statement, index: 1, value: now.timeIntervalSince1970 - InsightsLimits.rawRetention)
            try self.bindInt(statement, index: 2, value: Int32(self.maxContactCount + 1))
        }) { statement in rows.append(try self.contactRow(statement)) }
        let contacts = rows.prefix(maxContactCount).map { InsightsContact(appIdentity: $0.app, destination: $0.destination) }
        let prepared = PreparedContacts(rows: rows, contacts: contacts, appTeams: try signingTeamsLocked(), preparedAt: now)
        try prepared.snapshot(limit: maxContactCount).validate(now: now)
        return prepared
    }

    /// Adds what `prepared.newFlows` made known. Returns false when only the
    /// whole history can tell what is still known.
    private func addNewFlowsLocked(to prepared: inout PreparedContacts, now: Date) throws -> Bool {
        let cutoff = now.timeIntervalSince1970 - InsightsLimits.rawRetention
        var added: [InsightsContact] = []
        for flow in prepared.newFlows {
            // A flow counts under its raw spelling and under the one its day's
            // rollup uses, which differ when the host is another address.
            var found: [ContactRow] = []
            try queryLocked("""
                WITH flow AS (
                    SELECT \(Self.appIdentitySQL) AS app, \(Self.destinationSQL) AS destination,
                           freesnitch_rollup_destination(remote_host, remote_ip) AS rolled, observed_at
                    FROM flow_observations
                    WHERE id = ? AND \(Self.rawContactEvidenceSQL)
                ), pair AS (
                    SELECT app, destination, CASE WHEN observed_at >= ? THEN observed_at END AS observed_at FROM flow
                    UNION ALL
                    SELECT app, rolled, NULL FROM flow
                )
                SELECT app, destination, last_seen FROM (
                    SELECT app, destination,
                           CASE WHEN EXISTS(SELECT 1 FROM daily_rollups
                                            WHERE app_identity = pair.app AND destination_key = pair.destination
                                              AND \(Self.rollupContactEvidenceSQL))
                                THEN 9e999 ELSE observed_at END AS last_seen
                    FROM pair
                )
                WHERE last_seen IS NOT NULL AND app <> '' AND destination <> '';
                """, bind: { statement in
                try self.bindText(statement, index: 1, value: flow.uuidString)
                try self.bindDouble(statement, index: 2, value: cutoff)
            }) { statement in found.append(try self.contactRow(statement)) }
            for row in found {
                var low = 0
                var high = prepared.rows.count
                while low < high {
                    let middle = (low + high) / 2
                    if prepared.rows[middle].precedes(row) { low = middle + 1 } else { high = middle }
                }
                if low < prepared.rows.count, !row.precedes(prepared.rows[low]) {
                    prepared.rows[low].lastSeen = max(prepared.rows[low].lastSeen, row.lastSeen)
                    continue
                }
                guard low <= maxContactCount else { continue }
                prepared.rows.insert(row, at: low)
                if prepared.rows.count > maxContactCount + 1 { prepared.rows.removeLast() }
                guard low < maxContactCount else { continue }
                let contact = InsightsContact(appIdentity: row.app, destination: row.destination)
                prepared.contacts.insert(contact, at: low)
                if prepared.contacts.count > maxContactCount { prepared.contacts.removeLast() }
                added.append(contact)
            }
        }
        guard !prepared.rows.contains(where: { $0.lastSeen < cutoff }) else { return false }
        if prepared.hasNewTeam { prepared.appTeams = try signingTeamsLocked() }
        try InsightsContactSnapshot(contacts: added, appTeams: prepared.hasNewTeam ? prepared.appTeams : [:],
                                    preparedAt: now).validate(now: now)
        prepared.newFlows = []
        prepared.hasNewTeam = false
        prepared.preparedAt = now
        return true
    }

    private func contactRow(_ statement: OpaquePointer?) throws -> ContactRow {
        guard let app = columnText(statement, index: 0),
              let destination = columnText(statement, index: 1),
              !app.isEmpty,
              app.utf8.count <= InsightsLimits.maxPathLength,
              !destination.isEmpty,
              (PFHostValidator.kind(for: destination) == .hostname || PFHostValidator.kind(for: destination) == .ip) else {
            throw InsightsValidationError.invalidContactSnapshot("stored contact")
        }
        return ContactRow(app: app, destination: destination, lastSeen: sqlite3_column_double(statement, 2))
    }

    /// Unlike contacts, teams are not truncated: a missing team would let any
    /// signer use that app's contacts, so too many is an error and Alert mode
    /// keeps asking.
    private func signingTeamsLocked() throws -> [String: String] {
        var appTeams: [String: String] = [:]
        try queryLocked("SELECT app_identity, team_id FROM app_signing_teams LIMIT ?;", bind: { statement in
            try self.bindInt(statement, index: 1, value: Int32(self.maxContactCount + 1))
        }) { statement in
            guard let app = self.columnText(statement, index: 0),
                  let team = self.columnText(statement, index: 1) else {
                throw InsightsValidationError.invalidContactSnapshot("stored team")
            }
            appTeams[app] = team
        }
        guard appTeams.count <= maxContactCount else {
            throw InsightsValidationError.invalidContactSnapshot("appTeams")
        }
        return appTeams
    }

    // MARK: Changed-after-update findings

    private func findingsLocked(_ query: InsightsQuery,
                               source: InsightsDataSource)
        throws -> (rows: [InsightsBehaviourFinding], hasMore: Bool, incomplete: Bool) {
        // Versioned raw observations retain process names and first-seen times.
        // A year-old rollup deliberately cannot manufacture those details, so
        // it yields no finding rather than guessing an app build.
        //
        // The rows arrive ordered by app, then first seen, then destination
        // (rollups: by day, then by when each row was first seen that day),
        // which is also the order of the findings. So they are worked through
        // as they come and the read stops once the page is full (#574). A
        // fixed cap on the rows read used to drop everything past 10,000
        // pairs without a word. An app's baseline always comes before the
        // rows compared with it, so stopping early never makes an old
        // destination look new. Only if the far larger scan bound is reached
        // before the page fills is the list marked incomplete.
        let offset = min(query.offset, InsightsLimits.maxQueryOffset)
        let wanted = offset + query.limit + 1
        var produced = 0
        var page: [InsightsBehaviourFinding] = []
        var scanned = 0
        var incomplete = false

        var app: String?
        var baseline = Set<String>()
        var currentVersion: String?
        var updateVersion: String?
        var oldVersion: String?
        var seenVersions = Set<String>()

        func take(_ finding: InsightsBehaviourFinding) {
            if produced >= offset { page.append(finding) }
            produced += 1
        }

        // Returns false once nothing more is needed.
        // Every row read counts against the bound, even one skipped below,
        // so a read the SQL limit ended is always marked incomplete.
        func admit() -> Bool {
            scanned += 1
            if scanned > maxFindingsScanRows {
                incomplete = true
                return false
            }
            return true
        }

        func consume(app rowApp: String, name: String, version: String?,
                     destination: String, first: Date, count: Int) -> Bool {
            if rowApp != app {
                app = rowApp
                baseline = []
                currentVersion = nil
                updateVersion = nil
                oldVersion = nil
                seenVersions = []
            }
            if let version {
                if version != currentVersion, seenVersions.contains(version) {
                    // An older build still running after the update (#774).
                    // What it reaches was never added by the new version, so
                    // it only joins the baseline and never switches back.
                    baseline.insert(destination)
                    return produced < wanted
                }
                seenVersions.insert(version)
                if version != currentVersion {
                    if !baseline.isEmpty {
                        updateVersion = version
                        oldVersion = currentVersion
                    }
                    currentVersion = version
                }
                if let updateVersion, updateVersion == version,
                   !baseline.contains(destination) {
                    take(InsightsBehaviourFinding(
                        appIdentity: rowApp,
                        displayName: name,
                        oldVersion: oldVersion,
                        newVersion: version,
                        destination: destination,
                        firstSeen: first,
                        connectionCount: count,
                        versionKnown: true))
                }
            } else if let currentVersion, !baseline.contains(destination) {
                // An unknown build never starts or replaces a baseline. It
                // may be shown as unknown when it adds a destination after
                // a reliable build, but no version is guessed.
                take(InsightsBehaviourFinding(
                    appIdentity: rowApp,
                    displayName: name,
                    oldVersion: currentVersion,
                    newVersion: nil,
                    destination: destination,
                    firstSeen: first,
                    connectionCount: count,
                    versionKnown: false))
            }
            baseline.insert(destination)
            return produced < wanted
        }

        // One row past the bound tells a cut read from one that ended.
        let scanLimit = Int32(clamping: maxFindingsScanRows + 1)
        if source == .rawEvents {
            let sql = """
                SELECT \(Self.appIdentitySQL) AS app, MAX(process_name), process_version,
                       \(Self.destinationSQL) AS destination, MIN(observed_at), COUNT(*)
                FROM flow_observations
                WHERE observed_at >= ? AND observed_at <= ? AND flow_observations.rowid <= ?
                GROUP BY app, process_version, destination
                ORDER BY app ASC, MIN(observed_at) ASC, destination ASC
                LIMIT ?;
                """
            try queryLockedWhile(sql, bind: { statement in
                try self.bindRawRange(statement, query: query)
                try self.bindInt(statement, index: 4, value: scanLimit)
            }, whileRow: { statement in
                guard admit() else { return false }
                guard let app = self.columnText(statement, index: 0), !app.isEmpty,
                      let name = self.columnText(statement, index: 1),
                      let destination = self.columnText(statement, index: 3),
                      let first = self.columnDate(statement, index: 4) else { return true }
                return consume(app: app, name: name, version: self.columnText(statement, index: 2),
                               destination: destination, first: first,
                               count: Int(self.columnInt64(statement, index: 5)))
            })
        }
        if source == .dailyRollups {
            // A rollup row only knows its day, so two versions first seen on
            // the same day used to interleave by destination name, and an old
            // version's destination could pass for new (#739). So within a
            // day, rows come in the order they were first seen, as on the
            // raw path. A row from before that time was recorded comes first,
            // since only the older version can have such rows. Rows that tie
            // there come in the order their versions first appeared: by first
            // day, then by the first time seen on that day, and the version
            // name is the last, stable tie-break, with numbers in it compared
            // as numbers so 9.0 comes before 10.0 (#778).
            let rollupSQL = """
                WITH ranged AS (
                    SELECT app_identity, app_version, destination_key, utc_day, connection_count, first_seen
                    FROM \(Self.pinnedVersionedRollupsSQL)
                ), version_days AS (
                    SELECT app_identity, app_version, MIN(utc_day) AS first_day
                    FROM ranged
                    GROUP BY app_identity, app_version
                ), version_order AS (
                    SELECT d.app_identity, d.app_version, d.first_day,
                           (SELECT CASE WHEN COUNT(*) > COUNT(v.first_seen) THEN NULL ELSE MIN(v.first_seen) END
                            FROM ranged v
                            WHERE v.app_identity = d.app_identity AND v.app_version = d.app_version
                              AND v.utc_day = d.first_day) AS first_seen
                    FROM version_days d
                )
                SELECT r.app_identity, r.app_version, r.destination_key, MIN(r.utc_day), SUM(r.connection_count),
                       CASE WHEN COUNT(*) > COUNT(r.first_seen) THEN NULL ELSE MIN(r.first_seen) END AS row_seen
                FROM ranged r
                JOIN version_order o ON o.app_identity = r.app_identity AND o.app_version = r.app_version
                GROUP BY r.app_identity, r.app_version, r.destination_key
                ORDER BY r.app_identity ASC, MIN(r.utc_day) ASC, row_seen ASC, o.first_day ASC, o.first_seen ASC,
                         r.app_version COLLATE FS_VERSION ASC, r.destination_key ASC
                LIMIT ?;
                """
            try queryLockedWhile(rollupSQL, bind: { statement in
                try self.bindDayRange(statement, query: query)
                try self.bindInt(statement, index: 4, value: scanLimit)
            }, whileRow: { statement in
                guard admit() else { return false }
                guard let app = self.columnText(statement, index: 0), !app.isEmpty,
                      let version = self.columnText(statement, index: 1), !version.isEmpty,
                      let destination = self.columnText(statement, index: 2),
                      let day = self.columnText(statement, index: 3),
                      let first = self.date(fromUTCDay: day) else { return true }
                return consume(app: app, name: Self.fallbackName(for: app), version: version,
                               destination: destination, first: first,
                               count: Int(self.columnInt64(statement, index: 4)))
            })
        }

        // Findings are derived in memory, so the page is cut here: without the
        // offset every "next page" returned the first one again (#231).
        let trimmed = trim(page, limit: query.limit)
        return (trimmed.rows, trimmed.hasMore, incomplete)
    }

    // MARK: Log (#888)

    /// The connections and lookups that pass the filter, one SELECT each with
    /// the same columns. `branchOrder` ends each: the plain log cuts both off
    /// at the page's end, so it reads only the newest rows of each index.
    private static func logSQL(_ filter: InsightsLogFilter, branchOrder: String) -> String {
        // Only what this Mac asked for: a rule made here is for outgoing
        // connections, and a caller from outside is nobody's request.
        var connections = ["observed_at >= ?1", "observed_at <= ?2", "flow_observations.rowid <= ?3", "remote_port <> 53",
                           "direction <> 'incoming'",
                           "(remote_host <> '' OR remote_ip <> '')"]
        var lookups = ["observed_at >= ?1", "observed_at <= ?2", "id <= ?4"]
        if filter.decision != nil {
            connections.append("decision = ?5")
            lookups.append("decision = ?5")
        }
        if filter.search != nil {
            // An address is also found by the names it was looked up under,
            // and a process inside an app by that app's name: the outermost
            // .app of its path, without its folder.
            let bundle = "substr(process_path, 1, instr(process_path, '.app/') - 1)"
            let app = "replace(\(bundle), rtrim(\(bundle), replace(\(bundle), '/', '')), '')"
            let webContent = filter.searchFindsWebContent ? "OR process_path LIKE '%/com.apple.WebKit.Networking.xpc/%'" : ""
            connections.append("""
                (remote_host LIKE ?6 ESCAPE '\\' OR remote_ip LIKE ?6 ESCAPE '\\' OR process_name LIKE ?6 ESCAPE '\\'
                 OR (process_path LIKE '%.app/%' AND \(app) LIKE ?6 ESCAPE '\\') \(webContent)
                 OR remote_ip IN (SELECT ip FROM dns_mappings WHERE domain LIKE ?6 ESCAPE '\\'))
                """)
            lookups.append("domain LIKE ?6 ESCAPE '\\'")
        }
        if filter.blocklist != nil {
            // Only lookups are ever blocked by a list.
            connections.append("0")
            lookups.append("instr(char(10) || blocklists || char(10), char(10) || ?7 || char(10)) > 0")
        }
        return """
            SELECT * FROM (SELECT 'connection' AS kind, flow_observations.rowid AS row, observed_at, \(destinationSQL) AS dest,
                                  remote_ip, process_name, process_bundle_id, process_path, decision,
                                  NULL AS cause, NULL AS detail, NULL AS target, NULL AS blocklists
                           FROM flow_observations WHERE \(connections.joined(separator: " AND ")) \(branchOrder))
            UNION ALL
            SELECT * FROM (SELECT 'lookup', id AS row, observed_at, domain, NULL, NULL, NULL, NULL, decision,
                                  cause, detail, target, blocklists
                           FROM dns_lookups WHERE \(lookups.joined(separator: " AND ")) \(branchOrder))
            """
    }

    /// Binds what `logSQL` and the page use, by number. A parameter a filter
    /// left out of the SQL is simply not bound to anything.
    private func bindLog(_ statement: OpaquePointer?, query: InsightsQuery, filter: InsightsLogFilter) throws {
        let used = sqlite3_bind_parameter_count(statement)
        try bindRawRange(statement, query: query)
        try bindInt64(statement, index: 4, value: query.namesRecordedThrough ?? Int64.max)
        try bindOptionalText(statement, index: 5, value: filter.decision?.rawValue)
        let pattern = filter.search.map { search in
            "%" + search.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "%", with: "\\%")
                .replacingOccurrences(of: "_", with: "\\_") + "%"
        }
        try bindOptionalText(statement, index: 6, value: pattern)
        try bindOptionalText(statement, index: 7, value: filter.blocklist)
        try bindPage(statement, query: query, firstIndex: 8)
        if used >= 10 {
            try bindInt64(statement, index: 10, value: Int64(query.offset + query.limit + 1))
        }
    }

    private func logLocked(_ query: InsightsQuery) throws -> (rows: [InsightsLogEntry], hasMore: Bool) {
        var filter = query.log ?? InsightsLogFilter()
        filter.search = filter.search?.trimmingCharacters(in: .whitespacesAndNewlines)
        if filter.search?.isEmpty == true { filter.search = nil }
        return filter.groupedByName ? try logGroupsLocked(query, filter) : try logRowsLocked(query, filter)
    }

    private func logRowsLocked(_ query: InsightsQuery,
                               _ filter: InsightsLogFilter) throws -> (rows: [InsightsLogEntry], hasMore: Bool) {
        var rows: [InsightsLogEntry] = []
        let sql = Self.logSQL(filter, branchOrder: "ORDER BY observed_at DESC, row DESC LIMIT ?10")
            + " ORDER BY observed_at DESC, kind, row DESC LIMIT ?8 OFFSET ?9;"
        try queryLocked(sql, bind: { try self.bindLog($0, query: query, filter: filter) }) { statement in
            guard let kind = self.columnText(statement, index: 0).flatMap(InsightsLogEntry.Kind.init(rawValue:)),
                  let time = self.columnDate(statement, index: 2),
                  let key = self.columnText(statement, index: 3) else { return }
            let ip = self.columnText(statement, index: 4)
            let decision = self.columnText(statement, index: 8).flatMap(FlowDecision.init(rawValue:))
            rows.append(InsightsLogEntry(
                id: "\(kind.rawValue)-\(self.columnInt64(statement, index: 1))",
                kind: kind, time: time,
                destination: kind == .connection ? try self.resolvedDomainLocked(key: key, remoteIP: ip) ?? key : key,
                remoteIP: ip?.isEmpty == false ? ip : nil,
                appName: self.columnText(statement, index: 5),
                processBundleId: self.columnText(statement, index: 6),
                processPath: self.columnText(statement, index: 7),
                decisions: InsightsDecisionCounts(allowed: decision == .allowed ? 1 : 0,
                                                  blocked: decision == .blocked ? 1 : 0,
                                                  unfiltered: decision == .unfiltered ? 1 : 0),
                cause: self.columnText(statement, index: 9).flatMap(DNSLookupCause.init(rawValue:)),
                detail: self.columnText(statement, index: 10),
                target: self.columnText(statement, index: 11),
                blocklists: Self.listNames(self.columnText(statement, index: 12))))
        }
        return trim(rows, limit: query.limit)
    }

    private func logGroupsLocked(_ query: InsightsQuery,
                                 _ filter: InsightsLogFilter) throws -> (rows: [InsightsLogEntry], hasMore: Bool) {
        var rows: [InsightsLogEntry] = []
        // Counted per destination first, so each address is named only once,
        // then per name: an app that connects without one belongs to the row
        // of the name its address was looked up under. With one MAX() per
        // query, remote_ip is the latest row's (#167).
        let sql = """
            SELECT name, MAX(latest), SUM(requests) AS requests, SUM(allowed), SUM(blocked) AS blocked, SUM(unfiltered), remote_ip
            FROM (SELECT COALESCE(CASE WHEN freesnitch_is_address(dest) THEN
                                      (SELECT domain FROM dns_mappings WHERE ip = dest ORDER BY observed_at DESC LIMIT 1) END,
                                  dest) AS name,
                         latest, requests, allowed, blocked, unfiltered, remote_ip
                  FROM (SELECT lower(dest) AS dest, MAX(observed_at) AS latest, COUNT(*) AS requests,
                               COALESCE(SUM(decision = 'allowed'),0) AS allowed,
                               COALESCE(SUM(decision = 'blocked'),0) AS blocked,
                               COALESCE(SUM(decision = 'unfiltered'),0) AS unfiltered, remote_ip
                        FROM (\(Self.logSQL(filter, branchOrder: "")))
                        GROUP BY lower(dest)))
            GROUP BY name
            ORDER BY 5 DESC, 3 DESC, name ASC
            LIMIT ?8 OFFSET ?9;
            """
        try queryLocked(sql, bind: { try self.bindLog($0, query: query, filter: filter) }) { statement in
            guard let key = self.columnText(statement, index: 0),
                  let time = self.columnDate(statement, index: 1) else { return }
            let ip = self.columnText(statement, index: 6)
            let decisions = self.decisionCounts(statement, firstIndex: 3)
            let why = decisions.blocked > 0 ? try self.latestBlockLocked(of: key, query: query, filter: filter) : nil
            rows.append(InsightsLogEntry(
                id: "group-\(key)", kind: .group, time: time,
                destination: key,
                remoteIP: ip?.isEmpty == false ? ip : nil,
                count: Int(self.columnInt64(statement, index: 2)),
                decisions: decisions,
                cause: why?.cause, detail: why?.detail, target: why?.target, blocklists: why?.blocklists ?? []))
        }
        return trim(rows, limit: query.limit)
    }

    /// Why the latest blocked lookup of `domain` was blocked, nil when only
    /// connections to it were.
    private func latestBlockLocked(of domain: String, query: InsightsQuery, filter: InsightsLogFilter) throws
        -> (cause: DNSLookupCause?, detail: String?, target: String?, blocklists: [String])? {
        var found: (cause: DNSLookupCause?, detail: String?, target: String?, blocklists: [String])?
        try queryLocked("""
            SELECT cause, detail, target, blocklists FROM dns_lookups
            WHERE domain = ? AND observed_at >= ? AND observed_at <= ? AND id <= ? AND decision = 'blocked'
              AND (?5 IS NULL OR instr(char(10) || blocklists || char(10), char(10) || ?5 || char(10)) > 0)
            ORDER BY observed_at DESC LIMIT 1;
            """, bind: { statement in
                try self.bindText(statement, index: 1, value: domain)
                try self.bindDouble(statement, index: 2, value: query.since.timeIntervalSince1970)
                try self.bindDouble(statement, index: 3, value: query.until.timeIntervalSince1970)
                try self.bindInt64(statement, index: 4, value: query.namesRecordedThrough ?? Int64.max)
                try self.bindOptionalText(statement, index: 5, value: filter.blocklist)
            }) { statement in
            found = (self.columnText(statement, index: 0).flatMap(DNSLookupCause.init(rawValue:)),
                     self.columnText(statement, index: 1), self.columnText(statement, index: 2),
                     Self.listNames(self.columnText(statement, index: 3)))
        }
        return found
    }

    private static func listNames(_ stored: String?) -> [String] {
        (stored ?? "").split(separator: "\n").map(String.init)
    }

    // MARK: Overview

    private func overviewLocked(recordingEnabled: Bool) throws -> InsightsOverview {
        var observations = 0
        var oldest: Date?
        var newest: Date?
        var apps = 0
        var mappings = 0
        var rollups = 0
        try queryLocked("SELECT COUNT(*), MIN(observed_at), MAX(observed_at), COUNT(DISTINCT \(Self.appIdentitySQL)) FROM flow_observations;") { statement in
            observations = Int(self.columnInt64(statement, index: 0))
            oldest = self.columnDate(statement, index: 1)
            newest = self.columnDate(statement, index: 2)
            apps = Int(self.columnInt64(statement, index: 3))
        }
        try queryLocked("SELECT COUNT(*) FROM dns_mappings;") { statement in
            mappings = Int(self.columnInt64(statement, index: 0))
        }
        try queryLocked("SELECT COUNT(*) FROM daily_rollups;") { statement in
            rollups = Int(self.columnInt64(statement, index: 0))
        }
        return InsightsOverview(recordingEnabled: recordingEnabled,
                                rawObservationCount: observations,
                                dnsMappingCount: mappings,
                                rollupRowCount: rollups,
                                appCount: apps,
                                oldestObservation: oldest,
                                newestObservation: newest)
    }

    // MARK: Naming

    /// Names come from the DNS answers this Mac actually saw. There is no
    /// reverse lookup and no online lookup here, by design (D5).
    private func resolvedDomainLocked(key: String, remoteIP: String?) throws -> String? {
        if PFHostValidator.kind(for: key) == .hostname { return key }
        let address = remoteIP?.isEmpty == false ? remoteIP! : key
        guard PFHostValidator.kind(for: address) == .ip else { return nil }
        var domain: String?
        try queryLocked("SELECT domain FROM dns_mappings WHERE ip = ? ORDER BY observed_at DESC LIMIT 1;",
                        bind: { statement in try self.bindText(statement, index: 1, value: address) }) { statement in
            if let value = self.columnText(statement, index: 0), !value.isEmpty { domain = value }
        }
        return domain
    }

    // MARK: Plumbing

    private func trim<Row>(_ rows: [Row], limit: Int) -> (rows: [Row], hasMore: Bool) {
        guard rows.count > limit else { return (rows, false) }
        return (Array(rows.prefix(limit)), true)
    }

    private static func fallbackName(for identity: String) -> String {
        identity.hasPrefix("/") ? (identity as NSString).lastPathComponent : identity
    }

    /// The range and, as the third parameter, the last row the list's first
    /// page could see (#576).
    private func bindRawRange(_ statement: OpaquePointer?, query: InsightsQuery) throws {
        try bindDouble(statement, index: 1, value: query.since.timeIntervalSince1970)
        try bindDouble(statement, index: 2, value: query.until.timeIntervalSince1970)
        try bindInt64(statement, index: 3, value: query.recordedThrough ?? Int64.max)
    }

    /// The days and, as the third parameter, the last row the list's first
    /// page could see, which the pinned rollups read as `?3` (#752).
    private func bindDayRange(_ statement: OpaquePointer?, query: InsightsQuery) throws {
        try bindText(statement, index: 1, value: utcDay(for: query.since))
        try bindText(statement, index: 2, value: utcDay(for: query.until))
        try bindInt64(statement, index: 3, value: query.recordedThrough ?? Int64.max)
    }

    /// One row over the page size proves there is a next page without ever
    /// fetching it.
    private func bindPage(_ statement: OpaquePointer?, query: InsightsQuery, firstIndex: Int32) throws {
        try bindInt(statement, index: firstIndex, value: Int32(min(query.limit, InsightsLimits.maxQueryPageSize) + 1))
        try bindInt(statement, index: firstIndex + 1, value: Int32(min(query.offset, InsightsLimits.maxQueryOffset)))
    }

    private func queryLocked(_ sql: String,
                             bind: ((OpaquePointer?) throws -> Void)? = nil,
                             row: (OpaquePointer?) throws -> Void) throws {
        try queryLockedWhile(sql, bind: bind, whileRow: { statement in
            try row(statement)
            return true
        })
    }

    /// Steps until the rows end or `whileRow` returns false.
    private func queryLockedWhile(_ sql: String,
                             bind: ((OpaquePointer?) throws -> Void)? = nil,
                             whileRow: (OpaquePointer?) throws -> Bool) throws {
        var statement: OpaquePointer?
        defer { if let statement { sqlite3_finalize(statement) } }
        try prepareLocked(sql, statement: &statement)
        try bind?(statement)
        while true {
            let result = sqlite3_step(statement)
            if result == SQLITE_DONE { return }
            guard result == SQLITE_ROW else { throw storeError(sqliteMessage()) }
            if try !whileRow(statement) { return }
        }
    }

    private func columnText(_ statement: OpaquePointer?, index: Int32) -> String? {
        guard let value = sqlite3_column_text(statement, index) else { return nil }
        return String(cString: value)
    }

    private func columnInt64(_ statement: OpaquePointer?, index: Int32) -> Int64 {
        sqlite3_column_int64(statement, index)
    }

    private func columnDate(_ statement: OpaquePointer?, index: Int32) -> Date? {
        guard sqlite3_column_type(statement, index) != SQLITE_NULL else { return nil }
        let seconds = sqlite3_column_double(statement, index)
        guard seconds.isFinite, seconds > 0 else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }

    private func date(fromUTCDay day: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.date(from: day)
    }
}
