import Foundation
import SQLite3

private let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public final class RuleStore: @unchecked Sendable {
    public struct PolicyState: Sendable {
        public let mode: AppMode
        public let rules: [Rule]
        public let generation: UInt64
        /// The session that is publishing this state. `PolicyEpoch.unknown`
        /// until `beginPolicySession()` has been called, so a store that never
        /// opened a session can never claim authority over a running one.
        public let epoch: UInt64

        public init(mode: AppMode,
                    rules: [Rule],
                    generation: UInt64,
                    epoch: UInt64 = PolicyEpoch.unknown) {
            self.mode = mode
            self.rules = rules
            self.generation = generation
            self.epoch = epoch
        }
    }

    /// The outcome of opening a helper session, including whether the new
    /// epoch reached disk. The caller must be able to say so out loud rather
    /// than assume durability it does not have.
    public struct PolicySession: Sendable {
        public let epoch: UInt64
        public let generation: UInt64
        public let persisted: Bool

        public init(epoch: UInt64, generation: UInt64, persisted: Bool) {
            self.epoch = epoch
            self.generation = generation
            self.persisted = persisted
        }
    }

    public struct PolicyDraft {
        public var mode: AppMode
        public var rules: [Rule]
        /// Set to also write this mode to the active profile, in the same
        /// transaction. What is enforced is the active profile's mode.
        public var activeProfileMode: AppMode?
        /// The profile that is active while this mutation commits, read in
        /// the same critical section. A rule that belongs to "the profile the
        /// user is in" takes its name from here, so a profile switch cannot
        /// land between reading the name and storing the rule (#201).
        public internal(set) var activeProfileName: String

        public init(mode: AppMode, rules: [Rule], activeProfileName: String = Profile.defaultName) {
            self.mode = mode
            self.rules = rules
            self.activeProfileName = activeProfileName
        }

        /// Appends a rule that belongs to the profile the user is in, stamped
        /// with the profile active as this mutation commits, and returns the
        /// rule as stored.
        @discardableResult
        public mutating func appendToActiveProfile(_ rule: Rule) -> Rule {
            var stamped = rule
            stamped.profile = activeProfileName
            rules.append(stamped)
            return stamped
        }

        /// Like `appendToActiveProfile`, for a remembered alert answer: when
        /// a stored rule already decides the same thing, that rule counts one
        /// more hit instead of a copy being stored (RuleDuplicates). Returns
        /// the rule as stored, the kept one or the new one. A rule whose id is
        /// already stored (the retry of a save the firewall refused after it
        /// was written) replaces that row, so a retry never leaves two. A
        /// retry of an answer the first save merged into a stored rule names
        /// that rule in `mergedBefore` (RememberedAnswerMerges): it is
        /// returned as it is, so one answer counts one hit however often it is
        /// sent (#834).
        @discardableResult
        public mutating func rememberInActiveProfile(_ rule: Rule, at now: Date,
                                                     mergedBefore: UUID? = nil) -> Rule {
            var stamped = rule
            stamped.profile = activeProfileName
            if let index = rules.firstIndex(where: { $0.id == stamped.id }) {
                stamped = RuleSigningTeam.keepingLearnedTeam(stamped, over: rules[index])
                rules[index] = stamped
                return stamped
            }
            // Only while that rule still says what the answer says: switched
            // to another profile, turned off, expired or changed since, the
            // retry is remembered like a new answer instead of changing nothing.
            if let mergedBefore,
               let kept = rules.first(where: { $0.id == mergedBefore }),
               kept.enabled, !RuleDuplicates.isExpired(kept, at: now),
               RuleDuplicates.isCopy(stamped, of: kept) {
                return kept
            }
            if let absorbed = RuleDuplicates.absorbing(stamped, into: rules, at: now),
               let kept = absorbed.rules.first(where: { $0.id == absorbed.keptID }) {
                rules = absorbed.rules
                return kept
            }
            rules.append(stamped)
            return stamped
        }
    }

    /// Errors from SQLite itself carry this domain and, where SQLite gave one,
    /// its result code under `sqliteResultCodeKey`, so a caller can tell a busy
    /// database from a broken one without reading English text (#520).
    public static let errorDomain = "RuleStore"
    public static let sqliteResultCodeKey = "SQLiteResultCode"

    public enum PolicyStoreError: Error {
        case generationExhausted
    }

    public enum StoreError: Error, LocalizedError, Equatable, Sendable {
        case profileNotFound(String)
        case profileAlreadyExists(String)
        case cannotDeleteDefaultProfile
        case cannotRenameDefaultProfile
        case cannotDeleteLastProfile
        case blocklistNotFound(UUID)
        case blocklistAlreadyExists(String)
        case invalidBlocklistName
        case invalidBlocklistURL(String)
        case noValidBlocklistEntries
        case tooManyBlocklistEntries(Int)
        /// Reading the saved policy failed part way. Never answered with an
        /// empty or partial rule list: that would be published as a valid
        /// policy that silently dropped the user's rules (#279).
        case policyReadFailed(String)
        /// A list's hand edits could not be read. Never answered as "no
        /// edits": an edit built on that would save over the real ones, and a
        /// refresh would stop matching the names added by hand (#647).
        case blocklistEditsReadFailed(String)
        /// A change meant for the active profile arrived after another
        /// profile became active. Nothing was written: the user made the
        /// change for `expected`, not for the profile now in use (#552).
        case activeProfileChanged(expected: String, now: String)

        public var errorDescription: String? {
            switch self {
            case .profileNotFound(let name): return String(localized: "Profile “\(name)” was not found.")
            case .profileAlreadyExists(let name): return String(localized: "Profile “\(name)” already exists.")
            case .cannotDeleteDefaultProfile: return String(localized: "The default profile cannot be deleted.")
            case .cannotRenameDefaultProfile: return String(localized: "The default profile cannot be renamed.")
            case .cannotDeleteLastProfile: return String(localized: "At least one profile must remain.")
            case .blocklistNotFound(let id): return String(localized: "Blocklist “\(id.uuidString)” was not found.")
            case .blocklistAlreadyExists(let name): return String(localized: "Blocklist “\(name)” already exists.")
            case .invalidBlocklistName: return String(localized: "The blocklist name cannot be empty.")
            case .invalidBlocklistURL(let reason): return String(localized: "Invalid blocklist URL: \(reason).")
            case .noValidBlocklistEntries: return String(localized: "None of those lines is a domain name.")
            case .tooManyBlocklistEntries(let limit): return String(localized: "A hand-edited list holds at most \(limit) entries.")
            case .policyReadFailed(let reason): return String(localized: "The saved rules could not be read: \(reason)")
            case .blocklistEditsReadFailed(let reason): return String(localized: "The hand edits of this blocklist could not be read: \(reason)")
            case .activeProfileChanged(let expected, let now):
                return String(localized: "The active profile changed from “\(expected)” to “\(now)” before this was saved, so nothing was changed. Check the list for “\(now)” and switch it again if you want it there.")
            }
        }
    }

    public static let policyGenerationSettingKey = "policy_generation"
    public static let policyEpochSettingKey = "policy_epoch"
    private static let modeSettingKey = "mode"

    /// Assigned once per process by `beginPolicySession()`. Held in memory so
    /// every snapshot this session publishes carries the same epoch even if a
    /// later write to the settings table fails.
    private var sessionEpoch: UInt64 = PolicyEpoch.unknown
    /// Set when `beginPolicySession()` could not read the stored epoch. The
    /// in-memory epoch may then be lower than one an extension already holds,
    /// so no policy is handed out until the stored epoch reads again (#522).
    private var sessionEpochUnconfirmed = false

    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.rulestore")
    public let path: String

    /// How much of the saved connection list is kept (#544).
    public let connectionHistory: ConnectionHistoryLimits
    /// Inserts since the last prune was scheduled. Starts at the trigger so
    /// the first recorded connection also clears a backlog left by a version
    /// that never trimmed the table. Guarded by `queue`.
    private var connectionInsertsSincePrune: Int
    /// Counts, per list, the changes that threw away saved names other than
    /// by a download or a hand edit of single names (a new address, a reset).
    /// A download being saved in turns starts over when this moved, because
    /// what it saw in the table is gone. Guarded by `queue`.
    private var blocklistRewrites: [UUID: Int] = [:]
    /// How many names one turn of a blocklist save reads or writes. Small
    /// enough that anything else waiting on `queue` gets it within
    /// milliseconds.
    private static let blocklistReadTurn = 5_000
    private static let blocklistWriteTurn = 1_000
    /// Runs between two turns of a blocklist save, off `queue`. Only a
    /// harness sets it, to replay a change arriving at exactly that moment.
    var blocklistSaveTurnHookForTesting: (() -> Void)?
    /// The key a list's names are saved under, from the list's id. It is the
    /// id itself until the names are first dropped (`dropBlocklistNamesLocked`).
    /// Nothing for a list that is gone, so names still waiting to be cleared
    /// are never read as a list's.
    private static let blocklistNamesKey =
        "(SELECT COALESCE(names_key, id) FROM blocklists WHERE id=?)"
    /// Dropped names are being cleared. Guarded by `queue`.
    private var droppedNamesSweepScheduled = false
    /// A prune is queued or running. Guarded by `queue`.
    private var connectionPruneScheduled = false

    /// The folder, the database and its `-wal`/`-shm` files may be used only
    /// by `owner` (the helper passes root): the folder is kept at 0700, the
    /// files at 0600, all without ACL entries. Looser modes and ACL entries
    /// left by an older install or another tool are removed here; anything
    /// that cannot be made private (a link, another owner, a mode or ACL that
    /// will not change) stops the open instead of recording into a file
    /// other accounts can read (#290, #533).
    public init(path: String, owner: uid_t = geteuid(),
                connectionHistory: ConnectionHistoryLimits = .standard) throws {
        self.path = path
        self.connectionHistory = connectionHistory
        self.connectionInsertsSincePrune = connectionHistory.pruneEvery
        let dir = (path as NSString).deletingLastPathComponent
        try Self.securePrivatePath(dir, kind: S_IFDIR, mode: 0o700, owner: owner, create: true)
        for file in Self.databaseFiles(path) {
            try Self.securePrivatePath(file, kind: S_IFREG, mode: 0o600, owner: owner)
        }
        let openResult = sqlite3_open(path, &db)
        if openResult != SQLITE_OK {
            let error = Self.openError(db, result: openResult, path: path)
            if db != nil { sqlite3_close(db) }
            db = nil
            throw error
        }
        // SQLite gives the sidecar files the main file's mode, so the main
        // file is made private before WAL mode creates them.
        try Self.securePrivatePath(path, kind: S_IFREG, mode: 0o600, owner: owner)
        try setup()
        for file in Self.databaseFiles(path) {
            try Self.securePrivatePath(file, kind: S_IFREG, mode: 0o600, owner: owner)
        }
        // A quit or a failed write may have left some behind.
        queue.sync { scheduleDroppedNamesSweepLocked() }
    }

    /// Why `sqlite3_open` refused `path`, with SQLite's own message, its
    /// extended result code and, where one can be found, the system reason,
    /// so the helper's startup log names the cause instead of a bare
    /// "open failed" (#282). `handle` may be nil when SQLite could not even
    /// allocate one.
    static func openError(_ handle: OpaquePointer?, result: Int32, path: String) -> NSError {
        var reason = handle.map { String(cString: sqlite3_errmsg($0)) } ?? String(cString: sqlite3_errstr(result))
        let code = handle.map { sqlite3_extended_errcode($0) } ?? result
        // Only a refused open is about the file or folder; out of memory and
        // the like get no file reason that would point at the wrong repair.
        if code & 0xff == SQLITE_CANTOPEN, let cause = openFailureCause(path) { reason += " (\(cause))" }
        return NSError(domain: errorDomain, code: 1,
                       userInfo: [NSLocalizedDescriptionKey: "cannot open the rules database: \(reason), SQLite result \(code): \(path)",
                                  sqliteResultCodeKey: Int(code)])
    }

    /// The system's reason the database cannot be opened for writing, found
    /// by asking again without creating anything. SQLite's own
    /// `sqlite3_system_errno` is not used: on macOS it reports the last step
    /// of its fallbacks (a read-only folder reads as "No such file"), which
    /// would send the user after the wrong repair.
    private static func openFailureCause(_ path: String) -> String? {
        var info = stat()
        if lstat(path, &info) == 0 {
            let fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
            if fd < 0 { return String(cString: strerror(errno)) }
            close(fd)
            return nil
        }
        let dir = (path as NSString).deletingLastPathComponent
        if access(dir, W_OK | X_OK) != 0 { return String(cString: strerror(errno)) }
        return nil
    }

    private static func databaseFiles(_ path: String) -> [String] {
        ["", "-wal", "-shm", "-journal"].map { path + $0 }
    }

    /// Makes `file` a `kind` owned by `owner` with exactly `mode` and no
    /// extended ACL entries, or throws.
    /// A missing file is fine (SQLite creates it later) unless `create` is
    /// set, which creates a missing folder with `mode`.
    private static func securePrivatePath(_ file: String, kind: mode_t, mode: mode_t,
                                          owner: uid_t, create: Bool = false) throws {
        // Called right after the failing system call, so `errno` is still
        // the reason it failed; that reason is kept in the message (#282).
        func fail(_ reason: String, systemError: Int32 = 0) -> NSError {
            let cause = systemError == 0 ? "" : " (\(String(cString: strerror(systemError))))"
            return NSError(domain: "RuleStore", code: 2,
                           userInfo: [NSLocalizedDescriptionKey: "\(reason)\(cause): \(file)"])
        }
        var info = stat()
        if lstat(file, &info) != 0 {
            let inspectErrno = errno
            guard inspectErrno == ENOENT else { throw fail("cannot inspect", systemError: inspectErrno) }
            guard create else { return }
            do {
                try FileManager.default.createDirectory(atPath: file, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: Int(mode)])
            } catch {
                // Foundation's own text ("couldn't be saved in the folder")
                // hides the system reason; the underlying POSIX error names it.
                if let underlying = (error as NSError).userInfo[NSUnderlyingErrorKey] as? NSError,
                   underlying.domain == NSPOSIXErrorDomain {
                    throw fail("cannot create the folder", systemError: Int32(underlying.code))
                }
                throw fail("cannot create the folder (\(error.localizedDescription))")
            }
            guard lstat(file, &info) == 0 else { throw fail("cannot inspect", systemError: errno) }
        }
        guard (info.st_mode & S_IFMT) == kind else { throw fail("not a plain file or folder") }
        guard info.st_uid == owner else { throw fail("owned by another account") }
        if (info.st_mode & 0o7777) != mode {
            guard chmod(file, mode) == 0 else { throw fail("cannot restrict mode", systemError: errno) }
            guard lstat(file, &info) == 0,
                  (info.st_mode & S_IFMT) == kind,
                  info.st_uid == owner,
                  (info.st_mode & 0o7777) == mode else { throw fail("mode did not change") }
        }
        // The mode alone does not make it private: an ACL entry, set here or
        // inherited from the folder above, can still let others read (#533).
        if let reason = PrivateFileACL.clear(file) { throw fail(reason) }
    }

    /// Called once the database is really closed. Only `closeForTesting` sets it.
    private var closedHookForTesting: (() -> Void)?

    deinit {
        guard db != nil else { return }
        if sqlite3_close(db) == SQLITE_OK { closedHookForTesting?() }
    }

    /// Lets go of `store` and returns once its database is closed. Setting the
    /// last reference to nil is not enough before opening the same file again:
    /// a turn running on `queue` holds the store too, and then closes it there,
    /// so the next open can find the database locked (#924). Stops the harness
    /// if something else still holds the store.
    static func closeForTesting(_ store: inout RuleStore?) {
        guard store != nil else { return }
        let closed = DispatchSemaphore(value: 0)
        store?.closedHookForTesting = { closed.signal() }
        store = nil
        guard closed.wait(timeout: .now() + 60) == .success else {
            fatalError("the store did not close: something still holds it")
        }
    }

    private func setup() throws {
        let ddl = """
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            process_bundle_id TEXT,
            process_path TEXT,
            process_name TEXT,
            remote_host TEXT,
            remote_ip TEXT,
            remote_port INTEGER,
            direction TEXT,
            action TEXT,
            scope TEXT,
            priority INTEGER,
            profile TEXT,
            group_name TEXT,
            notes TEXT,
            enabled INTEGER,
            temporary INTEGER,
            created_at REAL,
            expires_at REAL,
            last_used_at REAL,
            hit_count INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_rules_profile ON rules(profile);
        CREATE INDEX IF NOT EXISTS idx_rules_process ON rules(process_path);
        CREATE INDEX IF NOT EXISTS idx_rules_host ON rules(remote_host);

        CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY,
            pid INTEGER,
            process_name TEXT,
            process_path TEXT,
            process_bundle_id TEXT,
            local_port INTEGER,
            remote_host TEXT,
            remote_ip TEXT,
            remote_port INTEGER,
            direction TEXT,
            status TEXT,
            protocol_name TEXT,
            bytes_in INTEGER,
            bytes_out INTEGER,
            country TEXT,
            country_code TEXT,
            latitude REAL,
            longitude REAL,
            first_seen REAL,
            last_seen REAL
        );
        CREATE INDEX IF NOT EXISTS idx_conn_status ON connections(status);
        CREATE INDEX IF NOT EXISTS idx_conn_pid ON connections(pid);
        CREATE INDEX IF NOT EXISTS idx_conn_last_seen ON connections(last_seen DESC);

        CREATE TABLE IF NOT EXISTS profiles (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE,
            mode TEXT,
            icon TEXT,
            is_active INTEGER
        );

        CREATE TABLE IF NOT EXISTS blocklists (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE,
            url TEXT,
            enabled INTEGER,
            last_updated REAL,
            entry_count INTEGER
        );

        CREATE TABLE IF NOT EXISTS profile_blocklists (
            profile_name TEXT NOT NULL,
            blocklist_id TEXT NOT NULL,
            PRIMARY KEY(profile_name, blocklist_id)
        );

        -- What a blocklist actually contains, so the question "is this domain
        -- on a list" can be answered without pulling a list into the GUI (#79).
        -- Kept on disk rather than in the helper's memory: the bundled lists
        -- run to hundreds of thousands of names.
        CREATE TABLE IF NOT EXISTS blocklist_entries (
            blocklist_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            PRIMARY KEY(blocklist_id, domain)
        );
        CREATE INDEX IF NOT EXISTS idx_blocklist_entries_domain
            ON blocklist_entries(domain);

        -- Keys in blocklist_entries whose names no list uses any more. They
        -- are cleared a few at a time, because clearing a million names at
        -- once held up everything else (#864).
        CREATE TABLE IF NOT EXISTS dropped_blocklist_names (
            names_key TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS profile_network_bindings (
            id TEXT PRIMARY KEY,
            profile_name TEXT NOT NULL,
            gateway_mac TEXT NOT NULL UNIQUE,
            created_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );

        CREATE TABLE IF NOT EXISTS ip_feed_copies (
            feed_id TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            entries TEXT NOT NULL
        );
        """
        try exec(ddl)
        try addRuleTeamColumnIfMissing()
        try addConnectionLocalAddressColumnIfMissing()
        try addBlocklistColumnsIfMissing()
        try seedProfiles()
        try seedBlocklists()
        try migrateLegacyRuleProfiles()
        try seedDefaultProfileBlocklists()
        try removeOrphanedBlocklistDataOnce()
        try moveDeadBundledBlocklistURLsOnce()
        try dropUnreadWildcardEntriesOnce()
        try normalizeActiveProfile()
    }

    /// Deleting a list used to leave its names and hand edits behind (#204).
    /// Clear what earlier versions left, once: `deleteBlocklist` takes care of
    /// both itself now, so later opens have nothing to find.
    private func removeOrphanedBlocklistDataOnce() throws {
        guard getSettingLocked("blocklist_orphans_removed") == nil else { return }
        try exec("BEGIN IMMEDIATE;")
        do {
            try exec("DELETE FROM blocklist_entries WHERE upper(blocklist_id) NOT IN (SELECT upper(COALESCE(names_key, id)) FROM blocklists);")
            try exec("""
            DELETE FROM settings WHERE substr(key, 1, 16)='blocklist_edits_'
                AND upper(substr(key, 17)) NOT IN (SELECT upper(id) FROM blocklists);
            """)
            try setSettingLocked("blocklist_orphans_removed", "1")
            try exec("COMMIT;")
        } catch {
            try? exec("ROLLBACK;")
            throw error
        }
    }

    /// Bundled list addresses that went dead upstream, and where each list
    /// lives now. A list is seeded only when its name is missing, so changing
    /// the seed fixed new installs only and every earlier database kept
    /// fetching the dead address (#698). URLhaus retired its hostfile (410
    /// since 2026-10-21); malware-filter builds the same hosts from the
    /// URLhaus API every 12 hours. HaGeZi's GitHub hosts file is a 404 since
    /// 2026-08-01 (45160e55 moved the seed to the GitLab mirror).
    static let movedBundledBlocklistURLs: [(from: String, to: String)] = [
        ("https://urlhaus.abuse.ch/downloads/hostfile/",
         "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"),
        ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/light.txt",
         "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/light.txt")
    ]

    /// Point lists still on a dead bundled address at its replacement, once.
    /// Only a URL that is still exactly the old one moves: a list the user
    /// pointed elsewhere or added with another address is left alone. The
    /// names and hand edits stay until the next download from the new
    /// address replaces the names, and the old address's failure is cleared
    /// because it no longer describes the list.
    private func moveDeadBundledBlocklistURLsOnce() throws {
        guard try readSettingLocked("blocklist_dead_urls_moved") == nil else { return }
        try exec("BEGIN IMMEDIATE;")
        do {
            for move in Self.movedBundledBlocklistURLs {
                try execute("UPDATE blocklists SET url=?, last_error=NULL WHERE url=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, move.to, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, move.from, -1, SQLITE_TRANSIENT)
                }
            }
            try setSettingLocked("blocklist_dead_urls_moved", "1")
            try exec("COMMIT;")
        } catch {
            try? exec("ROLLBACK;")
            throw error
        }
    }

    /// Earlier versions saved names with a `*` that never matched a lookup,
    /// without the options that narrowed them: `||*.top^$denyallow=good.top`
    /// was saved as `*.top`. Now that `*.top` blocks everything below top,
    /// such a leftover would block more than its line says until the next
    /// good download, so they go once (#866). None of them blocked anything,
    /// and the next download brings back the ones that should.
    private func dropUnreadWildcardEntriesOnce() throws {
        guard try readSettingLocked("blocklist_wildcards_reread") == nil else { return }
        try exec("BEGIN IMMEDIATE;")
        do {
            try exec("""
            UPDATE blocklists SET entry_count=(SELECT COUNT(*) FROM blocklist_entries
                WHERE blocklist_id=COALESCE(blocklists.names_key, blocklists.id) AND instr(domain, '*')=0)
                WHERE COALESCE(names_key, id) IN (SELECT blocklist_id FROM blocklist_entries WHERE instr(domain, '*')>0);
            """)
            try exec("DELETE FROM blocklist_entries WHERE instr(domain, '*')>0;")
            try setSettingLocked("blocklist_wildcards_reread", "1")
            try exec("COMMIT;")
        } catch {
            try? exec("ROLLBACK;")
            throw error
        }
    }

    private func seedProfiles() throws {
        let defaults: [Profile] = [
            // A fresh install learns quietly instead of training the user to
            // reflexively click Allow through dozens of first-run prompts.
            // Insights says plainly that Silent Allow blocks nothing (D9).
            Profile(name: "default", mode: .silentAllow, icon: "shield", isActive: true),
            Profile(name: "home", mode: .silentAllow, icon: "house"),
            Profile(name: "public-wifi", mode: .alert, icon: "wifi.exclamationmark"),
            Profile(name: "lockdown", mode: .silentDeny, icon: "lock.shield")
        ]
        for p in defaults { try insertProfileIfMissing(p) }
    }

    private func seedBlocklists() throws {
        let defaults: [BlocklistInfo] = [
            BlocklistInfo(name: "1Hosts (Lite)", url: "https://o0.pages.dev/Lite/hosts.txt"),
            BlocklistInfo(name: "OISD (small)", url: "https://small.oisd.nl/"),
            BlocklistInfo(name: "StevenBlack unified", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
            BlocklistInfo(name: "AdGuard DNS", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
            // HaGeZi deprecated the hosts format on 2026-08-01 and the GitHub
            // repository is gone, so the old raw.githubusercontent URL is a 404.
            // The GitLab mirror still publishes daily, in Adblock syntax, which
            // BlocklistManager already parses.
            BlocklistInfo(name: "HaGeZi Multi Light", url: "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/light.txt"),
            // The URLhaus hostfile answers 410 since 2026-10-21. The malware-filter
            // mirror is built from the URLhaus API every 12 hours, in 0.0.0.0 hosts
            // format, which BlocklistManager already parses.
            BlocklistInfo(name: "URLhaus", url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"),
            BlocklistInfo(name: "Anti-PopAds", url: "https://raw.githubusercontent.com/Yhonay/antipopads/master/hosts"),
            BlocklistInfo(name: "Peter Lowe", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext")
        ]
        for var b in defaults {
            // A bundled list re-added after a delete or rename must not come
            // back on an address that is known dead (#698).
            if let move = Self.movedBundledBlocklistURLs.first(where: { $0.from == b.url }) { b.url = move.to }
            try insertBlocklistIfMissing(b)
        }
    }

    /// The signing team a bundle-id rule is bound to (#364). Older databases
    /// get the column empty: their rules learn the team the first time their
    /// app is seen (`RuleSigningTeam.learn`, run by the helper's `learnSigningTeams`). It is appended, so `SELECT *` reads
    /// it at index 20.
    private func addRuleTeamColumnIfMissing() throws {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(rules);", -1, &stmt, nil) == SQLITE_OK else {
            throw NSError(domain: "RuleStore", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "could not read the rules table's columns"])
        }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if text(stmt, 1) == "process_team_id" { return }
        }
        try exec("ALTER TABLE rules ADD COLUMN process_team_id TEXT;")
    }

    /// The socket's local address (#469), appended like `process_team_id`, so
    /// `SELECT * FROM connections` reads it at index 20. Older rows keep it
    /// empty and count as one socket per local port, as before.
    private func addConnectionLocalAddressColumnIfMissing() throws {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(connections);", -1, &stmt, nil) == SQLITE_OK else {
            throw NSError(domain: "RuleStore", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "could not read the connections table's columns"])
        }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if text(stmt, 1) == "local_address" { return }
        }
        try exec("ALTER TABLE connections ADD COLUMN local_address TEXT;")
    }

    /// Why each list's last download failed (#513). Older databases get the
    /// column empty, which reads as "no failure known" until the next download.
    /// `names_key` is where the list's names are saved, empty for "under the
    /// list's own id", which is where older versions put them (#864).
    private func addBlocklistColumnsIfMissing() throws {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(blocklists);", -1, &stmt, nil) == SQLITE_OK else {
            throw NSError(domain: "RuleStore", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "could not read the blocklists table's columns"])
        }
        var missing = ["last_error", "names_key"]
        while sqlite3_step(stmt) == SQLITE_ROW {
            let column = text(stmt, 1)
            missing.removeAll { $0 == column }
        }
        for column in missing { try exec("ALTER TABLE blocklists ADD COLUMN \(column) TEXT;") }
    }

    /// Rules written before profiles became real used `default` for the one
    /// global rule set. Migrate those rows once so the seeded `default` place
    /// profile can remain a real, independently editable profile.
    private func migrateLegacyRuleProfiles() throws {
        guard try readSettingLocked("profiles_rules_migrated") == nil else { return }
        try exec("UPDATE rules SET profile='\(Profile.alwaysName)' WHERE profile IS NULL OR profile='' OR profile='default';")
        try setSettingLocked("profiles_rules_migrated", "1")
    }

    /// Preserve the old all-enabled blocklist behavior for the seeded profiles
    /// only on the first profile-selection migration. Later edits are never
    /// overwritten on startup.
    private func seedDefaultProfileBlocklists() throws {
        guard try readSettingLocked("profiles_blocklists_seeded") == nil else { return }
        var blocklistIDs: [String] = []
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        // Seed from what is enabled today, so an upgrade preserves the lists
        // the user already chose instead of switching everything back on.
        guard sqlite3_prepare_v2(db, "SELECT id FROM blocklists WHERE enabled=1;", -1, &stmt, nil) == SQLITE_OK else { return }
        while sqlite3_step(stmt) == SQLITE_ROW {
            blocklistIDs.append(text(stmt, 0))
        }
        for profile in [Profile.defaultName, "home", "public-wifi", "lockdown"] {
            for id in blocklistIDs {
                try execute("INSERT OR IGNORE INTO profile_blocklists(profile_name,blocklist_id) VALUES(?,?);") { statement in
                    sqlite3_bind_text(statement, 1, profile, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(statement, 2, id, -1, SQLITE_TRANSIENT)
                }
            }
        }
        try setSettingLocked("profiles_blocklists_seeded", "1")
    }

    private func normalizeActiveProfile() throws {
        var activeCount = 0
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        if sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM profiles WHERE is_active=1;", -1, &stmt, nil) == SQLITE_OK,
           sqlite3_step(stmt) == SQLITE_ROW {
            activeCount = Int(sqlite3_column_int(stmt, 0))
        }
        guard activeCount == 1 else {
            try exec("UPDATE profiles SET is_active=0;")
            try execute("UPDATE profiles SET is_active=1 WHERE name=?;") { statement in
                sqlite3_bind_text(statement, 1, Profile.defaultName, -1, SQLITE_TRANSIENT)
            }
            return
        }
    }

    private func insertProfileIfMissing(_ p: Profile) throws {
        let sql = "INSERT OR IGNORE INTO profiles(id,name,mode,icon,is_active) VALUES (?,?,?,?,?);"
        try execute(sql) { stmt in
            sqlite3_bind_text(stmt, 1, p.id.uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, p.name, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 3, p.mode.rawValue, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 4, p.icon, -1, SQLITE_TRANSIENT)
            sqlite3_bind_int(stmt, 5, p.isActive ? 1 : 0)
        }
    }

    private func insertBlocklistIfMissing(_ b: BlocklistInfo) throws {
        let sql = "INSERT OR IGNORE INTO blocklists(id,name,url,enabled,last_updated,entry_count) VALUES (?,?,?,?,?,?);"
        try execute(sql) { stmt in
            sqlite3_bind_text(stmt, 1, b.id.uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, b.name, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 3, b.url, -1, SQLITE_TRANSIENT)
            sqlite3_bind_int(stmt, 4, b.enabled ? 1 : 0)
            if let d = b.lastUpdated { sqlite3_bind_double(stmt, 5, d.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 5) }
            sqlite3_bind_int(stmt, 6, Int32(b.entryCount))
        }
    }

    private func exec(_ sql: String) throws {
        try queue.sync { try execLocked(sql) }
    }

    private func execLocked(_ sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &err)
        if rc != SQLITE_OK {
            let msg = err.map { String(cString: $0) } ?? "unknown"
            sqlite3_free(err)
            throw NSError(domain: Self.errorDomain, code: 2,
                          userInfo: [NSLocalizedDescriptionKey: msg, Self.sqliteResultCodeKey: Int(rc)])
        }
    }

    /// SQLite's last error on this connection, with its result code, so a
    /// caller can tell a busy database from a broken one (#520).
    private func sqliteErrorLocked(code: Int) -> NSError {
        NSError(domain: Self.errorDomain, code: code,
                userInfo: [NSLocalizedDescriptionKey: String(cString: sqlite3_errmsg(db)),
                           Self.sqliteResultCodeKey: Int(sqlite3_errcode(db))])
    }

    private func execute(_ sql: String, _ bind: (OpaquePointer?) -> Void) throws {
        try queue.sync { try executeLocked(sql, bind) }
    }

    private func executeLocked(_ sql: String, _ bind: (OpaquePointer?) -> Void) throws {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw sqliteErrorLocked(code: 3)
        }
        bind(stmt)
        let rc = sqlite3_step(stmt)
        if rc != SQLITE_DONE && rc != SQLITE_ROW {
            throw sqliteErrorLocked(code: 4)
        }
    }

    private func setSettingLocked(_ key: String, _ value: String) throws {
        try executeLocked("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?);") { stmt in
            sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, value, -1, SQLITE_TRANSIENT)
        }
    }

    private func getSettingLocked(_ key: String) -> String? {
        try? readSettingLocked(key)
    }

    /// One setting, nil when the row is missing, or a thrown error when the
    /// query fails. The policy reads use this: a failed read answered as nil
    /// published generation 0 and Silent Allow, and the next change wrote
    /// generation 1 over the real value (#522).
    private func readSettingLocked(_ key: String) throws -> String? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT value FROM settings WHERE key=?;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT)
        switch sqlite3_step(stmt) {
        case SQLITE_ROW:
            // The whole stored value, by its byte length: a value with a NUL
            // in it must not be cut short at that NUL into something that
            // reads as empty (#654).
            guard let p = sqlite3_column_text(stmt, 0) else { return "" }
            let bytes = UnsafeBufferPointer(start: p, count: Int(sqlite3_column_bytes(stmt, 0)))
            return String(decoding: bytes, as: UTF8.self)
        case SQLITE_DONE: return nil
        default: throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    /// The epoch every snapshot of this session carries. When the session
    /// opened without reading the stored epoch, it is read again here: until
    /// that works the policy read throws, and once it works the session moves
    /// past the stored epoch, so nothing goes out under an epoch an extension
    /// already outranks (#522).
    private func publishableSessionEpochLocked() throws -> UInt64 {
        guard sessionEpochUnconfirmed else { return sessionEpoch }
        let stored = UInt64(try readSettingLocked(Self.policyEpochSettingKey) ?? "") ?? PolicyEpoch.unknown
        if stored >= sessionEpoch {
            sessionEpoch = PolicyEpoch.next(after: stored)
        }
        // Saved only outside a transaction: one that rolls back would undo the
        // save, so inside one the epoch stays unconfirmed and the next read
        // outside it saves it. A failed write degrades as in
        // `beginPolicySession()`: the next helper may share this epoch and be
        // compared by generation alone.
        if sqlite3_get_autocommit(db) != 0 {
            try? setSettingLocked(Self.policyEpochSettingKey, String(sessionEpoch))
            sessionEpochUnconfirmed = false
        }
        return sessionEpoch
    }

    private func storedPolicyGenerationLocked() throws -> UInt64 {
        UInt64(try readSettingLocked(Self.policyGenerationSettingKey) ?? "") ?? 0
    }

    /// Opens a new helper session: advances the persisted epoch, and makes the
    /// policy generation durable even when nothing has ever mutated policy.
    ///
    /// The machine in #70 had no `policy_generation` row at all, so a restarted
    /// helper published generation zero against an extension still holding
    /// eight. Writing the floor here means a restart can never rewind the
    /// generation inside one epoch, and advancing the epoch means a restart is
    /// recognised as the owner returning rather than as a stale client.
    ///
    /// The epoch advances in memory whether or not the write succeeds. An
    /// unwritable database therefore degrades to two sessions sharing an epoch,
    /// which is exactly the generation-only comparison older builds performed,
    /// and never to a session that is silently outranked by its predecessor.
    @discardableResult
    public func beginPolicySession() -> PolicySession {
        queue.sync {
            // An epoch that cannot be read is not written over: the stored one
            // may be higher than the first epoch this session falls back to.
            var persisted = true
            var storedEpoch = PolicyEpoch.unknown
            do {
                storedEpoch = UInt64(try readSettingLocked(Self.policyEpochSettingKey) ?? "") ?? PolicyEpoch.unknown
            } catch {
                persisted = false
            }
            let epoch = PolicyEpoch.next(after: storedEpoch)
            sessionEpoch = epoch
            sessionEpochUnconfirmed = !persisted
            if persisted {
                do {
                    try setSettingLocked(Self.policyEpochSettingKey, String(epoch))
                } catch {
                    persisted = false
                }
            }
            // Same for the generation: a failed read is not a missing row, and
            // the floor below must not write 0 over the real value (#522).
            var generation: UInt64 = 0
            do {
                generation = try storedPolicyGenerationLocked()
                try persistPolicyGenerationLocked(atLeast: generation)
            } catch {
                persisted = false
            }
            return PolicySession(epoch: epoch, generation: generation, persisted: persisted)
        }
    }

    /// Makes a generation durable outside `mutatePolicy`, so every value the
    /// helper has already published survives a restart of that helper.
    public func recordPolicyGeneration(atLeast generation: UInt64) throws {
        try queue.sync { try persistPolicyGenerationLocked(atLeast: generation) }
    }

    /// Writes the generation row when it is missing or lower than `generation`.
    /// Never lowers a stored value: this is a floor, not an assignment.
    private func persistPolicyGenerationLocked(atLeast generation: UInt64) throws {
        let stored = UInt64(try readSettingLocked(Self.policyGenerationSettingKey) ?? "")
        guard let stored else {
            try setSettingLocked(Self.policyGenerationSettingKey, String(generation))
            return
        }
        guard stored < generation else { return }
        try setSettingLocked(Self.policyGenerationSettingKey, String(generation))
    }

    public func policyState() throws -> PolicyState {
        try queue.sync { try policyStateLocked() }
    }

    /// The policy that should actually be enforced: the active profile's
    /// strictness plus exactly two rule layers, Always and that profile.
    /// The generation is the same committed policy generation, so existing
    /// snapshot gating is unchanged.
    ///
    /// Throws when the rules or the active profile cannot be read, instead of
    /// returning a policy that is missing them (#279).
    public func activePolicyState() throws -> PolicyState {
        try queue.sync { try activePolicyStateLocked() }
    }

    private func activePolicyStateLocked() throws -> PolicyState {
        let generation = try storedPolicyGenerationLocked()
        guard let profile = try readActiveProfileLocked() else {
            // No profile at all: the Always layer only, never every
            // profile's rules (issue #184).
            return PolicyState(mode: try policyStateLocked().mode,
                               rules: try readRulesLocked(profile: Profile.alwaysName),
                               generation: generation,
                               epoch: try publishableSessionEpochLocked())
        }
        return PolicyState(mode: profile.mode,
                           rules: try layeredRulesLocked(profileName: profile.name),
                           generation: generation,
                           epoch: try publishableSessionEpochLocked())
    }

    public func profilePolicy(named name: String) throws -> ProfilePolicy {
        try queue.sync {
            guard let profile = try profileLocked(named: name) else {
                throw StoreError.profileNotFound(name)
            }
            return try profilePolicyLocked(profile)
        }
    }

    public func activeProfilePolicy() throws -> ProfilePolicy {
        try queue.sync {
            guard let profile = try readActiveProfileLocked() else {
                throw StoreError.profileNotFound(Profile.defaultName)
            }
            return try profilePolicyLocked(profile)
        }
    }

    /// The active profile's policy, or nil when no profile is active. A read
    /// that fails throws: it is not the same as no active profile.
    private func activeProfilePolicyLocked() throws -> ProfilePolicy? {
        try readActiveProfileLocked().map { try profilePolicyLocked($0) }
    }

    /// Fails a profile's policy read on purpose. Only the profiles harness
    /// sets it, to replay a read that fails in the middle of a switch (#517).
    var profilePolicyReadFaultForTesting: ((String) throws -> Void)?

    private func profilePolicyLocked(_ profile: Profile) throws -> ProfilePolicy {
        try profilePolicyReadFaultForTesting?(profile.name)
        return ProfilePolicy(profile: profile,
                      alwaysRules: try readRulesLocked(profile: Profile.alwaysName),
                      profileRules: try readRulesLocked(profile: profile.name),
                      selectedBlocklistIDs: try profileBlocklistIDsLocked(profileName: profile.name))
    }

    /// Applies one complete mode/rule mutation and its generation in a single
    /// SQLite transaction. The helper owns the closure, so a reload can
    /// validate the complete batch before this method commits anything.
    @discardableResult
    public func mutatePolicy(_ change: (inout PolicyDraft) throws -> Void) throws -> PolicyState {
        try queue.sync { try mutatePolicyLocked(change, returningActive: false) }
    }

    /// Commits like `mutatePolicy`, but returns the policy that is enforced
    /// afterwards: the active profile's mode with the Always rules, then that
    /// profile's rules. `mutatePolicy` returns every profile's rules, and
    /// publishing that to pf and the DNS proxy enforced profiles that are not
    /// active (issue #184). Both are read in one critical section, so a
    /// profile switch cannot land between the commit and the read.
    public func mutateActivePolicy(_ change: (inout PolicyDraft) throws -> Void) throws -> PolicyState {
        try queue.sync {
            try mutatePolicyLocked(change, returningActive: true)
        }
    }

    /// Returns the policy read back inside the transaction, just before it
    /// commits: the raw state, or with `returningActive` the enforced one. A
    /// read that fails there rolls the change back, so a change is never saved
    /// without the policy the caller then publishes (#279).
    private func mutatePolicyLocked(_ change: (inout PolicyDraft) throws -> Void,
                                    returningActive: Bool) throws -> PolicyState {
        // A draft built on a failed read would start from no rules, and
        // committing it would delete every saved rule (#279).
        let current = try policyStateLocked()
        var draft = PolicyDraft(mode: current.mode,
                                rules: current.rules,
                                activeProfileName: try readActiveProfileLocked()?.name ?? Profile.defaultName)
        try change(&draft)
        guard current.generation < UInt64.max else {
            throw PolicyStoreError.generationExhausted
        }
        let nextGeneration = current.generation + 1

        try execLocked("BEGIN IMMEDIATE;")
        do {
            try replaceRulesLocked(draft.rules)
            try setSettingLocked(Self.modeSettingKey, draft.mode.rawValue)
            if let profileMode = draft.activeProfileMode, let profile = try readActiveProfileLocked() {
                try executeLocked("UPDATE profiles SET mode=? WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profileMode.rawValue, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, profile.id.uuidString, -1, SQLITE_TRANSIENT)
                }
            }
            try setSettingLocked(Self.policyGenerationSettingKey, String(nextGeneration))
            // Read the stored ordering back so the helper runtime and every
            // later authoritative snapshot use the same persisted rule order,
            // including priority tie-breaks. This connection already sees the
            // uncommitted writes, so this is exactly what COMMIT makes durable.
            let committed = returningActive ? try activePolicyStateLocked() : try policyStateLocked()
            try execLocked("COMMIT;")
            return committed
        } catch {
            try? execLocked("ROLLBACK;")
            throw error
        }
    }

    /// Advances the policy generation inside the caller's transaction. A
    /// profile switch, a change to the active profile, or deleting it changes
    /// the enforced policy without going through `mutatePolicy`. Republishing
    /// that under the old generation made the extension refuse it as a
    /// split-brain snapshot and stop filtering until the next rule edit (#438).
    ///
    /// Callers run this as the last step before COMMIT, so it also reads the
    /// policy the change produces. When that read fails the change rolls back:
    /// saving a profile switch whose policy cannot be published would leave the
    /// saved profile and what is enforced out of step (#279).
    private func advancePolicyGenerationLocked() throws {
        let current = try storedPolicyGenerationLocked()
        guard current < UInt64.max else { throw PolicyStoreError.generationExhausted }
        try setSettingLocked(Self.policyGenerationSettingKey, String(current + 1))
        _ = try activePolicyStateLocked()
    }

    private func policyStateLocked() throws -> PolicyState {
        // Missing means a genuinely fresh database. Existing installs retain
        // their stored choice, while a new user starts honestly in Silent
        // Allow and can move to Alert once Insights has a real picture.
        // A failed read throws instead of falling back like a fresh one (#522).
        let mode = AppMode(rawValue: try readSettingLocked(Self.modeSettingKey) ?? "") ?? .silentAllow
        let generation = try storedPolicyGenerationLocked()
        return PolicyState(mode: mode,
                           rules: try readRulesLocked(profile: nil),
                           generation: generation,
                           epoch: try publishableSessionEpochLocked())
    }

    private func replaceRulesLocked(_ rules: [Rule]) throws {
        // Callers hand in their own copy of each rule, and that copy's usage
        // counters can be older than the ones the helper has stored since
        // (#434). Keep whichever is further along. A failed counters read
        // throws, so the save rolls back instead of overwriting the stored
        // counters with the caller's older ones (#521).
        let stored = try usageCountersLocked()
        try execLocked("DELETE FROM rules;")
        for rule in rules { try upsertRuleLocked(rule, keeping: stored[rule.id]) }
    }

    public struct UsageCounters: Equatable, Sendable {
        public let hitCount: Int
        public let lastUsedAt: Date?
    }

    /// Adds matches counted by the network extension to the rules they name
    /// (#434). One transaction; rules that no longer exist are skipped. The
    /// count saturates instead of overflowing the stored 32-bit value, and
    /// the last-used time only moves forward.
    public func recordRuleHits(_ hits: [RuleHit]) throws {
        guard !hits.isEmpty else { return }
        try queue.sync {
            try execLocked("BEGIN IMMEDIATE;")
            do {
                for hit in hits {
                    try executeLocked("""
                    UPDATE rules SET
                        hit_count = MIN(COALESCE(hit_count, 0) + ?, 2147483647),
                        last_used_at = MAX(COALESCE(last_used_at, 0), ?)
                    WHERE id = ?;
                    """) { stmt in
                        sqlite3_bind_int64(stmt, 1, Int64(max(0, min(hit.count, RuleHit.maxCountPerReport))))
                        sqlite3_bind_double(stmt, 2, hit.lastMatchedAt.timeIntervalSince1970)
                        sqlite3_bind_text(stmt, 3, hit.ruleID.uuidString, -1, SQLITE_TRANSIENT)
                    }
                }
                try execLocked("COMMIT;")
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    /// Replaces the stored-counters query. Only the rule hits harness sets
    /// it, to replay a counters read that fails during a rule save (#521).
    var usageCountersQueryForTesting: String?

    /// The stored hit counts and last-used times, or a thrown error. A query
    /// that cannot be prepared, or that stops before SQLITE_DONE, is a failed
    /// read: treating it as "no stored counters" let a rule save replace the
    /// counted hits with the caller's older copy (#521).
    private func usageCountersLocked() throws -> [UUID: UsageCounters] {
        var result: [UUID: UsageCounters] = [:]
        var stmt: OpaquePointer?
        let sql = usageCountersQueryForTesting ?? "SELECT id, hit_count, last_used_at FROM rules;"
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        var rc = sqlite3_step(stmt)
        while rc == SQLITE_ROW {
            if let raw = sqlite3_column_text(stmt, 0), let ruleID = UUID(uuidString: String(cString: raw)) {
                let hits = Int(sqlite3_column_int(stmt, 1))
                let last: Date? = sqlite3_column_type(stmt, 2) == SQLITE_NULL
                    ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 2))
                result[ruleID] = UsageCounters(hitCount: hits, lastUsedAt: last)
            }
            rc = sqlite3_step(stmt)
        }
        guard rc == SQLITE_DONE else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        return result
    }

    private func upsertRuleLocked(_ incoming: Rule, keeping stored: UsageCounters? = nil) throws {
        var r = incoming
        if let stored {
            r.hitCount = max(r.hitCount, stored.hitCount)
            if let storedLast = stored.lastUsedAt, storedLast > (r.lastUsedAt ?? .distantPast) {
                r.lastUsedAt = storedLast
            }
        }
        let sql = """
        INSERT OR REPLACE INTO rules(
            id, process_bundle_id, process_path, process_name, remote_host, remote_ip,
            remote_port, direction, action, scope, priority, profile, group_name, notes,
            enabled, temporary, created_at, expires_at, last_used_at, hit_count, process_team_id
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
        """
        try executeLocked(sql) { stmt in
            sqlite3_bind_text(stmt, 1, r.id.uuidString, -1, SQLITE_TRANSIENT)
            bindOpt(stmt, 2, r.processBundleId)
            bindOpt(stmt, 3, r.processPath)
            bindOpt(stmt, 4, r.processName)
            bindOpt(stmt, 5, r.remoteHost)
            bindOpt(stmt, 6, r.remoteIP)
            if let p = r.remotePort { sqlite3_bind_int(stmt, 7, Int32(p)) } else { sqlite3_bind_null(stmt, 7) }
            sqlite3_bind_text(stmt, 8, r.direction.rawValue, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 9, r.action.rawValue, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 10, r.scope.rawValue, -1, SQLITE_TRANSIENT)
            // The transport and import validators reject a priority outside
            // Int32 (#202); clamping keeps a missed path from trapping the helper.
            sqlite3_bind_int(stmt, 11, Int32(clamping: r.priority))
            sqlite3_bind_text(stmt, 12, r.profile, -1, SQLITE_TRANSIENT)
            bindOpt(stmt, 13, r.groupName)
            bindOpt(stmt, 14, r.notes)
            sqlite3_bind_int(stmt, 15, r.enabled ? 1 : 0)
            sqlite3_bind_int(stmt, 16, r.temporary ? 1 : 0)
            sqlite3_bind_double(stmt, 17, r.createdAt.timeIntervalSince1970)
            if let e = r.expiresAt { sqlite3_bind_double(stmt, 18, e.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 18) }
            if let l = r.lastUsedAt { sqlite3_bind_double(stmt, 19, l.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 19) }
            sqlite3_bind_int(stmt, 20, Int32(clamping: max(0, r.hitCount)))
            bindOpt(stmt, 21, r.processTeamId)
        }
    }

    public func allRules(profile: String? = nil) throws -> [Rule] {
        try queue.sync { try readRulesLocked(profile: profile) }
    }

    /// Returns the only allowed allow-rule composition: Always plus one
    /// profile. Calling this for a new profile does not copy or create rules.
    public func layeredRules(profileName: String) throws -> [Rule] {
        try queue.sync {
            guard try profileLocked(named: profileName) != nil else {
                throw StoreError.profileNotFound(profileName)
            }
            return try layeredRulesLocked(profileName: profileName)
        }
    }

    public func activeLayeredRules() throws -> [Rule] {
        try queue.sync {
            guard let profile = try readActiveProfileLocked() else {
                return try readRulesLocked(profile: Profile.alwaysName)
            }
            return try layeredRulesLocked(profileName: profile.name)
        }
    }

    private func layeredRulesLocked(profileName: String) throws -> [Rule] {
        let always = try readRulesLocked(profile: Profile.alwaysName)
        guard profileName != Profile.alwaysName else { return always }
        return always + (try readRulesLocked(profile: profileName))
    }

    /// Every saved rule, or a thrown error. A query that cannot be prepared,
    /// or that stops before SQLITE_DONE, is a failed read: answering with an
    /// empty or partial list made it look like a valid policy (#279).
    private func readRulesLocked(profile: String?) throws -> [Rule] {
        var rules: [Rule] = []
        let sql: String
        if profile != nil {
            sql = "SELECT * FROM rules WHERE profile=? ORDER BY priority DESC, created_at DESC;"
        } else {
            sql = "SELECT * FROM rules ORDER BY priority DESC, created_at DESC;"
        }
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        if let profile = profile { sqlite3_bind_text(stmt, 1, profile, -1, SQLITE_TRANSIENT) }
        var rc = sqlite3_step(stmt)
        while rc == SQLITE_ROW {
            if let r = readRule(stmt) { rules.append(r) }
            rc = sqlite3_step(stmt)
        }
        guard rc == SQLITE_DONE else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        return rules
    }

    /// Every profile for display, or an empty list when they cannot be read.
    /// Anything that sends a profile back to be saved must use `profiles()`:
    /// a profile built from a failed read would save no blocklists (#522).
    public func allProfiles() -> [Profile] {
        queue.sync { (try? allProfilesLocked()) ?? [] }
    }

    /// Every profile with its blocklist selection, or a thrown error when any
    /// of it cannot be read (#522).
    public func profiles() throws -> [Profile] {
        try queue.sync { try allProfilesLocked() }
    }

    public func profile(named name: String) -> Profile? {
        queue.sync { try? profileLocked(named: name) }
    }

    public func activeProfile() -> Profile? {
        queue.sync { activeProfileLocked() }
    }

    /// The active profile's name. Reads the profiles table alone, so a failed
    /// blocklist-selection read cannot turn Work into "default" here and send
    /// an undo or a list toggle to the wrong profile (#522).
    public func activeProfileName() -> String {
        queue.sync { ((try? activeProfileNameLocked()) ?? nil) ?? Profile.defaultName }
    }

    /// The active profile's name for anything that saves to it or remembers
    /// it (an undo target, a list toggle). No active row still means the
    /// default profile; a failed read throws instead of naming it (#673).
    public func readActiveProfileName() throws -> String {
        try queue.sync { try activeProfileNameLocked() ?? Profile.defaultName }
    }

    public func createProfile(
        name: String,
        mode: AppMode = .alert,
        icon: String = "shield",
        blocklistIDs: Set<UUID> = []
    ) throws -> Profile {
        let normalizedName = try ProfileNameValidator.normalized(name)
        return try queue.sync {
            guard try profileLocked(named: normalizedName) == nil else {
                throw StoreError.profileAlreadyExists(normalizedName)
            }
            try validateBlocklistIDsLocked(blocklistIDs)
            let profile = Profile(name: normalizedName, mode: mode, icon: icon, blocklistIDs: blocklistIDs)
            try insertProfileLocked(profile)
            try replaceProfileBlocklistsLocked(profileName: normalizedName, blocklistIDs: blocklistIDs)
            return profile
        }
    }

    public func updateProfile(_ profile: Profile) throws -> Profile {
        try updateProfileAndReadActivePolicy(profile).profile
    }

    /// Commits like `updateProfile` and returns the policy enforced afterwards,
    /// read inside the same transaction. A read that fails rolls the change
    /// back, so an edit of the active profile is never saved unpublished
    /// (#517). The policy is nil only when no profile is active at all.
    public func updateProfileAndReadActivePolicy(_ profile: Profile) throws
        -> (profile: Profile, activePolicy: ProfilePolicy?) {
        let normalizedName = try ProfileNameValidator.normalized(profile.name)
        return try queue.sync {
            guard let current = try profileLocked(id: profile.id) else {
                throw StoreError.profileNotFound(profile.name)
            }
            if current.name == Profile.defaultName && normalizedName != current.name {
                throw StoreError.cannotRenameDefaultProfile
            }
            if let duplicate = try profileLocked(named: normalizedName), duplicate.id != current.id {
                throw StoreError.profileAlreadyExists(normalizedName)
            }
            try validateBlocklistIDsLocked(profile.blocklistIDs)

            try execLocked("BEGIN IMMEDIATE;")
            do {
                if current.name != normalizedName {
                    try executeLocked("UPDATE rules SET profile=? WHERE profile=?;") { stmt in
                        sqlite3_bind_text(stmt, 1, normalizedName, -1, SQLITE_TRANSIENT)
                        sqlite3_bind_text(stmt, 2, current.name, -1, SQLITE_TRANSIENT)
                    }
                    try executeLocked("UPDATE profile_network_bindings SET profile_name=? WHERE profile_name=?;") { stmt in
                        sqlite3_bind_text(stmt, 1, normalizedName, -1, SQLITE_TRANSIENT)
                        sqlite3_bind_text(stmt, 2, current.name, -1, SQLITE_TRANSIENT)
                    }
                    try executeLocked("UPDATE profile_blocklists SET profile_name=? WHERE profile_name=?;") { stmt in
                        sqlite3_bind_text(stmt, 1, normalizedName, -1, SQLITE_TRANSIENT)
                        sqlite3_bind_text(stmt, 2, current.name, -1, SQLITE_TRANSIENT)
                    }
                }
                try executeLocked("UPDATE profiles SET name=?,mode=?,icon=? WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, normalizedName, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, profile.mode.rawValue, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 3, profile.icon, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 4, profile.id.uuidString, -1, SQLITE_TRANSIENT)
                }
                try replaceProfileBlocklistsLocked(profileName: normalizedName, blocklistIDs: profile.blocklistIDs)
                let listsChanged = try syncGlobalBlocklistEnabledLocked()
                try advancePolicyGenerationLocked()
                var activePolicy = try activeProfilePolicyLocked()
                activePolicy?.appliedBlocklistsChanged = listsChanged
                try execLocked("COMMIT;")
                return (Profile(id: profile.id, name: normalizedName, mode: profile.mode, icon: profile.icon,
                                isActive: current.isActive, blocklistIDs: profile.blocklistIDs),
                        activePolicy)
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    @discardableResult
    public func deleteProfile(name: String) throws -> Profile? {
        try deleteProfileAndReadActivePolicy(name: name).replacement
    }

    /// Deletes like `deleteProfile` and returns the policy enforced afterwards,
    /// read inside the same transaction, so deleting the active profile never
    /// leaves its replacement active but unpublished (#517).
    public func deleteProfileAndReadActivePolicy(name: String) throws
        -> (replacement: Profile?, activePolicy: ProfilePolicy?) {
        let normalizedName = try ProfileNameValidator.normalized(name)
        return try queue.sync {
            guard let profile = try profileLocked(named: normalizedName) else {
                throw StoreError.profileNotFound(normalizedName)
            }
            guard profile.name != Profile.defaultName else {
                throw StoreError.cannotDeleteDefaultProfile
            }
            guard try allProfilesLocked().count > 1 else {
                throw StoreError.cannotDeleteLastProfile
            }
            let replacement = profile.isActive
                ? (try profileLocked(named: Profile.defaultName) ?? allProfilesLocked().first { $0.id != profile.id })
                : nil

            try execLocked("BEGIN IMMEDIATE;")
            do {
                try executeLocked("DELETE FROM rules WHERE profile=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profile.name, -1, SQLITE_TRANSIENT)
                }
                try executeLocked("DELETE FROM profile_blocklists WHERE profile_name=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profile.name, -1, SQLITE_TRANSIENT)
                }
                try executeLocked("DELETE FROM profile_network_bindings WHERE profile_name=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profile.name, -1, SQLITE_TRANSIENT)
                }
                try executeLocked("DELETE FROM profiles WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profile.id.uuidString, -1, SQLITE_TRANSIENT)
                }
                if let replacement {
                    try executeLocked("UPDATE profiles SET is_active=0;") { _ in }
                    try executeLocked("UPDATE profiles SET is_active=1 WHERE id=?;") { stmt in
                        sqlite3_bind_text(stmt, 1, replacement.id.uuidString, -1, SQLITE_TRANSIENT)
                    }
                }
                let listsChanged = try syncGlobalBlocklistEnabledLocked()
                try advancePolicyGenerationLocked()
                var activePolicy = try activeProfilePolicyLocked()
                activePolicy?.appliedBlocklistsChanged = listsChanged
                try execLocked("COMMIT;")
                return (replacement, activePolicy)
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    @discardableResult
    public func setActiveProfile(name: String) throws -> Profile {
        try activateProfile(name: name).profile
    }

    /// Makes a profile active and returns the policy that is enforced from
    /// then on, read inside the same transaction just before it commits. A
    /// read that fails rolls the switch back, so a profile is never saved as
    /// active without the policy the caller then publishes (#517).
    public func activateProfile(name: String) throws -> ProfilePolicy {
        let normalizedName = try ProfileNameValidator.normalized(name)
        return try queue.sync {
            guard let profile = try profileLocked(named: normalizedName) else {
                throw StoreError.profileNotFound(normalizedName)
            }
            try execLocked("BEGIN IMMEDIATE;")
            do {
                try execLocked("UPDATE profiles SET is_active=0;")
                try executeLocked("UPDATE profiles SET is_active=1 WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, profile.id.uuidString, -1, SQLITE_TRANSIENT)
                }
                let listsChanged = try syncGlobalBlocklistEnabledLocked()
                try advancePolicyGenerationLocked()
                let active = Profile(id: profile.id, name: profile.name, mode: profile.mode, icon: profile.icon,
                                     isActive: true, blocklistIDs: profile.blocklistIDs)
                var policy = try profilePolicyLocked(active)
                policy.appliedBlocklistsChanged = listsChanged
                try execLocked("COMMIT;")
                return policy
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    public func setProfileMode(name: String, mode: AppMode) throws -> Profile {
        guard let current = profile(named: name) else { throw StoreError.profileNotFound(name) }
        var updated = current
        updated.mode = mode
        return try updateProfile(updated)
    }

    /// Legacy callers receive the global enabled flag. Profile-aware callers
    /// must use `allBlocklists(forProfile:)`, which reads the selection table.
    public func allBlocklists() -> [BlocklistInfo] {
        queue.sync { allBlocklistsLocked(selectedIDs: nil) }
    }

    public func allBlocklists(forProfile profileName: String) throws -> [BlocklistInfo] {
        try queue.sync {
            guard try profileLocked(named: profileName) != nil else {
                throw StoreError.profileNotFound(profileName)
            }
            return allBlocklistsLocked(selectedIDs: try profileBlocklistIDsLocked(profileName: profileName))
        }
    }

    /// Replaces everything recorded for one list, in a single transaction, so
    /// a refresh that fails part way through cannot leave half a list behind.
    public func replaceBlocklistEntries(blocklistID: UUID, domains: [String]) throws {
        try queue.sync {
            try execLocked("BEGIN IMMEDIATE;")
            do {
                // Names for a list that is gone would never be read or removed (#204).
                guard blocklistExistsLocked(id: blocklistID) else { throw StoreError.blocklistNotFound(blocklistID) }
                try replaceBlocklistEntriesLocked(blocklistID: blocklistID, domains: domains)
                try execLocked("COMMIT;")
                scheduleDroppedNamesSweepLocked()
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    /// Caller holds `queue` and has opened a transaction.
    private func replaceBlocklistEntriesLocked(blocklistID: UUID, domains: [String]) throws {
        try dropBlocklistNamesLocked(id: blocklistID)
        try writeBlocklistEntriesLocked(id: blocklistID, names: domains, insert: true)
    }

    /// Takes every saved name away from a list at once, however many there
    /// are: the list goes on under a new, empty key, and the names under the
    /// old one are cleared later in short turns (#864). Caller holds `queue`,
    /// has opened a transaction, and calls `scheduleDroppedNamesSweepLocked`
    /// after the commit.
    private func dropBlocklistNamesLocked(id: UUID) throws {
        blocklistRewrites[id, default: 0] += 1
        try executeLocked("INSERT OR IGNORE INTO dropped_blocklist_names(names_key) SELECT COALESCE(names_key, id) FROM blocklists WHERE id=?;") { stmt in
            sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
        }
        try executeLocked("UPDATE blocklists SET names_key=? WHERE id=?;") { stmt in
            sqlite3_bind_text(stmt, 1, UUID().uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
        }
    }

    /// Clears dropped names later on `queue`, one bounded chunk per turn, so
    /// anything else waits for at most one chunk. Caller holds `queue`.
    private func scheduleDroppedNamesSweepLocked() {
        guard !droppedNamesSweepScheduled else { return }
        droppedNamesSweepScheduled = true
        queue.async { [weak self] in self?.droppedNamesSweepTurnLocked() }
    }

    /// One turn of the clearing; queues the next while names are left. A
    /// failure ends it quietly: no list reads these names, and the next drop
    /// or the next open carries on.
    private func droppedNamesSweepTurnLocked() {
        let more: Bool
        do {
            more = try clearDroppedNamesChunkLocked()
        } catch {
            PSLog.error(PSLog.helper, "clearing old blocklist names failed: \(error: error)")
            more = false
        }
        if more {
            queue.async { [weak self] in self?.droppedNamesSweepTurnLocked() }
        } else {
            droppedNamesSweepScheduled = false
        }
    }

    /// Deletes up to one chunk of dropped names. Returns whether to go on.
    private func clearDroppedNamesChunkLocked() throws -> Bool {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT names_key FROM dropped_blocklist_names LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else {
            throw sqliteErrorLocked(code: 3)
        }
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_DONE { return false }
        guard rc == SQLITE_ROW else { throw sqliteErrorLocked(code: 4) }
        let key = text(stmt, 0)
        sqlite3_reset(stmt)
        try executeLocked("""
            DELETE FROM blocklist_entries WHERE rowid IN (
                SELECT rowid FROM blocklist_entries WHERE blocklist_id=? LIMIT ?
            );
            """) { stmt in
            sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT)
            sqlite3_bind_int(stmt, 2, Int32(Self.blocklistWriteTurn))
        }
        if sqlite3_changes(db) < Self.blocklistWriteTurn {
            try executeLocked("DELETE FROM dropped_blocklist_names WHERE names_key=?;") { stmt in
                sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT)
            }
        }
        return true
    }

    /// The enabled lists that have any of `entries`, by name, for saying which
    /// list blocked a lookup (#888). Found through the index on the name, so
    /// the size of the lists doesn't matter.
    public func blocklistNames(carrying entries: [String]) -> [String] {
        guard !entries.isEmpty else { return [] }
        return queue.sync {
            var ids = Set<UUID>()
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            let marks = Array(repeating: "?", count: entries.count).joined(separator: ",")
            guard sqlite3_prepare_v2(db, "SELECT id FROM blocklists WHERE COALESCE(names_key, id) IN (SELECT blocklist_id FROM blocklist_entries WHERE domain IN (\(marks)));",
                                     -1, &stmt, nil) == SQLITE_OK else { return [] }
            for (index, entry) in entries.enumerated() {
                sqlite3_bind_text(stmt, Int32(index + 1), entry, -1, SQLITE_TRANSIENT)
            }
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let text = sqlite3_column_text(stmt, 0), let id = UUID(uuidString: String(cString: text)) { ids.insert(id) }
            }
            return allBlocklistsLocked(selectedIDs: nil).filter { $0.enabled && ids.contains($0.id) }.map(\.name)
        }
    }

    /// One bounded page of a list, optionally filtered. The caller's limit is
    /// clamped here as well as at the transport, because this is the layer that
    /// knows the query runs against hundreds of thousands of rows.
    public func blocklistEntries(blocklistID: UUID,
                                 search: String,
                                 offset: Int,
                                 limit: Int) -> (entries: [String], total: Int) {
        let bounded = min(max(limit, 1), BlocklistEntryQuery.maximumLimit)
        let start = max(offset, 0)
        let needle = String(search.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .prefix(BlocklistEntryQuery.maximumSearchLength))
        return queue.sync {
            let filtered = !needle.isEmpty
            // LIKE with an escaped pattern: a name containing % or _ must not
            // turn into a wildcard search.
            let escaped = needle
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "%", with: "\\%")
                .replacingOccurrences(of: "_", with: "\\_")
            let pattern = "%\(escaped)%"
            var total = 0
            var countSQL = "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey)"
            if filtered { countSQL += " AND domain LIKE ? ESCAPE '\\'" }
            countSQL += ";"
            var countStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, countSQL, -1, &countStmt, nil) == SQLITE_OK {
                sqlite3_bind_text(countStmt, 1, blocklistID.uuidString, -1, SQLITE_TRANSIENT)
                if filtered { sqlite3_bind_text(countStmt, 2, pattern, -1, SQLITE_TRANSIENT) }
                if sqlite3_step(countStmt) == SQLITE_ROW {
                    total = Int(sqlite3_column_int(countStmt, 0))
                }
            }
            if countStmt != nil { sqlite3_finalize(countStmt) }

            var out: [String] = []
            var sql = "SELECT domain FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey)"
            if filtered { sql += " AND domain LIKE ? ESCAPE '\\'" }
            sql += " ORDER BY domain LIMIT ? OFFSET ?;"
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                return ([], total)
            }
            var index: Int32 = 1
            sqlite3_bind_text(stmt, index, blocklistID.uuidString, -1, SQLITE_TRANSIENT)
            index += 1
            if filtered {
                sqlite3_bind_text(stmt, index, pattern, -1, SQLITE_TRANSIENT)
                index += 1
            }
            sqlite3_bind_int(stmt, index, Int32(bounded))
            index += 1
            sqlite3_bind_int(stmt, index, Int32(start))
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let c = sqlite3_column_text(stmt, 0) { out.append(String(cString: c)) }
            }
            return (out, total)
        }
    }

    public func selectedBlocklistIDs(profileName: String) throws -> Set<UUID> {
        try queue.sync {
            guard try profileLocked(named: profileName) != nil else {
                throw StoreError.profileNotFound(profileName)
            }
            return try profileBlocklistIDsLocked(profileName: profileName)
        }
    }

    public func setBlocklistEnabled(
        id: UUID,
        profileName: String,
        enabled: Bool
    ) throws {
        // One transaction, so a selection change whose global sync cannot read
        // the selection back is rolled back instead of half saved (#522).
        try inTransaction {
            try setBlocklistEnabledLocked(id: id, profileName: profileName, enabled: enabled)
        }
    }

    /// Switches a list for whichever profile is active, read in the same
    /// transaction as the write, so a profile switch in between (a network
    /// change) can never land the change on the profile just left (#552).
    /// With `expectedProfileName`, the caller saw that profile as active and
    /// meant it: if another one is active now, nothing is written and
    /// `activeProfileChanged` says so. Answers the profile that was changed.
    @discardableResult
    public func setBlocklistEnabledForActiveProfile(
        id: UUID,
        enabled: Bool,
        expectedProfileName: String? = nil
    ) throws -> String {
        try inTransaction {
            let active = try activeProfileNameLocked() ?? Profile.defaultName
            if let expectedProfileName, expectedProfileName != active {
                throw StoreError.activeProfileChanged(expected: expectedProfileName, now: active)
            }
            try setBlocklistEnabledLocked(id: id, profileName: active, enabled: enabled)
            return active
        }
    }

    private func setBlocklistEnabledLocked(id: UUID, profileName: String, enabled: Bool) throws {
        guard try profileLocked(named: profileName) != nil else {
            throw StoreError.profileNotFound(profileName)
        }
        guard blocklistExistsLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
        if enabled {
            try executeLocked("INSERT OR IGNORE INTO profile_blocklists(profile_name,blocklist_id) VALUES(?,?);") { stmt in
                sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
            }
        } else {
            try executeLocked("DELETE FROM profile_blocklists WHERE profile_name=? AND blocklist_id=?;") { stmt in
                sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
            }
        }
        try syncGlobalBlocklistEnabledLocked()
    }

    public func setProfileBlocklists(profileName: String, blocklistIDs: Set<UUID>) throws {
        try inTransaction {
            guard try profileLocked(named: profileName) != nil else {
                throw StoreError.profileNotFound(profileName)
            }
            try validateBlocklistIDsLocked(blocklistIDs)
            try replaceProfileBlocklistsLocked(profileName: profileName, blocklistIDs: blocklistIDs)
            try syncGlobalBlocklistEnabledLocked()
        }
    }

    public func addCustomBlocklist(
        name: String,
        url: String,
        enabled: Bool = true,
        profileName: String? = nil,
        allowLocalhostHTTPForInjectedTest: Bool = false
    ) throws -> BlocklistInfo {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty, cleanName.utf8.count <= 256 else {
            throw StoreError.invalidBlocklistName
        }
        do {
            _ = try BlocklistURLValidator.validate(url, allowLocalhostHTTPForInjectedTest: allowLocalhostHTTPForInjectedTest)
        } catch {
            throw StoreError.invalidBlocklistURL(error.localizedDescription)
        }
        return try inTransaction {
            if blocklistNamedLocked(cleanName) != nil {
                throw StoreError.blocklistAlreadyExists(cleanName)
            }
            if let profileName, try profileLocked(named: profileName) == nil {
                throw StoreError.profileNotFound(profileName)
            }
            let blocklist = BlocklistInfo(name: cleanName, url: url, enabled: enabled)
            try insertBlocklistLocked(blocklist)
            if let profileName, enabled {
                try executeLocked("INSERT INTO profile_blocklists(profile_name,blocklist_id) VALUES(?,?);") { stmt in
                    sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, blocklist.id.uuidString, -1, SQLITE_TRANSIENT)
                }
            }
            try syncGlobalBlocklistEnabledLocked()
            return blocklistLocked(id: blocklist.id) ?? blocklist
        }
    }

    public func updateBlocklistURL(
        id: UUID,
        url: String,
        allowLocalhostHTTPForInjectedTest: Bool = false
    ) throws -> BlocklistInfo {
        do {
            _ = try BlocklistURLValidator.validate(url, allowLocalhostHTTPForInjectedTest: allowLocalhostHTTPForInjectedTest)
        } catch {
            throw StoreError.invalidBlocklistURL(error.localizedDescription)
        }
        return try queue.sync {
            guard var current = blocklistLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
            guard current.url != url else { return current }
            let handAdded = try blocklistEditsLocked(id: id).added
            // What was saved came from the old source. A failed download keeps
            // blocking what is saved (#252), so the old names must go now or
            // they would keep blocking under a source that never listed them.
            // The hand edits stay: they belong to the list, not to its source.
            // One transaction with the address change, so a download landing
            // in between can never pair either source's names with the other
            // address (#529).
            try execLocked("BEGIN IMMEDIATE;")
            do {
                // A failure of the old address says nothing about the new one.
                try executeLocked("UPDATE blocklists SET url=?, last_error=NULL WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, url, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                try replaceBlocklistEntriesLocked(blocklistID: id, domains: handAdded)
                let count = Set(handAdded).count
                try executeLocked("UPDATE blocklists SET entry_count=? WHERE id=?;") { stmt in
                    sqlite3_bind_int(stmt, 1, Int32(count))
                    sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                try execLocked("COMMIT;")
                scheduleDroppedNamesSweepLocked()
                current.url = url
                current.entryCount = count
                return current
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    // MARK: - Hand edits to a blocklist (#97)

    /// What the user changed about this list, on top of whatever its source
    /// says. Stored beside the list, so a refresh cannot quietly discard it.
    /// Throws when the edits cannot be read: that is not the same as a list
    /// nobody edited (#647).
    public func blocklistEdits(id: UUID) throws -> BlocklistEdits {
        try queue.sync { try blocklistEditsLocked(id: id) }
    }

    /// A missing or cleared row is no edits. A query that fails throws, so an
    /// add or remove built on it rolls back instead of saving the one new
    /// change over every earlier edit (#647).
    private func blocklistEditsLocked(id: UUID) throws -> BlocklistEdits {
        // A row that does not decode is damaged, not empty: answering no
        // edits would let the next add or remove save over it (#654).
        guard let edits = try decodedBlocklistEditsLocked(id: id) else {
            // What the reset does depends on the kind of list (#765).
            let typed = blocklistLocked(id: id)?.url.trimmingCharacters(in: .whitespaces).isEmpty ?? false
            throw StoreError.blocklistEditsReadFailed(typed
                ? String(localized: "the saved edits are damaged. Reset to what shipped repairs them and keeps the names you typed")
                : String(localized: "the saved edits are damaged. Reset to what shipped clears them and starts the list over from its source"))
        }
        return edits
    }

    /// The stored edits, or nil when a row is stored but does not decode
    /// (#654). Throws when the query itself fails: that says nothing about
    /// the row, so nobody may act on it as damaged (#647).
    private func decodedBlocklistEditsLocked(id: UUID) throws -> BlocklistEdits? {
        let stored: String?
        do {
            stored = try readSettingLocked(Self.blocklistEditsKey(id))
        } catch StoreError.policyReadFailed(let reason) {
            throw StoreError.blocklistEditsReadFailed(reason)
        }
        // Resetting the edits writes an empty value, so that is no edits too.
        guard let raw = stored, !raw.isEmpty else { return BlocklistEdits() }
        guard let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(BlocklistEdits.self, from: data)
    }

    /// Adds names to a list. They survive every later refresh of its source.
    /// The edit and the stored names commit together or not at all (#270).
    @discardableResult
    public func addBlocklistEntries(id: UUID, domains: [String]) throws -> BlocklistInfo {
        let names = BlocklistDomain.normaliseAll(domains)
        guard !names.isEmpty else { throw StoreError.noValidBlocklistEntries }
        return try inTransaction {
            var edits = try blocklistEditsLocked(id: id)
            let namesSet = Set(names)
            edits.removed.removeAll { namesSet.contains($0) }
            var addedSet = Set(edits.added)
            for name in names where addedSet.insert(name).inserted {
                edits.added.append(name)
            }
            guard edits.added.count <= BlocklistEdits.maximumEntries else {
                throw StoreError.tooManyBlocklistEntries(BlocklistEdits.maximumEntries)
            }
            try writeBlocklistEditsLocked(id: id, edits)
            try insertBlocklistEntriesLocked(id: id, domains: names)
            return try recountBlocklistLocked(id: id)
        }
    }

    /// Removes names from a list, including one that shipped with the app. The
    /// name is remembered as removed, so the next refresh does not bring it
    /// back (#97). One transaction, like adding (#270).
    @discardableResult
    public func removeBlocklistEntries(id: UUID, domains: [String]) throws -> BlocklistInfo {
        let names = BlocklistDomain.normaliseAll(domains)
        guard !names.isEmpty else { throw StoreError.noValidBlocklistEntries }
        return try inTransaction {
            var edits = try blocklistEditsLocked(id: id)
            let namesSet = Set(names)
            edits.added.removeAll { namesSet.contains($0) }
            var removedSet = Set(edits.removed)
            for name in names where removedSet.insert(name).inserted {
                edits.removed.append(name)
            }
            guard edits.removed.count <= BlocklistEdits.maximumEntries else {
                throw StoreError.tooManyBlocklistEntries(BlocklistEdits.maximumEntries)
            }
            try writeBlocklistEditsLocked(id: id, edits)
            try deleteBlocklistEntriesLocked(id: id, domains: names)
            return try recountBlocklistLocked(id: id)
        }
    }

    /// Forgets every hand edit. From the next refresh the list is whatever its
    /// source says again.
    /// Also the way out for edits that are stored but damaged (#659): every
    /// other change to the list is refused then. Which saved names were added
    /// by hand cannot be told, so every saved name of the list goes with the
    /// edits and the next download rebuilds it from its source. Until then the
    /// list blocks nothing, which only ever blocks less. A read that fails for
    /// any other reason still refuses the reset.
    /// A list with no source is the exception (#765): every saved name of it
    /// was typed by the user, so its edits are rebuilt from those saved names
    /// and the list keeps blocking exactly what it did.
    public func clearBlocklistEdits(id: UUID) throws {
        try inTransaction {
            guard let list = blocklistLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
            blocklistRewrites[id, default: 0] += 1
            guard let added = try decodedBlocklistEditsLocked(id: id)?.added else {
                if list.url.trimmingCharacters(in: .whitespaces).isEmpty {
                    let saved = try blocklistEntryNamesLocked(id: id)
                    try writeBlocklistEditsLocked(id: id, BlocklistEdits(added: saved))
                    return
                }
                try setSettingLocked(Self.blocklistEditsKey(id), "")
                try dropBlocklistNamesLocked(id: id)
                // Runs after this transaction: it waits for its turn on `queue`.
                scheduleDroppedNamesSweepLocked()
                _ = try recountBlocklistLocked(id: id, markUpdated: false)
                return
            }
            try setSettingLocked(Self.blocklistEditsKey(id), "")
            // A download that fails keeps blocking what is saved for the list
            // (#252). Names the user added by hand must not stay in that saved
            // copy once the edits are gone, or they would keep blocking until the
            // source answers again. A name that was also on the source is dropped
            // too until then, which only ever blocks less.
            if !added.isEmpty {
                try deleteBlocklistEntriesLocked(id: id, domains: added)
                _ = try recountBlocklistLocked(id: id, markUpdated: false)
            }
        }
    }

    public func blocklist(id: UUID) -> BlocklistInfo? {
        queue.sync { blocklistLocked(id: id) }
    }

    @discardableResult
    public func renameBlocklist(id: UUID, name: String) throws -> BlocklistInfo {
        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, clean.utf8.count <= 256 else { throw StoreError.invalidBlocklistName }
        return try queue.sync {
            guard var current = blocklistLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
            if let existing = blocklistNamedLocked(clean), existing.id != id {
                throw StoreError.blocklistAlreadyExists(clean)
            }
            try executeLocked("UPDATE blocklists SET name=? WHERE id=?;") { stmt in
                sqlite3_bind_text(stmt, 1, clean, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
            }
            current.name = clean
            return current
        }
    }

    /// A list with no source: its entries are exactly what the user typed.
    @discardableResult
    public func addLocalBlocklist(name: String,
                                  domains: [String],
                                  profileName: String? = nil) throws -> BlocklistInfo {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty, cleanName.utf8.count <= 256 else { throw StoreError.invalidBlocklistName }
        let names = BlocklistDomain.normaliseAll(domains)
        guard !names.isEmpty else { throw StoreError.noValidBlocklistEntries }
        guard names.count <= BlocklistEdits.maximumEntries else {
            throw StoreError.tooManyBlocklistEntries(BlocklistEdits.maximumEntries)
        }
        // The list, its profile selection, its edits and its names are one
        // transaction: a failure part way leaves no empty list behind (#270).
        return try inTransaction {
            if blocklistNamedLocked(cleanName) != nil {
                throw StoreError.blocklistAlreadyExists(cleanName)
            }
            if let profileName, try profileLocked(named: profileName) == nil {
                throw StoreError.profileNotFound(profileName)
            }
            // No URL. `BlocklistManager` reads that as nothing to download, and
            // the entries come from the stored edits alone.
            let created = BlocklistInfo(name: cleanName, url: "", enabled: true,
                                        lastUpdated: Date(), entryCount: names.count)
            try insertBlocklistLocked(created)
            if let profileName {
                try executeLocked("INSERT INTO profile_blocklists(profile_name,blocklist_id) VALUES(?,?);") { stmt in
                    sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, created.id.uuidString, -1, SQLITE_TRANSIENT)
                }
            }
            try syncGlobalBlocklistEnabledLocked()
            try writeBlocklistEditsLocked(id: created.id, BlocklistEdits(added: names))
            try writeBlocklistEntriesLocked(id: created.id, names: names, insert: true)
            return try recountBlocklistLocked(id: created.id)
        }
    }

    private static func blocklistEditsKey(_ id: UUID) -> String {
        "blocklist_edits_\(id.uuidString)"
    }

    /// Runs `body` on `queue` inside one SQLite transaction: everything it
    /// writes commits together, or nothing does.
    private func inTransaction<T>(_ body: () throws -> T) throws -> T {
        try queue.sync {
            try execLocked("BEGIN IMMEDIATE;")
            do {
                let result = try body()
                try execLocked("COMMIT;")
                return result
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    private func writeBlocklistEditsLocked(id: UUID, _ edits: BlocklistEdits) throws {
        guard blocklistLocked(id: id) != nil else { throw StoreError.blocklistNotFound(id) }
        let data = try JSONEncoder().encode(edits)
        try setSettingLocked(Self.blocklistEditsKey(id), String(decoding: data, as: UTF8.self))
    }

    /// Every saved name of one list, sorted, so the rebuilt edits do not depend
    /// on the order a download happened to save them in. A read that
    /// fails throws, so nobody acts on a partial list as if it were whole.
    private func blocklistEntryNamesLocked(id: UUID) throws -> [String] {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        let sql = "SELECT domain FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey) ORDER BY domain;"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw sqliteErrorLocked(code: 3)
        }
        sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
        var names: [String] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw sqliteErrorLocked(code: 4) }
            guard let c = sqlite3_column_text(stmt, 0) else { continue }
            names.append(String(decoding: UnsafeBufferPointer(start: c, count: Int(sqlite3_column_bytes(stmt, 0))),
                                as: UTF8.self))
        }
        return names
    }

    private func insertBlocklistEntriesLocked(id: UUID, domains: [String]) throws {
        for domain in domains {
            try executeLocked("INSERT OR IGNORE INTO blocklist_entries(blocklist_id, domain) VALUES(\(Self.blocklistNamesKey),?);") { stmt in
                sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, domain, -1, SQLITE_TRANSIENT)
            }
        }
    }

    private func deleteBlocklistEntriesLocked(id: UUID, domains: [String]) throws {
        for domain in domains {
            try executeLocked("DELETE FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey) AND domain=?;") { stmt in
                sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, domain, -1, SQLITE_TRANSIENT)
            }
        }
    }

    /// The stored count follows the stored entries, so the sidebar and the pane
    /// header cannot disagree with the list they describe.
    /// `markUpdated` is false when the change is not new content, so a list
    /// whose next download then fails does not look freshly updated (#252).
    /// Caller holds `queue` and has opened a transaction. A count that cannot
    /// be read fails the transaction instead of storing zero.
    @discardableResult
    private func recountBlocklistLocked(id: UUID, markUpdated: Bool = true) throws -> BlocklistInfo {
        do {
            guard var current = blocklistLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
            var count = 0
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey);", -1, &stmt, nil) == SQLITE_OK else {
                throw sqliteErrorLocked(code: 3)
            }
            sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
            guard sqlite3_step(stmt) == SQLITE_ROW else { throw sqliteErrorLocked(code: 4) }
            count = Int(sqlite3_column_int(stmt, 0))
            guard markUpdated else {
                try executeLocked("UPDATE blocklists SET entry_count=? WHERE id=?;") { stmt in
                    sqlite3_bind_int(stmt, 1, Int32(count))
                    sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                current.entryCount = count
                return current
            }
            let now = Date()
            try executeLocked("UPDATE blocklists SET entry_count=?, last_updated=? WHERE id=?;") { stmt in
                sqlite3_bind_int(stmt, 1, Int32(count))
                sqlite3_bind_double(stmt, 2, now.timeIntervalSince1970)
                sqlite3_bind_text(stmt, 3, id.uuidString, -1, SQLITE_TRANSIENT)
            }
            current.entryCount = count
            current.lastUpdated = now
            return current
        }
    }

    public func deleteBlocklist(id: UUID) throws {
        try queue.sync {
            guard blocklistExistsLocked(id: id) else { throw StoreError.blocklistNotFound(id) }
            try execLocked("BEGIN IMMEDIATE;")
            do {
                try executeLocked("DELETE FROM profile_blocklists WHERE blocklist_id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                // The list's names and hand edits go with it. Nothing else
                // reads them, and left behind they only grow the database (#204).
                try dropBlocklistNamesLocked(id: id)
                try executeLocked("DELETE FROM blocklists WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                try executeLocked("DELETE FROM settings WHERE key=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, Self.blocklistEditsKey(id), -1, SQLITE_TRANSIENT)
                }
                try syncGlobalBlocklistEnabledLocked()
                try execLocked("COMMIT;")
                scheduleDroppedNamesSweepLocked()
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    public func updateBlocklist(_ b: BlocklistInfo) throws {
        try queue.sync {
            guard blocklistExistsLocked(id: b.id) else { throw StoreError.blocklistNotFound(b.id) }
            try executeLocked("UPDATE blocklists SET enabled=?, last_updated=?, entry_count=? WHERE id=?;") { stmt in
                sqlite3_bind_int(stmt, 1, b.enabled ? 1 : 0)
                if let d = b.lastUpdated { sqlite3_bind_double(stmt, 2, d.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 2) }
                sqlite3_bind_int(stmt, 3, Int32(b.entryCount))
                sqlite3_bind_text(stmt, 4, b.id.uuidString, -1, SQLITE_TRANSIENT)
            }
        }
    }

    /// Saves what a good download carried: the names, their count and the
    /// time. `enabled` is never written: a download takes seconds; the user
    /// may switch the list in that time, and only they decide that (#491).
    ///
    /// A big list holds a million names. Written in one go they kept every
    /// other user of the store waiting for many seconds, the mode and the
    /// rules among them, and the app reported that nothing was filtered
    /// (#859). So only the names that differ from the saved copy are written,
    /// in short turns with everything else let in between:
    ///
    /// - Every turn checks again, in its own transaction, that the list still
    ///   exists with the downloaded address (#529), and decides each name by
    ///   the hand edits as they are then (#535). An add or remove between two
    ///   turns changes its own names itself, so it is never undone here.
    /// - New names are written before gone ones are removed. A save that stops
    ///   half way leaves every name both versions carry, and nothing neither
    ///   of them carried; the count and time change only in the last turn.
    /// - A change that emptied the saved copy meanwhile starts the save over.
    ///
    /// `sourceDomains` is what the source carried; the list's hand edits are
    /// applied here. Throws when the edits cannot be read, so the download is
    /// not saved without them (#647).
    /// Returns false, and stores nothing more, for a list that no longer
    /// exists or whose address is no longer the one downloaded.
    @discardableResult
    public func storeBlocklistDownload(id: UUID, fromURL url: String, sourceDomains: Set<String>, at date: Date) throws -> Bool {
        while true {
            guard let start = try inBlocklistSaveTurn(id: id, url: url, { edits in
                (rewrites: blocklistRewrites[id, default: 0], edits: edits)
            }) else { return false }

            // What the saved copy has too much, and what it lacks.
            var missing = start.edits.applied(to: sourceDomains)
            var gone: [String] = []
            try forEachBlocklistEntryPage(id: id) { page in
                for name in page where missing.remove(name) == nil { gone.append(name) }
                blocklistSaveTurnHookForTesting?()
            }

            // Sorted, so neighbouring names land on the same database pages.
            let changes = [(names: missing.sorted(), insert: true), (names: gone, insert: false)]
            missing = []
            for change in changes {
                var index = 0
                while index < change.names.count {
                    let end = min(index + Self.blocklistWriteTurn, change.names.count)
                    let turn = change.names[index..<end]
                    guard try inBlocklistSaveTurn(id: id, url: url, { edits -> Bool in
                        let added = Set(edits.added), removed = Set(edits.removed)
                        let names = turn.filter { name in
                            let wanted = !removed.contains(name)
                                && (sourceDomains.contains(name) || added.contains(name))
                            return wanted == change.insert
                        }
                        try writeBlocklistEntriesLocked(id: id, names: names, insert: change.insert)
                        return true
                    }) != nil else { return false }
                    index = end
                    blocklistSaveTurnHookForTesting?()
                }
            }

            guard let finished = try inBlocklistSaveTurn(id: id, url: url, { _ -> Bool in
                guard blocklistRewrites[id, default: 0] == start.rewrites else { return false }
                _ = try recountBlocklistLocked(id: id, markUpdated: false)
                // A good download ends whatever failure was shown for the list.
                try executeLocked("UPDATE blocklists SET last_updated=?, last_error=NULL WHERE id=?;") { stmt in
                    sqlite3_bind_double(stmt, 1, date.timeIntervalSince1970)
                    sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                return true
            }) else { return false }
            if finished { return true }
        }
    }

    /// One turn of a blocklist save: `body` gets the hand edits as they are
    /// now. Nil when the list is gone or has another address.
    private func inBlocklistSaveTurn<T>(id: UUID, url: String, _ body: (BlocklistEdits) throws -> T) throws -> T? {
        try inTransaction {
            guard let current = blocklistLocked(id: id), current.url == url else { return nil }
            return try body(try blocklistEditsLocked(id: id))
        }
    }

    /// Adds or removes many names with one prepared statement. Caller holds
    /// `queue` and has opened a transaction.
    private func writeBlocklistEntriesLocked(id: UUID, names: [String], insert: Bool) throws {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        let sql = insert
            ? "INSERT OR IGNORE INTO blocklist_entries(blocklist_id, domain) VALUES(\(Self.blocklistNamesKey),?);"
            : "DELETE FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey) AND domain=?;"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw sqliteErrorLocked(code: 3)
        }
        let list = id.uuidString
        for name in names {
            sqlite3_reset(stmt)
            sqlite3_bind_text(stmt, 1, list, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT)
            let rc = sqlite3_step(stmt)
            if rc != SQLITE_DONE && rc != SQLITE_ROW { throw sqliteErrorLocked(code: 4) }
        }
    }

    /// Every saved name of a list, a page per turn on `queue`. Each page
    /// starts after the last name of the one before, so no turn walks or
    /// counts the whole list. Throws when a page cannot be read.
    public func forEachBlocklistEntryPage(id: UUID, _ body: ([String]) throws -> Void) throws {
        // Kept as SQLite's own bytes, so the next page starts exactly there.
        var last: [CChar] = []
        while true {
            var page: [String] = []
            try queue.sync {
                var stmt: OpaquePointer?
                defer { if stmt != nil { sqlite3_finalize(stmt) } }
                let sql = "SELECT domain FROM blocklist_entries WHERE blocklist_id=\(Self.blocklistNamesKey) AND domain>? ORDER BY domain LIMIT ?;"
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    throw sqliteErrorLocked(code: 3)
                }
                sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                // The closing zero keeps the pointer non-null for the first page.
                sqlite3_bind_text(stmt, 2, last + [0], Int32(last.count), SQLITE_TRANSIENT)
                sqlite3_bind_int(stmt, 3, Int32(Self.blocklistReadTurn))
                var rc = sqlite3_step(stmt)
                while rc == SQLITE_ROW {
                    if let c = sqlite3_column_text(stmt, 0) {
                        let bytes = UnsafeBufferPointer(start: c, count: Int(sqlite3_column_bytes(stmt, 0)))
                        page.append(String(decoding: bytes, as: UTF8.self))
                        last = bytes.map { CChar(bitPattern: $0) }
                    }
                    rc = sqlite3_step(stmt)
                }
                guard rc == SQLITE_DONE else { throw sqliteErrorLocked(code: 4) }
            }
            if !page.isEmpty { try body(page) }
            if page.count < Self.blocklistReadTurn { return }
        }
    }

    /// Records why a download of this list failed, so the app and the
    /// command line can show it on the list (#513). Only the failure field is
    /// written: the saved entries, count and time stay, and keep blocking. A
    /// list deleted meanwhile, or whose address changed while the old one was
    /// being downloaded, records nothing. Returns whether it was recorded.
    @discardableResult
    public func recordBlocklistDownloadFailure(id: UUID, fromURL url: String, reason: String) throws -> Bool {
        try queue.sync {
            try execLocked("BEGIN IMMEDIATE;")
            do {
                guard let current = blocklistLocked(id: id), current.url == url else {
                    try execLocked("ROLLBACK;")
                    return false
                }
                try executeLocked("UPDATE blocklists SET last_error=? WHERE id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, reason, -1, SQLITE_TRANSIENT)
                    sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
                }
                try execLocked("COMMIT;")
                return true
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    public func bindGatewayMAC(_ rawMAC: String, toProfile profileName: String) throws -> ProfileNetworkBinding {
        let canonical: String
        do {
            canonical = try GatewayMAC.canonical(rawMAC)
        } catch {
            throw ProfileValidationError.invalidGatewayMAC(error.localizedDescription)
        }
        return try queue.sync {
            guard try profileLocked(named: profileName) != nil else {
                throw StoreError.profileNotFound(profileName)
            }
            let binding = ProfileNetworkBinding(profileName: profileName, gatewayMAC: canonical)
            try execLocked("BEGIN IMMEDIATE;")
            do {
                // One gateway can select only one profile. Rebinding is an
                // explicit user action, never a side effect of watching it.
                try executeLocked("DELETE FROM profile_network_bindings WHERE gateway_mac=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, canonical, -1, SQLITE_TRANSIENT)
                }
                try insertNetworkBindingLocked(binding)
                try execLocked("COMMIT;")
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
            return binding
        }
    }

    public func unbindGatewayMAC(_ rawMAC: String) throws {
        let canonical: String
        do {
            canonical = try GatewayMAC.canonical(rawMAC)
        } catch {
            throw ProfileValidationError.invalidGatewayMAC(error.localizedDescription)
        }
        try queue.sync {
            try executeLocked("DELETE FROM profile_network_bindings WHERE gateway_mac=?;") { stmt in
                sqlite3_bind_text(stmt, 1, canonical, -1, SQLITE_TRANSIENT)
            }
        }
    }

    public func networkBinding(forGatewayMAC rawMAC: String) -> ProfileNetworkBinding? {
        try? lookUpNetworkBinding(forGatewayMAC: rawMAC)
    }

    /// The same lookup, but a failed read throws instead of looking like a
    /// network with no binding. Automatic switching needs the difference: a
    /// read that failed must be retried, a removed binding must not (#519).
    public func lookUpNetworkBinding(forGatewayMAC rawMAC: String) throws -> ProfileNetworkBinding? {
        guard let canonical = GatewayMAC.normalized(rawMAC) else { return nil }
        return try queue.sync { try networkBindingLocked(gatewayMAC: canonical) }
    }

    public func allNetworkBindings() -> [ProfileNetworkBinding] {
        queue.sync { allNetworkBindingsLocked() }
    }

    public func recordConnection(_ c: Connection) throws {
        let sql = """
        INSERT OR REPLACE INTO connections(
            id,pid,process_name,process_path,process_bundle_id,local_port,remote_host,remote_ip,
            remote_port,direction,status,protocol_name,bytes_in,bytes_out,country,country_code,
            latitude,longitude,first_seen,last_seen,local_address
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);
        """
        try queue.sync {
            try executeLocked(sql) { stmt in
                self.bindConnection(stmt, c)
            }
            connectionInsertsSincePrune += 1
            scheduleConnectionPruneLocked()
        }
    }

    private func bindConnection(_ stmt: OpaquePointer?, _ c: Connection) {
        sqlite3_bind_text(stmt, 1, c.id.uuidString, -1, SQLITE_TRANSIENT)
        sqlite3_bind_int(stmt, 2, c.pid)
        sqlite3_bind_text(stmt, 3, c.processName, -1, SQLITE_TRANSIENT)
        sqlite3_bind_text(stmt, 4, c.processPath, -1, SQLITE_TRANSIENT)
        bindOpt(stmt, 5, c.processBundleId)
        sqlite3_bind_int(stmt, 6, Int32(c.localPort))
        sqlite3_bind_text(stmt, 7, c.remoteHost, -1, SQLITE_TRANSIENT)
        sqlite3_bind_text(stmt, 8, c.remoteIP, -1, SQLITE_TRANSIENT)
        sqlite3_bind_int(stmt, 9, Int32(c.remotePort))
        sqlite3_bind_text(stmt, 10, c.direction.rawValue, -1, SQLITE_TRANSIENT)
        sqlite3_bind_text(stmt, 11, c.status.rawValue, -1, SQLITE_TRANSIENT)
        sqlite3_bind_text(stmt, 12, c.protocolName, -1, SQLITE_TRANSIENT)
        sqlite3_bind_int64(stmt, 13, c.bytesIn)
        sqlite3_bind_int64(stmt, 14, c.bytesOut)
        bindOpt(stmt, 15, c.country)
        bindOpt(stmt, 16, c.countryCode)
        if let v = c.latitude { sqlite3_bind_double(stmt, 17, v) } else { sqlite3_bind_null(stmt, 17) }
        if let v = c.longitude { sqlite3_bind_double(stmt, 18, v) } else { sqlite3_bind_null(stmt, 18) }
        sqlite3_bind_double(stmt, 19, c.firstSeen.timeIntervalSince1970)
        sqlite3_bind_double(stmt, 20, c.lastSeen.timeIntervalSince1970)
        bindOpt(stmt, 21, c.localAddress)
    }

    /// Queues a prune once enough rows came in since the last one. The prune
    /// runs later on `queue`, one bounded chunk per turn, so a recording or
    /// a read waits for at most one chunk, never for the whole trim.
    /// Caller holds `queue`.
    private func scheduleConnectionPruneLocked() {
        guard !connectionPruneScheduled,
              connectionInsertsSincePrune >= connectionHistory.pruneEvery else { return }
        connectionPruneScheduled = true
        connectionInsertsSincePrune = 0
        queue.async { [weak self] in self?.connectionPruneTurnLocked() }
    }

    /// One turn of a scheduled prune; queues the next turn while rows are
    /// left to delete. A failure ends this prune quietly: the next batch of
    /// inserts schedules another, and nothing is blocked meanwhile.
    private func connectionPruneTurnLocked() {
        let more: Bool
        do {
            more = try pruneConnectionChunkLocked(now: Date())
        } catch {
            PSLog.error(PSLog.helper, "saved connection list prune failed: \(error: error)")
            more = false
        }
        if more {
            queue.async { [weak self] in self?.connectionPruneTurnLocked() }
        } else {
            connectionPruneScheduled = false
        }
    }

    /// Deletes up to one chunk of rows that are older than the retention or
    /// beyond the newest `maxRows`, oldest first. Returns whether rows that
    /// should go are left. Caller holds `queue`.
    private func pruneConnectionChunkLocked(now: Date) throws -> Bool {
        let chunk = connectionHistory.pruneChunk
        let cutoff = now.timeIntervalSince1970 - connectionHistory.retention
        try executeLocked("""
            DELETE FROM connections WHERE rowid IN (
                SELECT rowid FROM connections WHERE last_seen < ? LIMIT ?
            );
            """) { stmt in
            sqlite3_bind_double(stmt, 1, cutoff)
            sqlite3_bind_int64(stmt, 2, Int64(chunk))
        }
        if sqlite3_changes(db) >= chunk { return true }

        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM connections;", -1, &stmt, nil) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_ROW else {
            throw sqliteErrorLocked(code: 3)
        }
        let excess = Int(sqlite3_column_int64(stmt, 0)) - connectionHistory.maxRows
        guard excess > 0 else { return false }
        let batch = min(excess, chunk)
        try executeLocked("""
            DELETE FROM connections WHERE rowid IN (
                SELECT rowid FROM connections ORDER BY last_seen ASC LIMIT ?
            );
            """) { stmt in
            sqlite3_bind_int64(stmt, 1, Int64(batch))
        }
        return excess > batch
    }

    /// Trims the saved connection list to `connectionHistory` now, chunk by
    /// chunk, letting other work on the store run between chunks. The helper
    /// does not need to call this: recording schedules it by itself.
    public func pruneConnections(now: Date = Date()) throws {
        while try queue.sync(execute: { try pruneConnectionChunkLocked(now: now) }) {}
    }

    /// Rows in the saved connection list, for tests and diagnostics.
    public func connectionRowCount() -> Int {
        queue.sync {
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM connections;", -1, &stmt, nil) == SQLITE_OK,
                  sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
            return Int(sqlite3_column_int64(stmt, 0))
        }
    }

    /// Waits until a scheduled prune has finished, for tests.
    func waitForConnectionPrune() {
        while queue.sync(execute: { connectionPruneScheduled }) {
            queue.sync {}
        }
    }

    /// Deletes every saved connection row, for Delete History in Insights.
    ///
    /// The live connection list is kept here, next to the rules, and Delete
    /// History used to clear only the Insights store, so this copy survived a
    /// purge that promised to remove every recorded connection (#294).
    /// `secure_delete` overwrites the freed pages instead of leaving the old
    /// rows readable in them, and the checkpoint folds the write-ahead log
    /// back into the database and empties it, so the old rows are not left
    /// there either. Rules, profiles and blocklists are not touched.
    public func purgeConnections() throws {
        try queue.sync {
            // The setting is put back afterwards, whatever this SQLite build
            // started with, so only this delete pays for the overwriting.
            var stmt: OpaquePointer?
            var previous: Int32 = 0
            if sqlite3_prepare_v2(db, "PRAGMA secure_delete;", -1, &stmt, nil) == SQLITE_OK,
               sqlite3_step(stmt) == SQLITE_ROW {
                previous = sqlite3_column_int(stmt, 0)
            }
            sqlite3_finalize(stmt)
            try execLocked("PRAGMA secure_delete=1;")
            defer { try? execLocked("PRAGMA secure_delete=\(previous);") }
            try execLocked("DELETE FROM connections;")
            var logFrames: Int32 = 0
            var checkpointed: Int32 = 0
            let rc = sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_TRUNCATE, &logFrames, &checkpointed)
            guard rc == SQLITE_OK else {
                throw NSError(domain: "RuleStore", code: 5, userInfo: [
                    NSLocalizedDescriptionKey: "connection history was deleted, but the write-ahead log could not be emptied: \(String(cString: sqlite3_errmsg(db)))"
                ])
            }
        }
    }

    public func recentConnections(limit: Int = 200, status: Connection.Status? = nil) -> [Connection] {
        queue.sync {
            var out: [Connection] = []
            let sql: String
            if let s = status {
                sql = "SELECT * FROM connections WHERE status='\(s.rawValue)' ORDER BY last_seen DESC LIMIT \(limit);"
            } else {
                sql = "SELECT * FROM connections ORDER BY last_seen DESC LIMIT \(limit);"
            }
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let c = readConn(stmt) { out.append(c) }
            }
            return out
        }
    }

    public func setSetting(_ key: String, _ value: String) throws {
        try queue.sync { try setSettingLocked(key, value) }
    }

    public func getSetting(_ key: String) -> String? {
        queue.sync { getSettingLocked(key) }
    }

    // MARK: - IP feed copies

    /// The last good download of each address feed, kept across helper
    /// restarts so a feed whose first download after a restart fails can keep
    /// blocking what it blocked before (#650), as a domain list does from its
    /// saved entries (#252). One row per feed, written only by the helper.
    /// A row larger than `IPBlocklistLimits.maxStoredCopyBytes` is neither
    /// written nor read back.
    public func ipFeedCopies() -> [UUID: (url: String, entries: [String])] {
        queue.sync {
            var out: [UUID: (url: String, entries: [String])] = [:]
            var stmt: OpaquePointer?
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            let sql = "SELECT feed_id,url,entries FROM ip_feed_copies WHERE length(CAST(entries AS BLOB)) <= ?;"
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [:] }
            sqlite3_bind_int64(stmt, 1, sqlite3_int64(IPBlocklistLimits.maxStoredCopyBytes))
            while sqlite3_step(stmt) == SQLITE_ROW {
                guard let id = UUID(uuidString: text(stmt, 0)) else { continue }
                let entries = text(stmt, 2).split(separator: "\n").prefix(IPBlocklistLimits.maxEntriesPerFeed).map(String.init)
                out[id] = (text(stmt, 1), entries)
            }
            return out
        }
    }

    public enum IPFeedCopySave: Equatable {
        case saved
        /// Over `IPBlocklistLimits.maxStoredCopyBytes` or the entry limit.
        case tooLarge
        /// The write failed; worth trying again.
        case failed
    }

    /// Saves one feed's copy. When it is not saved, the feed is left with no
    /// saved copy at all rather than an older one.
    @discardableResult
    public func setIPFeedCopy(id: UUID, url: String, entries: [String]) -> IPFeedCopySave {
        let joined = entries.joined(separator: "\n")
        guard entries.count <= IPBlocklistLimits.maxEntriesPerFeed,
              joined.utf8.count <= IPBlocklistLimits.maxStoredCopyBytes else {
            // An older copy left behind would come back after a restart, so
            // a removal that failed is worth trying again.
            return (try? removeIPFeedCopies([id])) == nil ? .failed : .tooLarge
        }
        do {
            try execute("INSERT OR REPLACE INTO ip_feed_copies(feed_id,url,entries) VALUES(?,?,?);") { stmt in
                sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, url, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 3, joined, -1, SQLITE_TRANSIENT)
            }
            return .saved
        } catch {
            try? removeIPFeedCopies([id])
            return .failed
        }
    }

    /// Saves a feed toggle: the feed list, and for a feed switched off the
    /// removal of its saved copy, in one transaction. Either both are on
    /// disk or neither is.
    public func saveIPFeedToggle(settingKey: String, feeds: String, removingCopyOf id: UUID?) throws {
        try queue.sync {
            try execLocked("BEGIN IMMEDIATE;")
            do {
                if let id { try removeIPFeedCopyLocked(id) }
                try setSettingLocked(settingKey, feeds)
                try execLocked("COMMIT;")
            } catch {
                try? execLocked("ROLLBACK;")
                throw error
            }
        }
    }

    /// Drops the saved copies of these feeds.
    public func removeIPFeedCopies(_ ids: Set<UUID>) throws {
        try queue.sync { try ids.forEach(removeIPFeedCopyLocked) }
    }

    /// Drops every saved copy whose feed is not in `keep`.
    public func removeIPFeedCopies(notIn keep: Set<UUID>) throws {
        try queue.sync {
            var stored: [String] = []
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT feed_id FROM ip_feed_copies;", -1, &stmt, nil) == SQLITE_OK else {
                throw sqliteErrorLocked(code: 3)
            }
            while sqlite3_step(stmt) == SQLITE_ROW { stored.append(text(stmt, 0)) }
            sqlite3_finalize(stmt)
            // A row whose id doesn't parse can't belong to any feed.
            for raw in stored where !(UUID(uuidString: raw).map(keep.contains) ?? false) {
                try executeLocked("DELETE FROM ip_feed_copies WHERE feed_id=?;") { stmt in
                    sqlite3_bind_text(stmt, 1, raw, -1, SQLITE_TRANSIENT)
                }
            }
        }
    }

    private func removeIPFeedCopyLocked(_ id: UUID) throws {
        try executeLocked("DELETE FROM ip_feed_copies WHERE feed_id=?;") { stmt in
            sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
        }
    }

    // MARK: - profile and blocklist helpers
    private func allProfilesLocked() throws -> [Profile] {
        var out: [Profile] = []
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,name,mode,icon,is_active FROM profiles ORDER BY name;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        var rc = sqlite3_step(stmt)
        while rc == SQLITE_ROW {
            out.append(try profileFromRow(stmt))
            rc = sqlite3_step(stmt)
        }
        // A step that fails part way is not the end of the list: a partial
        // list let a delete think it was not removing the last profile (#673).
        guard rc == SQLITE_DONE else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        return out
    }

    /// The first row of a profiles query, nil when it has no rows, or a thrown
    /// error when the query fails. A failed lookup answered nil read as "no
    /// such profile": the enforced policy fell back to the Always layer alone
    /// and edits answered "profile not found" (#673).
    private func singleProfileLocked(_ sql: String, bind: (OpaquePointer?) -> Void) throws -> Profile? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        bind(stmt)
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return try profileFromRow(stmt)
        case SQLITE_DONE: return nil
        default: throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    private func profileLocked(named name: String) throws -> Profile? {
        try singleProfileLocked("SELECT id,name,mode,icon,is_active FROM profiles WHERE lower(name)=lower(?) LIMIT 1;") { stmt in
            sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT)
        }
    }

    private func profileLocked(id: UUID) throws -> Profile? {
        try singleProfileLocked("SELECT id,name,mode,icon,is_active FROM profiles WHERE id=? LIMIT 1;") { stmt in
            sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
        }
    }

    /// The active profile for building the enforced policy. Unlike
    /// `activeProfileLocked`, a failed read throws: falling back to the Always
    /// layer alone would publish a policy without the profile's rules (#279).
    /// No active row still means the default profile, and no profiles at all
    /// still means nil.
    private func readActiveProfileLocked() throws -> Profile? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,name,mode,icon,is_active FROM profiles WHERE is_active=1 ORDER BY name LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return try profileFromRow(stmt)
        case SQLITE_DONE: return try profileLocked(named: Profile.defaultName)
        default: throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    /// The active profile's name, nil when no row is marked active, or a
    /// thrown error when the query fails. A failure is not "default" (#673).
    private func activeProfileNameLocked() throws -> String? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT name FROM profiles WHERE is_active=1 ORDER BY name LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return text(stmt, 0)
        case SQLITE_DONE: return nil
        default: throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
    }

    /// Nil when the active profile or its blocklist selection cannot be read.
    /// Callers that need only the name use `activeProfileNameLocked()`.
    private func activeProfileLocked() -> Profile? {
        (try? readActiveProfileLocked()) ?? nil
    }

    private func profileFromRow(_ stmt: OpaquePointer?) throws -> Profile {
        let id = UUID(uuidString: text(stmt, 0)) ?? UUID()
        let name = text(stmt, 1)
        let mode = AppMode(rawValue: text(stmt, 2)) ?? .alert
        let icon = text(stmt, 3)
        let active = sqlite3_column_int(stmt, 4) == 1
        return Profile(id: id, name: name, mode: mode, icon: icon, isActive: active,
                       blocklistIDs: try profileBlocklistIDsLocked(profileName: name))
    }

    private func insertProfileLocked(_ profile: Profile) throws {
        try executeLocked("INSERT INTO profiles(id,name,mode,icon,is_active) VALUES (?,?,?,?,?);") { stmt in
            sqlite3_bind_text(stmt, 1, profile.id.uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, profile.name, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 3, profile.mode.rawValue, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 4, profile.icon, -1, SQLITE_TRANSIENT)
            sqlite3_bind_int(stmt, 5, profile.isActive ? 1 : 0)
        }
    }

    /// The lists a profile selects, or a thrown error. An empty set on a
    /// failed read made the profile look like it selected nothing, and the
    /// global sync then turned its lists off (#522).
    private func profileBlocklistIDsLocked(profileName: String) throws -> Set<UUID> {
        var out: Set<UUID> = []
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT blocklist_id FROM profile_blocklists WHERE profile_name=?;", -1, &stmt, nil) == SQLITE_OK else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
        var rc = sqlite3_step(stmt)
        while rc == SQLITE_ROW {
            if let id = UUID(uuidString: text(stmt, 0)) { out.insert(id) }
            rc = sqlite3_step(stmt)
        }
        guard rc == SQLITE_DONE else {
            throw StoreError.policyReadFailed(String(cString: sqlite3_errmsg(db)))
        }
        return out
    }

    private func replaceProfileBlocklistsLocked(profileName: String, blocklistIDs: Set<UUID>) throws {
        try executeLocked("DELETE FROM profile_blocklists WHERE profile_name=?;") { stmt in
            sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
        }
        for id in blocklistIDs {
            try executeLocked("INSERT INTO profile_blocklists(profile_name,blocklist_id) VALUES(?,?);") { stmt in
                sqlite3_bind_text(stmt, 1, profileName, -1, SQLITE_TRANSIENT)
                sqlite3_bind_text(stmt, 2, id.uuidString, -1, SQLITE_TRANSIENT)
            }
        }
    }

    /// Keeps the legacy global `blocklists.enabled` column equal to the active
    /// profile's selection, so the existing DNS blocklist loader keeps working
    /// unchanged while selection becomes per profile. Deny sets compose, so
    /// any number of them may be selected at once.
    /// Returns whether any list was turned on or off by it.
    @discardableResult
    private func syncGlobalBlocklistEnabledLocked() throws -> Bool {
        // Both reads throw before anything is written, and every caller runs
        // this inside its transaction, so a failed read changes nothing (#522).
        guard let active = try readActiveProfileLocked() else { return false }
        let selected = try profileBlocklistIDsLocked(profileName: active.name)
        let before = Set(allBlocklistsLocked(selectedIDs: nil).filter(\.enabled).map(\.id))
        try execLocked("UPDATE blocklists SET enabled=0;")
        for id in selected {
            try executeLocked("UPDATE blocklists SET enabled=1 WHERE id=?;") { stmt in
                sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
            }
        }
        return before != selected
    }

    private func validateBlocklistIDsLocked(_ ids: Set<UUID>) throws {
        for id in ids where !blocklistExistsLocked(id: id) {
            throw StoreError.blocklistNotFound(id)
        }
    }

    private func blocklistExistsLocked(id: UUID) -> Bool {
        blocklistLocked(id: id) != nil
    }

    private func blocklistLocked(id: UUID) -> BlocklistInfo? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,name,url,enabled,last_updated,entry_count,last_error FROM blocklists WHERE id=? LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else { return nil }
        sqlite3_bind_text(stmt, 1, id.uuidString, -1, SQLITE_TRANSIENT)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return blocklistFromRow(stmt)
    }

    private func blocklistNamedLocked(_ name: String) -> BlocklistInfo? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,name,url,enabled,last_updated,entry_count,last_error FROM blocklists WHERE lower(name)=lower(?) LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else { return nil }
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return blocklistFromRow(stmt)
    }

    private func blocklistFromRow(_ stmt: OpaquePointer?) -> BlocklistInfo {
        let id = UUID(uuidString: text(stmt, 0)) ?? UUID()
        let name = text(stmt, 1)
        let url = text(stmt, 2)
        let enabled = sqlite3_column_int(stmt, 3) == 1
        let last: Date? = sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 4))
        let count = Int(sqlite3_column_int(stmt, 5))
        return BlocklistInfo(id: id, name: name, url: url, enabled: enabled, lastUpdated: last, entryCount: count,
                             lastRefreshError: textOpt(stmt, 6))
    }

    private func allBlocklistsLocked(selectedIDs: Set<UUID>?) -> [BlocklistInfo] {
        var out: [BlocklistInfo] = []
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,name,url,enabled,last_updated,entry_count,last_error FROM blocklists ORDER BY name;", -1, &stmt, nil) == SQLITE_OK else { return [] }
        while sqlite3_step(stmt) == SQLITE_ROW {
            var value = blocklistFromRow(stmt)
            if let selectedIDs { value.enabled = selectedIDs.contains(value.id) }
            out.append(value)
        }
        return out
    }

    private func insertBlocklistLocked(_ blocklist: BlocklistInfo) throws {
        try executeLocked("INSERT INTO blocklists(id,name,url,enabled,last_updated,entry_count) VALUES (?,?,?,?,?,?);") { stmt in
            sqlite3_bind_text(stmt, 1, blocklist.id.uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, blocklist.name, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 3, blocklist.url, -1, SQLITE_TRANSIENT)
            sqlite3_bind_int(stmt, 4, blocklist.enabled ? 1 : 0)
            if let d = blocklist.lastUpdated { sqlite3_bind_double(stmt, 5, d.timeIntervalSince1970) } else { sqlite3_bind_null(stmt, 5) }
            sqlite3_bind_int(stmt, 6, Int32(blocklist.entryCount))
        }
    }

    private func insertNetworkBindingLocked(_ binding: ProfileNetworkBinding) throws {
        try executeLocked("INSERT INTO profile_network_bindings(id,profile_name,gateway_mac,created_at) VALUES(?,?,?,?);") { stmt in
            sqlite3_bind_text(stmt, 1, binding.id.uuidString, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 2, binding.profileName, -1, SQLITE_TRANSIENT)
            sqlite3_bind_text(stmt, 3, binding.gatewayMAC, -1, SQLITE_TRANSIENT)
            sqlite3_bind_double(stmt, 4, binding.createdAt.timeIntervalSince1970)
        }
    }

    private func networkBindingLocked(gatewayMAC: String) throws -> ProfileNetworkBinding? {
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,profile_name,gateway_mac,created_at FROM profile_network_bindings WHERE gateway_mac=? LIMIT 1;", -1, &stmt, nil) == SQLITE_OK else {
            throw sqliteErrorLocked(code: 2)
        }
        sqlite3_bind_text(stmt, 1, gatewayMAC, -1, SQLITE_TRANSIENT)
        let step = sqlite3_step(stmt)
        if step == SQLITE_DONE { return nil }
        guard step == SQLITE_ROW else {
            throw sqliteErrorLocked(code: 2)
        }
        return ProfileNetworkBinding(
            id: UUID(uuidString: text(stmt, 0)) ?? UUID(),
            profileName: text(stmt, 1),
            gatewayMAC: text(stmt, 2),
            createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
        )
    }

    private func allNetworkBindingsLocked() -> [ProfileNetworkBinding] {
        var out: [ProfileNetworkBinding] = []
        var stmt: OpaquePointer?
        defer { if stmt != nil { sqlite3_finalize(stmt) } }
        guard sqlite3_prepare_v2(db, "SELECT id,profile_name,gateway_mac,created_at FROM profile_network_bindings ORDER BY created_at DESC;", -1, &stmt, nil) == SQLITE_OK else { return [] }
        while sqlite3_step(stmt) == SQLITE_ROW {
            out.append(ProfileNetworkBinding(
                id: UUID(uuidString: text(stmt, 0)) ?? UUID(),
                profileName: text(stmt, 1),
                gatewayMAC: text(stmt, 2),
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 3))
            ))
        }
        return out
    }

    // MARK: - helpers
    private func bindOpt(_ stmt: OpaquePointer?, _ idx: Int32, _ s: String?) {
        if let s = s { sqlite3_bind_text(stmt, idx, s, -1, SQLITE_TRANSIENT) } else { sqlite3_bind_null(stmt, idx) }
    }
    private func text(_ stmt: OpaquePointer?, _ idx: Int32) -> String {
        guard let p = sqlite3_column_text(stmt, idx) else { return "" }
        return String(cString: p)
    }
    private func textOpt(_ stmt: OpaquePointer?, _ idx: Int32) -> String? {
        if sqlite3_column_type(stmt, idx) == SQLITE_NULL { return nil }
        return text(stmt, idx)
    }
    private func readRule(_ stmt: OpaquePointer?) -> Rule? {
        let id = UUID(uuidString: text(stmt, 0)) ?? UUID()
        let bundleId = textOpt(stmt, 1)
        let path = textOpt(stmt, 2)
        let name = textOpt(stmt, 3)
        let host = textOpt(stmt, 4)
        let ip = textOpt(stmt, 5)
        let port: Int? = sqlite3_column_type(stmt, 6) == SQLITE_NULL ? nil : Int(sqlite3_column_int(stmt, 6))
        let dir = RuleDirection(rawValue: text(stmt, 7)) ?? .outgoing
        let action = RuleAction(rawValue: text(stmt, 8)) ?? .ask
        let scope = RuleScope(rawValue: text(stmt, 9)) ?? .domain
        let priority = Int(sqlite3_column_int(stmt, 10))
        let profile = text(stmt, 11)
        let group = textOpt(stmt, 12)
        let notes = textOpt(stmt, 13)
        let enabled = sqlite3_column_int(stmt, 14) == 1
        let temp = sqlite3_column_int(stmt, 15) == 1
        let created = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 16))
        let exp: Date? = sqlite3_column_type(stmt, 17) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 17))
        let last: Date? = sqlite3_column_type(stmt, 18) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 18))
        let hits = Int(sqlite3_column_int(stmt, 19))
        let team = sqlite3_column_count(stmt) > 20 ? textOpt(stmt, 20) : nil
        return Rule(id: id, processBundleId: bundleId, processTeamId: team, processPath: path, processName: name, remoteHost: host, remoteIP: ip, remotePort: port, direction: dir, action: action, scope: scope, priority: priority, profile: profile, groupName: group, notes: notes, enabled: enabled, temporary: temp, createdAt: created, expiresAt: exp, lastUsedAt: last, hitCount: hits)
    }
    private func readConn(_ stmt: OpaquePointer?) -> Connection? {
        let id = UUID(uuidString: text(stmt, 0)) ?? UUID()
        let pid = sqlite3_column_int(stmt, 1)
        let pname = text(stmt, 2)
        let ppath = text(stmt, 3)
        let bid = textOpt(stmt, 4)
        let lp = Int(sqlite3_column_int(stmt, 5))
        let host = text(stmt, 6)
        let ip = text(stmt, 7)
        let rp = Int(sqlite3_column_int(stmt, 8))
        let dir = RuleDirection(rawValue: text(stmt, 9)) ?? .outgoing
        let status = Connection.Status(rawValue: text(stmt, 10)) ?? .established
        let proto = text(stmt, 11)
        let bin = sqlite3_column_int64(stmt, 12)
        let bout = sqlite3_column_int64(stmt, 13)
        let cn = textOpt(stmt, 14)
        let cc = textOpt(stmt, 15)
        let lat: Double? = sqlite3_column_type(stmt, 16) == SQLITE_NULL ? nil : sqlite3_column_double(stmt, 16)
        let lon: Double? = sqlite3_column_type(stmt, 17) == SQLITE_NULL ? nil : sqlite3_column_double(stmt, 17)
        let fs = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 18))
        let ls = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 19))
        let local = sqlite3_column_count(stmt) > 20 ? textOpt(stmt, 20) : nil
        return Connection(id: id, pid: pid, processName: pname, processPath: ppath, processBundleId: bid, localAddress: local, localPort: lp, remoteHost: host, remoteIP: ip, remotePort: rp, direction: dir, status: status, protocolName: proto, bytesIn: bin, bytesOut: bout, country: cn, countryCode: cc, latitude: lat, longitude: lon, firstSeen: fs, lastSeen: ls)
    }
}

/// How much of the saved connection list the policy database keeps (#544).
///
/// The helper saves each open connection as a new row on every two-second
/// poll, and the readers only ever ask for the newest few hundred rows (the
/// live list asks for 500). Rows older than Insights' raw retention, or
/// beyond the newest `maxRows`, are deleted. On a busy Mac the row cap is
/// what applies, and it covers only minutes of polls: this table is a live
/// list, not history. Insights keeps the history and is not touched.
public struct ConnectionHistoryLimits: Sendable {
    public var maxRows: Int
    public var retention: TimeInterval
    /// Inserts between two prunes.
    public var pruneEvery: Int
    /// Rows one prune turn deletes at most before letting other work run.
    public var pruneChunk: Int

    public init(maxRows: Int, retention: TimeInterval, pruneEvery: Int, pruneChunk: Int) {
        self.maxRows = max(1, maxRows)
        self.retention = retention
        self.pruneEvery = max(1, pruneEvery)
        self.pruneChunk = max(1, pruneChunk)
    }

    public static let standard = ConnectionHistoryLimits(
        maxRows: 20_000,
        retention: InsightsLimits.rawRetention,
        pruneEvery: 500,
        pruneChunk: 2_000)
}
