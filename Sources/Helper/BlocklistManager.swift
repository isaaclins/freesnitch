import Foundation

final class BlocklistManager: @unchecked Sendable {
    /// The result of reading one IP feed. A failure is a reason, never an
    /// empty body: a feed that could not be fetched has not become empty.
    enum IPFeedFetchResult: Sendable {
        case body(String)
        case failure(String)
    }

    private let store: RuleStore
    private(set) var domains: Set<String> = []
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.blocklists")
    var onUpdate: ((Int) -> Void)?

    /// Address feeds are a separate kind of list with a separate storage key,
    /// a separate matcher, and a separate enforcement point. Nothing here ever
    /// touches `domains`, and nothing in the domain path ever reads these.
    static let ipFeedsSettingKey = "ip_blocklists"
    private var ipSet: IPBlocklistSet = .empty
    private var ipFeedsCache: [IPBlocklistFeed]?
    /// What each enabled feed's last good download carried, and from which
    /// address. A later download that fails blocks from this instead of from
    /// nothing, as a domain list blocks from its saved copy (#525). It is
    /// saved in the store and read back when the helper starts, so a first
    /// download that fails after a restart keeps blocking too (#650). A feed
    /// switched off loses its copy at once, in memory and on disk, and a copy
    /// from another address is never used, so neither can bring back
    /// addresses the user no longer asks for.
    private var ipLastGoodDownload: [UUID: (url: String, entries: [String])] = [:]
    /// Copies that could not be saved, tried again on the next publish even
    /// when they did not change.
    private var ipUnsavedCopies: Set<UUID> = []
    /// Bumped by every IP feed refresh and every toggle. A refresh whose
    /// number is no longer the latest drops its result instead of publishing
    /// it, so a slow download that started before the user flipped a feed can
    /// neither undo the flip nor push an older set to pf after a newer one
    /// (#209).
    private var ipRefreshGeneration = 0
    /// Held while a refresh result is stored and handed to pf, so two results
    /// are never published out of order.
    private let ipPublishLock = NSLock()
    /// The number of the last refresh whose result was published, and the
    /// toggles waiting for a refresh newer than their own change to publish.
    private var ipPublishedGeneration = 0
    private var ipPublishWaiters: [(after: Int, resume: CheckedContinuation<Void, Never>)] = []
    /// The feeds that failed in the download that is enforced now, so a
    /// refresh another one overtook answers with what is really published
    /// instead of its own discarded result (#497).
    private var ipPublishedFailedFeeds: [FailedFeed] = []
    /// Whether the feed settings of the enforced download could not be
    /// saved (#628), for the same answer.
    private var ipPublishedFeedsSaveFailed = false

    /// Called after every IP feed refresh with the newly built set. Wiring
    /// this is what pushes address blocking into pf.
    var onIPBlocklistUpdate: ((IPBlocklistSet, [IPBlocklistFeed]) -> Void)?

    /// Test seam. When set, feeds are read through this instead of the
    /// network, so feed handling can be exercised deterministically.
    var ipFeedFetcher: (@Sendable (IPBlocklistFeed) async -> IPFeedFetchResult)?

    /// How long the helper waits before downloading every enabled list and
    /// address feed again (#491), unless the user picked another interval
    /// (#869). Without this a helper that runs for weeks keeps whatever it
    /// fetched at start.
    static let scheduledRefreshInterval = TimeInterval(BlocklistSchedule.defaultHours) * 60 * 60
    static let refreshHoursSettingKey = "blocklist_refresh_hours"
    /// The user's choice. Guarded by `queue`.
    private var refreshHours = BlocklistSchedule.defaultHours
    /// How soon a scheduled download that failed is tried again. A feed that
    /// fails before its first good download enforces nothing (fail open), and
    /// one that fails later enforces an ageing copy (#525), so waiting a whole
    /// day to recover from a network that was briefly down would leave the
    /// user unprotected or out of date for it.
    /// The wait doubles with every failure in a row, up to a day or the chosen
    /// interval, whichever is shorter, so
    /// one source that is gone for good does not make the helper download
    /// everything every hour. Domain lists and address feeds keep their own
    /// count, so a dead domain list never stretches a feed's retry.
    static let failedRefreshRetryInterval: TimeInterval = 60 * 60

    /// Test seam for the schedule, so it can be exercised without waiting.
    var clock: @Sendable () -> Date = { Date() }

    private struct DownloadSchedule {
        var last: Date?
        var failuresInARow = 0
        var running = false

        func wait(everyHours hours: Int) -> TimeInterval {
            BlocklistManager.scheduledWait(afterFailuresInARow: failuresInARow, interval: TimeInterval(hours) * 60 * 60)
        }

        func isDue(at now: Date, everyHours hours: Int) -> Bool {
            guard !running else { return false }
            guard let last else { return true }
            let elapsed = now.timeIntervalSince(last)
            // A clock set back makes `elapsed` negative; that is treated as
            // due rather than as "wait until the clock catches up".
            return elapsed < 0 || elapsed >= wait(everyHours: hours)
        }

        mutating func record(at now: Date, succeeded: Bool) {
            last = now
            failuresInARow = succeeded ? 0 : failuresInARow + 1
        }
    }
    private var domainSchedule = DownloadSchedule()
    private var feedSchedule = DownloadSchedule()

    static func scheduledWait(afterFailuresInARow failures: Int,
                              interval: TimeInterval = scheduledRefreshInterval) -> TimeInterval {
        guard failures > 0 else { return interval }
        let doubled = failedRefreshRetryInterval * pow(2, Double(min(failures - 1, 16)))
        // A weekly schedule still retries a failure at least once a day.
        return min(doubled, interval, scheduledRefreshInterval)
    }

    /// The chosen interval and when the next download is due (#869): the
    /// earlier of the two kinds, since a kind that failed is retried sooner.
    var schedule: BlocklistSchedule {
        let now = clock()
        return queue.sync {
            let kinds = [domainSchedule, feedSchedule]
            guard !kinds.contains(where: \.running) else { return BlocklistSchedule(everyHours: refreshHours) }
            let next = kinds.map { kind in
                kind.isDue(at: now, everyHours: refreshHours)
                    ? now : (kind.last ?? now).addingTimeInterval(kind.wait(everyHours: refreshHours))
            }.min()
            return BlocklistSchedule(everyHours: refreshHours, next: next)
        }
    }

    /// Saves how often the lists are downloaded. It counts from the last
    /// download, so a shorter interval can make one due at once; the caller
    /// asks `refreshIfDue()` next.
    func setRefreshInterval(hours: Int) throws {
        try store.setSetting(Self.refreshHoursSettingKey, String(hours))
        queue.sync { refreshHours = hours }
    }

    init(store: RuleStore) {
        self.store = store
        if let saved = store.getSetting(Self.refreshHoursSettingKey).flatMap({ Int($0) }),
           BlocklistSchedule.choices.contains(saved) {
            refreshHours = saved
        }
        // Only copies of feeds that are on, at the address they came from:
        // a copy whose removal at switch-off didn't reach the disk must not
        // come back with the helper.
        let feeds = ipFeeds()
        self.ipLastGoodDownload = store.ipFeedCopies().filter { id, copy in
            feeds.contains { $0.id == id && $0.enabled && $0.url == copy.url }
        }
    }

    /// Downloads the domain lists and the address feeds side by side. This is
    /// what "Refresh Lists", `freefirewall blocklists refresh` and a profile's
    /// blocklist change all mean: both kinds of list (#491). The answer is the
    /// domain lists' result plus the address feeds that could not be
    /// downloaded (#497) and whether the feed settings were saved (#628).
    @discardableResult
    func refreshAll() async -> DomainRefreshResult {
        let done = await refresh(domains: true, feeds: true)
        var result = done.domains ?? DomainRefreshResult(failedLists: [])
        result.failedFeeds = done.failedFeeds
        result.feedsNotSaved = !done.feedsSaved
        // A newer refresh or a toggle overtook this download, so its result
        // was dropped and says nothing about what is enforced (#497). When a
        // bare toggle overtook it and nothing newer was published, it
        // downloads again, at most twice, so two refreshes can't keep
        // overtaking each other and the reply never waits on a download
        // that may not come. Otherwise the answer is the download that is
        // enforced now, with its failed feeds and whether it was saved.
        var overtaken = done.overtakenFeedGeneration
        var retries = 0
        while let generation = overtaken {
            let newerPublished = queue.sync { ipPublishedGeneration > generation }
            if !newerPublished && retries < 2 {
                retries += 1
                let again = await downloadIPFeeds()
                if again.published {
                    result.failedFeeds = again.failed
                    result.feedsNotSaved = result.feedsNotSaved || !again.saved
                    break
                }
                overtaken = again.generation
                continue
            }
            // Read under the publish lock, so a download that is being
            // published is read only once its save result is known.
            let enforced: (failed: [FailedFeed], saveFailed: Bool) = ipPublishLock.withLock {
                queue.sync {
                    let enabled = Set((ipFeedsCache ?? []).filter(\.enabled).map(\.name))
                    return (ipPublishedFailedFeeds.filter { enabled.contains($0.name) }, ipPublishedFeedsSaveFailed)
                }
            }
            result.failedFeeds = enforced.failed
            result.feedsNotSaved = result.feedsNotSaved || enforced.saveFailed
            break
        }
        return result
    }

    /// Downloads whichever kind is due: the chosen interval (a day unless the
    /// user changed it) after its last clean download, an hour after a first
    /// failure and twice as long after each further one, never longer than a
    /// day. Meant to be called on a short tick;
    /// wall-clock time is compared rather than a timer relied on, because a
    /// timer does not count while the Mac sleeps. Returns whether anything
    /// was downloaded.
    @discardableResult
    func refreshIfDue() async -> Bool {
        let now = clock()
        // Checked and claimed in one step, so two ticks can't both start.
        let (domainsDue, feedsDue): (Bool, Bool) = queue.sync {
            let due = (domainSchedule.isDue(at: now, everyHours: refreshHours),
                       feedSchedule.isDue(at: now, everyHours: refreshHours))
            if due.0 { domainSchedule.running = true }
            if due.1 { feedSchedule.running = true }
            return due
        }
        guard domainsDue || feedsDue else { return false }
        await refresh(domains: domainsDue, feeds: feedsDue)
        return true
    }

    static let tickInterval: TimeInterval = 60
    private var lastTick: Date?

    /// `refreshIfDue()` for the repeating timer. The first tick after a sleep
    /// only notes the time: Wi-Fi is often not back yet, and a download that
    /// fails for that would mark every list as failed and wait an hour (#869).
    @discardableResult
    func scheduledTick() async -> Bool {
        let now = clock()
        let slept: Bool = queue.sync {
            defer { lastTick = now }
            return lastTick.map { now.timeIntervalSince($0) > 2 * Self.tickInterval } ?? false
        }
        return slept ? false : await refreshIfDue()
    }

    @discardableResult
    private func refresh(domains: Bool, feeds: Bool) async -> (domains: DomainRefreshResult?, failedFeeds: [FailedFeed], overtakenFeedGeneration: Int?, feedsSaved: Bool) {
        queue.sync {
            if domains { domainSchedule.running = true }
            if feeds { feedSchedule.running = true }
        }
        async let domainResult: DomainRefreshResult? = domains ? refresh() : nil
        async let feedDownload: (published: Bool, generation: Int, failed: [FailedFeed], saved: Bool)? = feeds ? downloadIPFeeds() : nil
        let (domainDone, feedsDone) = await (domainResult, feedDownload)
        let finished = clock()
        queue.sync {
            if domains {
                domainSchedule.record(at: finished, succeeded: domainDone?.isComplete ?? true)
                domainSchedule.running = false
            }
            // A feed download records its outcome when it is published, see
            // applyIPEntries; one a toggle overtook leaves that to the newer one.
            if feeds { feedSchedule.running = false }
        }
        onScheduleChanged?()
        let overtaken = feedsDone.flatMap { $0.published ? nil : $0.generation }
        return (domainDone, feedsDone?.failed ?? [], overtaken, feedsDone?.saved ?? true)
    }

    /// An enabled address feed whose download failed in a refresh (#497).
    /// Shared with the app, like the rest of the refresh result (#505).
    typealias FailedFeed = FailedAddressFeed

    /// What one download round did. A list whose source could not be read,
    /// or whose download could not be saved, is named here, so a caller never
    /// reports a partial refresh as done. Shared with the app, which shows it
    /// in its own language (#505).
    typealias DomainRefreshResult = BlocklistRefreshOutcome

    /// Test seam. When set, domain lists are read through this instead of the
    /// network; `nil` means the download failed.
    var domainListFetcher: (@Sendable (BlocklistInfo) async -> Set<String>?)?

    @discardableResult
    func refresh() async -> DomainRefreshResult {
        let round = startRound()
        let lists = store.allBlocklists().filter { $0.enabled }
        /// What each list's source carried, before hand edits, and from which
        /// address. Edits and the address are checked again when the result is
        /// built, because either may change while the slowest list downloads.
        var downloaded: [UUID: (url: String, names: Set<String>)] = [:]
        var failed: [String] = []
        var unsaved: [String] = []
        await withTaskGroup(of: (BlocklistInfo, DomainListFetch).self) { group in
            for list in lists {
                group.addTask { (list, await self.fetch(list)) }
            }
            for await (list, fetched) in group {
                // A list that failed to download must not be recorded as a
                // successful empty one, or Settings reports "0 entries,
                // updated just now" for a source that is simply gone. Nor may
                // it stop blocking: an outage or a helper restart while the
                // source is unreachable would otherwise silently drop every
                // name it carried (#252). What is stored for it, hand edits
                // included, keeps blocking until a download succeeds.
                // The reason is kept on the list itself, so a failure is shown
                // whichever download hit it: switching the list on, a profile
                // change, the helper's start or its schedule, not only the
                // ones the user started by hand (#513).
                let source: Set<String>
                switch fetched {
                case .names(let names):
                    source = names
                case .failed(let reason):
                    failed.append(list.name)
                    recordFailure(of: list, reason: reason, round: round)
                    PSLog.error(PSLog.dns,
                                "blocklist \(list.name) was not refreshed; its saved entries stay in effect")
                    continue
                }
                // Only the download's own fields are written, never `enabled`:
                // with downloads on a schedule (#491) the user may switch the
                // list off while one runs, and a stale copy would switch it
                // back on.
                // Kept per list, on disk, so the GUI can ask what is on a list
                // without anyone holding one in memory (#79). Hand edits are
                // reapplied after every download, which is the whole reason
                // they are stored apart from the entries (#97). The store
                // reads them again in every turn that saves the download, so
                // a name added by hand while this one finishes is in the
                // saved copy (#535). A list deleted meanwhile, or whose
                // address changed while this downloaded the old one, keeps
                // nothing of this download (#529). A download that could not
                // be stored, including one whose hand edits could not be read
                // (saving it without them would drop the names added by hand,
                // #647), counts as failed: the list is named as unsaved (not
                // as a failed download, #278), blocks from its saved copy and
                // is retried on the failure schedule.
                do {
                    guard try storeDownload(of: list, sourceDomains: source, round: round) else { continue }
                } catch {
                    unsaved.append(list.name)
                    recordFailure(of: list, reason: .notSaved, round: round)
                    PSLog.error(PSLog.helper,
                                "blocklist entries for \(list.name) could not be stored; its saved entries stay in effect: \(error: error)")
                    continue
                }
                downloaded[list.id] = (list.url, source)
            }
        }
        // Built from the lists as they are now, for the same reason: only
        // lists that are on, a download only while its list still has that
        // address, and with the hand edits as they are now. A list that
        // failed, was switched on, or got a new address during this refresh
        // blocks from its saved copy until its own download lands.
        var merged: Set<String> = []
        for list in store.allBlocklists() where list.enabled {
            if let fresh = downloaded[list.id], fresh.url == list.url,
               let edits = try? store.blocklistEdits(id: list.id) {
                merged.formUnion(edits.applied(to: fresh.names))
            } else {
                // Also when the edits can no longer be read: the saved copy
                // still has the last good edits applied, so it never drops a
                // name added by hand (#647).
                merged.formUnion(storedEntries(of: list))
            }
        }
        queue.sync { self.domains = merged }
        onUpdate?(merged.count)
        onDomainRefreshFinished?()
        return DomainRefreshResult(failedLists: failed, unsavedLists: unsaved)
    }

    /// Called after every domain list download round, whoever started it, so
    /// the app can read the lists' new counts and failures (#513).
    var onDomainRefreshFinished: (() -> Void)?

    /// Called once a download is over and the next one is scheduled, also
    /// after switching an address feed, so the app can show when that is
    /// (#869). `onDomainRefreshFinished` comes
    /// before that, while the download still counts as running.
    var onScheduleChanged: (() -> Void)?

    /// Two rounds can overlap (switching a list on during a scheduled one).
    /// Each round gets the next number. A failure is saved only when no
    /// newer round has stored a good download of the list: an older round's
    /// failure is older news than that download, and a newer round's failure
    /// is newer news than an older round's good download. Numbers rather than
    /// times, so a clock that is set back can't hide a failure, and rather
    /// than the list's update time, which hand edits also move. Guarded by
    /// `downloadOutcomeLock`.
    private var lastRound = 0
    private var goodDownloadRound: [UUID: Int] = [:]
    private let downloadOutcomeLock = NSLock()

    private func startRound() -> Int {
        downloadOutcomeLock.lock()
        defer { downloadOutcomeLock.unlock() }
        lastRound += 1
        return lastRound
    }

    /// Stores a good download and notes its round, as one step, so another
    /// round's failure can't slip in between (see recordFailure). Returns
    /// false when the list is gone or its address changed meanwhile.
    private func storeDownload(of list: BlocklistInfo, sourceDomains: Set<String>, round: Int) throws -> Bool {
        downloadOutcomeLock.lock()
        defer { downloadOutcomeLock.unlock() }
        guard try store.storeBlocklistDownload(id: list.id, fromURL: list.url,
                                               sourceDomains: sourceDomains, at: Date()) else {
            return false
        }
        goodDownloadRound[list.id] = max(goodDownloadRound[list.id] ?? 0, round)
        return true
    }

    /// Saves why this list's download failed. If even that cannot be saved,
    /// the log is all that is left; the refresh's own answer still names it.
    private func recordFailure(of list: BlocklistInfo, reason: DomainListFailure, round: Int) {
        downloadOutcomeLock.lock()
        defer { downloadOutcomeLock.unlock() }
        if let good = goodDownloadRound[list.id], good > round { return }
        do {
            try store.recordBlocklistDownloadFailure(id: list.id, fromURL: list.url, reason: reason.helperText)
        } catch {
            PSLog.error(PSLog.helper,
                        "the download failure of blocklist \(list.name) could not be saved: \(error: error)")
        }
    }

    /// One list's download: its names, or why there are none.
    enum DomainListFetch: Sendable {
        case names(Set<String>)
        case failed(DomainListFailure)
    }

    /// Rebuilds the matching set from what is already stored, without touching
    /// the network. A hand edit changes what should be blocked immediately;
    /// waiting for the next scheduled download would leave a name the user just
    /// removed blocked for hours (#97).
    func rebuildFromStore() {
        var merged: Set<String> = []
        for list in store.allBlocklists() where list.enabled {
            merged.formUnion(storedEntries(of: list))
        }
        queue.sync { self.domains = merged }
        onUpdate?(merged.count)
    }

    /// Everything stored for one list, read in short turns. What was read
    /// before a page that fails still counts, as it is saved and wanted.
    private func storedEntries(of list: BlocklistInfo) -> Set<String> {
        var entries: Set<String> = []
        do {
            try store.forEachBlocklistEntryPage(id: list.id) { entries.formUnion($0) }
        } catch {
            PSLog.error(PSLog.helper,
                        "the saved entries of blocklist \(list.name) could not all be read: \(error: error)")
        }
        return entries
    }

    /// Ceilings for one domain list download. A list larger than either is
    /// a failed download: its saved entries keep blocking, nothing new is
    /// kept from it, and the refresh names it as failed (#208). Both sit
    /// several times above the largest lists people use (HaGeZi Threat
    /// Intelligence in hosts format: about 27 MB and 1.03 million names in
    /// November 2026), so they only stop a broken or hostile source.
    enum DomainListLimits {
        static let maxBytes = 128 * 1024 * 1024
        static let maxEntries = 3_000_000
    }

    /// How long one list or feed may take to download in total. The largest
    /// lists people use (about 27 MB, see above) still fit at 50 KB a second,
    /// so this only ends a download that would hold a refresh open (#915).
    /// A variable only so a test can set a shorter one between refreshes.
    var downloadTimeLimit: TimeInterval = 600

    /// A failure carries a short reason for the user; an empty set means the
    /// source really carried no entries.
    private func fetch(_ list: BlocklistInfo) async -> DomainListFetch {
        if let domainListFetcher {
            return await domainListFetcher(list).map { .names($0) } ?? .failed(.failed)
        }
        // A hand-written list has no source. It has not failed to download;
        // there is nothing to download, and its entries are its edits (#97).
        if list.url.trimmingCharacters(in: .whitespaces).isEmpty { return .names([]) }
        guard let url = URL(string: list.url) else { return .failed(.invalidURL) }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.setValue("FreeFirewall/0.1", forHTTPHeaderField: "User-Agent")
        let session = URLSession.limited(toTotalSeconds: downloadTimeLimit)
        defer { session.invalidateAndCancel() }
        do {
            // `data(for:)` holds the whole response before anything here can
            // look at its size, so a huge or endless body would grow the
            // helper without bound. Reading the bytes lets the download stop
            // at the ceiling instead (#208).
            let (bytes, response) = try await session.bytes(for: req)
            // Without this check an error page parses into junk "domains":
            // GitHub's 404 body alone yields an entry called "Found".
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                PSLog.error(PSLog.dns, "blocklist \(list.name) returned HTTP \(public: http.statusCode)")
                return .failed(.http(status: http.statusCode))
            }
            let limit = DomainListLimits.maxBytes
            if response.expectedContentLength > Int64(limit) {
                PSLog.error(PSLog.dns, "blocklist \(list.name) is larger than the \(public: limit) byte limit; not loaded")
                return .failed(.tooLarge(byteLimit: limit))
            }
            var data = Data()
            data.reserveCapacity(min(limit, 1 * 1024 * 1024))
            for try await byte in bytes {
                guard data.count < limit else {
                    PSLog.error(PSLog.dns, "blocklist \(list.name) is larger than the \(public: limit) byte limit; not loaded")
                    return .failed(.tooLarge(byteLimit: limit))
                }
                data.append(byte)
            }
            guard let text = String(data: data, encoding: .utf8) else { return .failed(.notUTF8) }
            data = Data()
            guard let names = BlocklistManager.parse(text, maxEntries: DomainListLimits.maxEntries) else {
                PSLog.error(PSLog.dns,
                            "blocklist \(list.name) has more than \(public: DomainListLimits.maxEntries) names; not loaded")
                return .failed(.tooManyNames(limit: DomainListLimits.maxEntries))
            }
            return .names(names)
        } catch {
            PSLog.error(PSLog.dns, "blocklist fetch failed: \(list.name) - \(error: error)")
            return .failed(.other(error.localizedDescription))
        }
    }


    /// The names on a list, or `nil` once more than `maxEntries` distinct
    /// names turn up: a list cut at the ceiling would silently block only
    /// part of what it says, so it is refused whole.
    static func parse(_ text: String, maxEntries: Int) -> Set<String>? {
        var out: Set<String> = []
        // Names whose Adblock rule the list itself switches off again.
        var cancelled: Set<String> = []
        out.reserveCapacity(min(50_000, maxEntries))
        // One line at a time: `split` would first build an array of every
        // line, which for a body of tiny lines costs many times the body.
        // The shared walker also ends a line at "\r\n" (#545).
        var overLimit = false
        FeedText.forEachLine(in: text) { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            // "[Adblock Plus]" heads every Adblock-syntax list.
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("[") { return true }
            // An Adblock exception (`@@||lan^`) says what not to block (#852).
            if line.hasPrefix("@@") { return true }
            let separator: (Character) -> Bool = { $0 == " " || $0 == "\t" }
            let names: [Substring]
            if let end = line.firstIndex(where: separator),
               IPBlocklistAddress.parse(String(line[..<end])) != nil {
                // Hosts lines can list several names before an inline comment (#207).
                names = line[end...].prefix { $0 != "#" && $0 != ";" }.split(whereSeparator: separator)
            } else {
                // A plain-domain line holds one name; anything after it,
                // like an inline comment, is not a name to block (#830).
                let commentStart = line.firstIndex { $0 == "#" || $0 == ";" } ?? line.endIndex
                // Adblock element-hiding rules (`site##.ad`, `site#@#.ad`,
                // `#?#`, `#$#`, `#%#`) only hide parts of a page. The part
                // before the `#` is the site they apply to, never a name to
                // block, so the whole line is skipped.
                if commentStart > line.startIndex, commentStart < line.endIndex, line[commentStart] == "#",
                   !separator(line[line.index(before: commentStart)]) {
                    let next = line.index(after: commentStart)
                    if next < line.endIndex, "#@?$%".contains(line[next]) { return true }
                }
                let words = line[..<commentStart].split(whereSeparator: separator)
                guard let first = words.first else { return true }
                // An Adblock rule with more words carries options that
                // contain spaces (`||site^$csp=script-src 'self'`). Such a
                // rule rewrites or restricts a page, so it must not block
                // the whole site.
                if hasAdblockSyntax(first) && words.count > 1 { return true }
                names = [first]
            }
            for name in names {
                var host = String(name)
                var cancels = false
                if hasAdblockSyntax(name) {
                    guard let rule = adblockRule(name) else { continue }
                    (host, cancels) = rule
                }
                // DNSWire.readName omits the root dot from absolute names.
                if host.last == "." { host.removeLast() }
                host = host.lowercased()
                // "*.example.org" keeps its "*.", which `DNSPolicy` reads as
                // the names below example.org (#866).
                let base = host.hasPrefix("*.") ? String(host.dropFirst(2)) : host
                if base == "localhost" || base == "0.0.0.0" || base == "broadcasthost" { continue }
                guard canBeLookedUp(base) else { continue }
                if cancels { cancelled.insert(host) } else { out.insert(host) }
                if max(out.count, cancelled.count) > maxEntries { overLimit = true; return false }
            }
            return true
        }
        return overLimit ? nil : out.subtracting(cancelled)
    }

    /// Adblock options that still mean "block this site". `$important` only
    /// ranks a rule. `$all` and `$document` are how malware lists say that a
    /// site must not open at all.
    private static let wholeSiteOptions: Set<Substring> = ["important", "all", "document", "doc"]

    /// Whether a word is written as an Adblock rule, with or without the `||`
    /// in front (`example.org^`, #912). None of these characters is ever part
    /// of a plain name.
    private static func hasAdblockSyntax(_ word: Substring) -> Bool {
        word.utf8.contains { $0 == UInt8(ascii: "^") || $0 == UInt8(ascii: "|") || $0 == UInt8(ascii: "$") }
    }

    /// Whether a lookup can ever ask for this name, given without a leading
    /// `*.`. A `*`, a port, a path or an empty label (`ads*.example.org`,
    /// `.example.org`) never comes up in one, and neither does an address
    /// (`192.0.2.1^`), so it would count as an entry and block nothing (#912).
    /// Names outside ASCII are left as they are.
    private static func canBeLookedUp(_ host: String) -> Bool {
        var labelIsEmpty = true
        for byte in host.utf8 {
            switch byte {
            case UInt8(ascii: "."):
                if labelIsEmpty { return false }
                labelIsEmpty = true
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "-"), UInt8(ascii: "_"), 0x80...:
                labelIsEmpty = false
            default:
                return false
            }
        }
        if labelIsEmpty { return false }
        // Only a name ending in a digit can be an address, which spares the
        // check for nearly every line of a large list.
        guard let last = host.utf8.last, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(last) else { return true }
        return IPBlocklistAddress.ipv4(host) == nil
    }

    /// The name an Adblock rule blocks, or `nil` when the rule covers less
    /// than the whole name. DNS can only block a name whole,
    /// so a rule for one path (`||site^*/ad.js`) or with a narrowing option
    /// (`$denyallow=`, `$third-party`, `$script`) is left out, like any option
    /// not known here (#872). `cancels` marks a `$badfilter` rule, which
    /// switches the same rule off elsewhere in the list.
    ///
    /// Without the `||` a rule matches any address that contains its text, so
    /// `example.org^` always covers example.org and its subdomains, and those
    /// are what it blocks. `*.example.org^` covers the subdomains only. Text
    /// without a dot (`banner^`) is a piece of an address rather than a site
    /// and is left out.
    private static func adblockRule(_ text: Substring) -> (host: String, cancels: Bool)? {
        let isAnchored = text.hasPrefix("||")
        let rule = isAnchored ? text.dropFirst(2) : text
        let optionsStart = rule.firstIndex(of: "$") ?? rule.endIndex
        let pattern = rule[..<optionsStart]
        let hostEnd = pattern.firstIndex { $0 == "^" || $0 == "|" } ?? pattern.endIndex
        guard ["", "^", "|", "^|"].contains(pattern[hostEnd...]) else { return nil }
        guard isAnchored || pattern[..<hostEnd].dropLast().contains(".") else { return nil }
        var cancels = false
        for option in rule[optionsStart...].dropFirst().lowercased().split(separator: ",") {
            if option == "badfilter" {
                cancels = true
            } else if !wholeSiteOptions.contains(option) {
                return nil
            }
        }
        return (String(pattern[..<hostEnd]), cancels)
    }

    // MARK: - IP and CIDR feeds

    /// The configured address feeds, seeded from the catalog the first time.
    /// Persisted next to, never inside, the domain blocklist table.
    func ipFeeds() -> [IPBlocklistFeed] {
        if let cached = queue.sync(execute: { ipFeedsCache }) { return cached }
        let stored = store.getSetting(BlocklistManager.ipFeedsSettingKey)
            .flatMap { $0.data(using: .utf8) }
            .flatMap { try? JSONDecoder().decode([IPBlocklistFeed].self, from: $0) }
        let feeds = stored ?? IPBlocklistCatalog.defaults
        queue.sync { ipFeedsCache = feeds }
        return feeds
    }

    /// What a feed toggle came to.
    enum IPFeedToggleResult: Equatable {
        case changed
        case unknownFeed
        /// The change could not be saved, so nothing changed, in memory or
        /// on disk. Carries the reason.
        case notSaved(String)
    }

    /// Enables or disables one address feed. Returns false when the id is
    /// unknown or the change could not be saved, so a caller can answer
    /// honestly instead of silently doing nothing.
    @discardableResult
    func setIPFeedEnabled(idString: String, enabled: Bool) -> Bool {
        toggleIPFeed(idString: idString, enabled: enabled) == .changed
    }

    /// The toggle itself. The new state is saved first, and only applied once
    /// it is on disk: switching a feed off stores it as off and removes its
    /// saved copy in one transaction (#650), so a restart can never bring
    /// back a feed, or its addresses, the user switched off. When that fails
    /// nothing changes and the caller is told, rather than a switch-off that
    /// holds only until the next restart.
    func toggleIPFeed(idString: String, enabled: Bool) -> IPFeedToggleResult {
        _ = ipFeeds()
        ipPublishLock.lock()
        defer { ipPublishLock.unlock() }
        // Nothing else changes the feeds while the publish lock is held.
        let planned: (feeds: [IPBlocklistFeed], index: Int)? = queue.sync {
            guard var feeds = ipFeedsCache,
                  let index = feeds.firstIndex(where: {
                      $0.id.uuidString.caseInsensitiveCompare(idString) == .orderedSame
                  }) else { return nil }
            feeds[index].enabled = enabled
            return (feeds, index)
        }
        guard let (feeds, index) = planned else { return .unknownFeed }
        let id = feeds[index].id
        do {
            guard let text = Self.encodeIPFeeds(feeds) else {
                return .notSaved("the address feeds could not be encoded")
            }
            try store.saveIPFeedToggle(settingKey: BlocklistManager.ipFeedsSettingKey, feeds: text,
                                       removingCopyOf: enabled ? nil : id)
        } catch {
            PSLog.error(PSLog.pf, "IP blocklist \(feeds[index].name) could not be switched \(public: enabled ? "on" : "off"): \(error: error)")
            return .notSaved(error.localizedDescription)
        }
        queue.sync {
            ipFeedsCache = feeds
            if !enabled {
                ipLastGoodDownload[id] = nil
                ipUnsavedCopies.remove(id)
            }
            // A feed just switched on starts with a fresh backoff: its first
            // failed download is retried after an hour, not after however
            // long the other feeds have been failing (#491).
            if enabled { feedSchedule.failuresInARow = 0 }
            // Whatever refresh is in flight was planned without this change.
            ipRefreshGeneration += 1
        }
        return .changed
    }

    /// The feeds and what they block, for the app and the command-line tool.
    func ipFeedsReport(enforcementEnabled: Bool,
                       addressTableRefused: Bool = false,
                       resolverAddresses: [String] = []) -> IPFeedsReport {
        let refused = enforcementEnabled && addressTableRefused && !currentIPBlocklist().isEmpty
        let policy = ipBlocklistPolicy(enforcementEnabled: enforcementEnabled && !refused,
                                       resolverAddresses: resolverAddresses)
        return IPFeedsReport(feeds: policy.feeds, status: policy.status, addressTableRefused: refused)
    }

    /// Downloads every enabled address feed and rebuilds the matcher.
    ///
    /// Fail open, in both directions: a feed that cannot be fetched or is too
    /// large records why and adds nothing new. It keeps blocking what its last
    /// good download carried, in this helper run or saved before a restart,
    /// if it had one at the same address (#525, #650); otherwise it contributes no entries, and a refresh
    /// where every such feed fails leaves an empty set that blocks nothing. An
    /// address feed must never be able to take the machine off the network,
    /// least of all by failing.
    /// Returns false when a newer refresh or a toggle overtook this one, so
    /// its result was dropped rather than published.
    @discardableResult
    func refreshIPBlocklists() async -> Bool {
        await downloadIPFeeds().published
    }

    /// The feed download itself. Besides whether its result was published, it
    /// names every enabled feed that could not be read, for the refresh's
    /// answer (#497); the download schedule backs off on any of them (#491)
    /// even when a toggle overtook it.
    private func downloadIPFeeds() async -> (published: Bool, generation: Int, failed: [FailedFeed], saved: Bool) {
        _ = ipFeeds()
        let (generation, snapshot, lastGood): (Int, [IPBlocklistFeed], [UUID: (url: String, entries: [String])]) = queue.sync {
            ipRefreshGeneration += 1
            return (ipRefreshGeneration, ipFeedsCache ?? IPBlocklistCatalog.defaults, ipLastGoodDownload)
        }
        var feeds = snapshot
        let enabled = feeds.enumerated().filter { $0.element.enabled }
        guard !enabled.isEmpty else {
            let applied = applyIPEntries([], to: feeds, lastGood: [:], generation: generation, failed: [])
            return (applied.published, generation, [], applied.saved)
        }

        var failed: [FailedFeed] = []
        var bodies: [Int: IPFeedFetchResult] = [:]
        await withTaskGroup(of: (Int, IPFeedFetchResult).self) { group in
            for (index, feed) in enabled {
                group.addTask { (index, await self.fetchIPFeed(feed)) }
            }
            for await (index, result) in group { bodies[index] = result }
        }

        var entries: [String] = []
        entries.reserveCapacity(IPBlocklistLimits.maxRanges)
        /// Only enabled feeds carry a copy forward, so one switched off or
        /// removed meanwhile drops out with this refresh.
        var keptGood: [UUID: (url: String, entries: [String])] = [:]
        for (index, feed) in enabled {
            switch bodies[index] {
            case .some(.body(let text)):
                let parsed = IPBlocklistFeedParser.entries(from: text)
                // Counting happens on the built set, not on the raw lines, so
                // the number the UI shows is the number that can actually
                // match.
                let built = IPBlocklistSet(entries: parsed)
                feeds[index].entryCount = built.acceptedEntryCount
                feeds[index].rejectedCount = built.rejectedEntryCount
                feeds[index].lastUpdated = Date()
                feeds[index].lastError = nil
                feeds[index].keptLastDownload = nil
                keptGood[feed.id] = (feed.url, built.acceptedEntries)
                let remaining = max(0, IPBlocklistLimits.maxRanges - entries.count)
                let loaded = min(remaining, built.acceptedEntries.count)
                entries.append(contentsOf: built.acceptedEntries.prefix(loaded))
                feeds[index].loadedEntryCount = loaded
                if built.acceptedEntries.count > remaining {
                    feeds[index].lastError = loaded == 0
                        ? IPFeedFailure.rangeLimitReachedBefore.helperText
                        : IPFeedFailure.rangeLimitReachedPartway.helperText
                }
            case .some(.failure(let reason)):
                keepLastDownload(of: feed, at: index, reason: reason, lastGood: lastGood,
                                 into: &entries, feeds: &feeds, kept: &keptGood)
                failed.append(FailedFeed(name: feed.name, keptLastDownload: feeds[index].keptLastDownload == true))
            case .none:
                keepLastDownload(of: feed, at: index, reason: IPFeedFailure.notRead.helperText, lastGood: lastGood,
                                 into: &entries, feeds: &feeds, kept: &keptGood)
                failed.append(FailedFeed(name: feed.name, keptLastDownload: feeds[index].keptLastDownload == true))
            }
        }

        let applied = applyIPEntries(entries, to: feeds, lastGood: keptGood, generation: generation, failed: failed)
        return (applied.published, generation, failed, applied.saved)
    }

    /// A feed whose download failed. With a good download at the same
    /// address, from this helper run or saved before a restart, it keeps blocking those addresses and says
    /// so; one that never downloaded, or whose address changed, blocks
    /// nothing (fail open). Either way the reason is recorded.
    private func keepLastDownload(of feed: IPBlocklistFeed, at index: Int, reason: String,
                                  lastGood: [UUID: (url: String, entries: [String])],
                                  into entries: inout [String], feeds: inout [IPBlocklistFeed],
                                  kept: inout [UUID: (url: String, entries: [String])]) {
        feeds[index].lastError = reason
        guard let good = lastGood[feed.id], good.url == feed.url else {
            feeds[index].loadedEntryCount = 0
            feeds[index].keptLastDownload = nil
            PSLog.error(PSLog.pf, "IP blocklist \(feeds[index].name) unavailable: \(reason); it is enforcing nothing")
            return
        }
        kept[feed.id] = good
        let remaining = max(0, IPBlocklistLimits.maxRanges - entries.count)
        let loaded = min(remaining, good.entries.count)
        // A copy the range limit leaves no room for blocks nothing, and says
        // so like any other feed that blocks nothing.
        guard loaded > 0 || good.entries.isEmpty else {
            feeds[index].loadedEntryCount = 0
            feeds[index].keptLastDownload = nil
            PSLog.error(PSLog.pf, "IP blocklist \(feeds[index].name) unavailable: \(reason); its last download does not fit under the range limit, so it is enforcing nothing")
            return
        }
        entries.append(contentsOf: good.entries.prefix(loaded))
        feeds[index].loadedEntryCount = loaded
        feeds[index].keptLastDownload = true
        PSLog.error(PSLog.pf, "IP blocklist \(feeds[index].name) unavailable: \(reason); still enforcing \(loaded) entries from its last download")
    }

    /// A toggle, then a refresh, returning once a refresh that started after
    /// the toggle has been published, so the caller answers with counts from
    /// a download that already includes the change (#493).
    ///
    /// When another refresh overtakes this one, this one is dropped and the
    /// newer one carries the change, because it read the feeds after the
    /// toggle. So this waits for that one instead of downloading again, which
    /// let two switches flipped close together keep cancelling each other's
    /// downloads. Every toggle is followed by a refresh, and the newest
    /// refresh always publishes, so the wait always ends.
    func setIPFeedEnabledAndRefresh(idString: String, enabled: Bool) async -> Bool {
        await toggleIPFeedAndRefresh(idString: idString, enabled: enabled) == .changed
    }

    func toggleIPFeedAndRefresh(idString: String, enabled: Bool) async -> IPFeedToggleResult {
        let result = toggleIPFeed(idString: idString, enabled: enabled)
        guard result == .changed else { return result }
        let toggleGeneration = queue.sync { ipRefreshGeneration }
        if await refreshIPBlocklists() { return .changed }
        await waitForIPPublish(after: toggleGeneration)
        return .changed
    }

    private func waitForIPPublish(after generation: Int) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let alreadyPublished: Bool = queue.sync {
                if ipPublishedGeneration > generation { return true }
                ipPublishWaiters.append((generation, continuation))
                return false
            }
            if alreadyPublished { continuation.resume() }
        }
    }

    /// The current address matcher. Immutable, so a caller can hold it across
    /// a verdict without locking.
    func currentIPBlocklist() -> IPBlocklistSet {
        queue.sync { ipSet }
    }

    /// One immutable value carrying the set, the bypasses that outrank it, and
    /// whether enforcement is on at all.
    func ipBlocklistPolicy(enforcementEnabled: Bool, resolverAddresses: [String] = []) -> IPBlocklistPolicy {
        IPBlocklistPolicy(
            enforcementEnabled: enforcementEnabled,
            blocked: currentIPBlocklist(),
            resolverAddresses: resolverAddresses,
            feeds: ipFeeds()
        )
    }

    private func applyIPEntries(_ entries: [String], to feeds: [IPBlocklistFeed],
                                lastGood: [UUID: (url: String, entries: [String])],
                                generation: Int, failed: [FailedFeed]) -> (published: Bool, saved: Bool) {
        let set = IPBlocklistSet(entries: entries)
        let finished = clock()
        ipPublishLock.lock()
        defer { ipPublishLock.unlock() }
        let published: (feeds: [IPBlocklistFeed], copiesToSave: [UUID])? = queue.sync {
            // A newer refresh or a toggle happened while this one downloaded.
            // The newer refresh publishes; this result is already out of date.
            guard generation == ipRefreshGeneration else { return nil }
            let previous = ipLastGoodDownload
            let copiesToSave = lastGood.compactMap { id, copy -> UUID? in
                guard let old = previous[id], old.url == copy.url, old.entries == copy.entries,
                      !ipUnsavedCopies.contains(id) else { return id }
                return nil
            }
            ipSet = set
            ipFeedsCache = feeds
            ipLastGoodDownload = lastGood
            ipPublishedGeneration = generation
            ipPublishedFailedFeeds = failed
            return (feeds, copiesToSave)
        }
        guard let published else { return (false, true) }
        let saved = storeIPFeeds(published.feeds)
        queue.sync { if ipPublishedGeneration == generation { ipPublishedFeedsSaveFailed = !saved } }
        // The schedule follows the result that is enforced, whichever path
        // downloaded it: a toggle's download that failed brings the retry
        // forward to an hour, and an older clean download dropped above
        // cannot push it back out to a day (#491). It is recorded once the
        // save is known, so feed settings that could not be saved are retried
        // after an hour like a failed download (#628).
        queue.sync { feedSchedule.record(at: finished, succeeded: failed.isEmpty && saved) }
        onScheduleChanged?()
        saveIPFeedCopies(published.copiesToSave, of: published.feeds, from: lastGood)
        onIPBlocklistUpdate?(set, published.feeds)
        // Released once pf has the set, so a waiting toggle answers with what
        // is enforced.
        let ready: [CheckedContinuation<Void, Never>] = queue.sync {
            let due = ipPublishWaiters.filter { $0.after < generation }.map(\.resume)
            ipPublishWaiters.removeAll { $0.after < generation }
            return due
        }
        ready.forEach { $0.resume() }
        return (true, saved)
    }

    /// Saves the copies that changed and drops those of feeds that no longer
    /// have one, so the store always matches what a failed download would
    /// block from. Called under `ipPublishLock`, in publish order.
    private func saveIPFeedCopies(_ ids: [UUID], of feeds: [IPBlocklistFeed],
                                  from lastGood: [UUID: (url: String, entries: [String])]) {
        do {
            try store.removeIPFeedCopies(notIn: Set(lastGood.keys))
        } catch {
            PSLog.error(PSLog.pf, "IP blocklist copies of feeds that are off could not be removed: \(error: error)")
        }
        var unsaved: Set<UUID> = []
        for id in ids {
            guard let copy = lastGood[id] else { continue }
            let name = feeds.first(where: { $0.id == id })?.name ?? id.uuidString
            switch store.setIPFeedCopy(id: id, url: copy.url, entries: copy.entries) {
            case .saved:
                break
            case .tooLarge:
                // Not retried: the same copy stays too large.
                PSLog.error(PSLog.pf, "IP blocklist \(name): its last download is over the size bound and is not saved, so after a restart it blocks nothing until it downloads again")
            case .failed:
                unsaved.insert(id)
                PSLog.error(PSLog.pf, "IP blocklist \(name): its last download could not be saved, so after a restart it blocks nothing until it downloads again")
            }
        }
        queue.sync { ipUnsavedCopies = unsaved.intersection(ipLastGoodDownload.keys) }
    }

    /// Returns whether the feed settings reached the disk. A failure is logged
    /// and reported by the caller: the cache and pf already use the new state,
    /// but a restart would bring back the one saved before (#628).
    private func storeIPFeeds(_ feeds: [IPBlocklistFeed]) -> Bool {
        guard let text = Self.encodeIPFeeds(feeds) else {
            PSLog.error(PSLog.pf, "IP blocklist feed settings could not be encoded, so after a restart the feeds come back as last saved")
            return false
        }
        do {
            try store.setSetting(BlocklistManager.ipFeedsSettingKey, text)
            return true
        } catch {
            PSLog.error(PSLog.pf, "IP blocklist feed settings could not be saved, so after a restart the feeds come back as last saved: \(error: error)")
            return false
        }
    }

    private static func encodeIPFeeds(_ feeds: [IPBlocklistFeed]) -> String? {
        guard let data = try? JSONEncoder().encode(feeds) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func fetchIPFeed(_ feed: IPBlocklistFeed) async -> IPFeedFetchResult {
        if let ipFeedFetcher { return await ipFeedFetcher(feed) }
        guard let url = URL(string: feed.url), url.scheme == "https" else {
            return .failure(IPFeedFailure.notHTTPS.helperText)
        }
        return await downloadIPFeed(from: url)
    }

    /// Apart from `fetchIPFeed` so a test can read from a local server, which
    /// has no HTTPS.
    func downloadIPFeed(from url: URL) async -> IPFeedFetchResult {
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.setValue("FreeFirewall/0.1", forHTTPHeaderField: "User-Agent")
        let session = URLSession.limited(toTotalSeconds: downloadTimeLimit)
        defer { session.invalidateAndCancel() }
        do {
            // `data(for:)` waits for and allocates the complete response before
            // this code can inspect its size. AsyncBytes lets us stop at the
            // hard byte ceiling, so a hostile or accidentally huge feed never
            // becomes an unbounded allocation.
            let (bytes, response) = try await session.bytes(for: request)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return .failure(IPFeedFailure.http(status: http.statusCode).helperText)
            }
            var data = Data()
            data.reserveCapacity(min(IPBlocklistLimits.maxFeedBytes, 1 * 1024 * 1024))
            for try await byte in bytes {
                guard data.count < IPBlocklistLimits.maxFeedBytes else {
                    return .failure(IPFeedFailure.tooLarge(byteLimit: IPBlocklistLimits.maxFeedBytes).helperText)
                }
                data.append(byte)
            }
            guard let text = String(data: data, encoding: .utf8) else {
                return .failure(IPFeedFailure.notUTF8.helperText)
            }
            return .body(text)
        } catch {
            return .failure("\(error.localizedDescription)")
        }
    }
}
