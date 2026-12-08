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
    /// address feed again (#491). Without this a helper that runs for weeks
    /// keeps whatever it fetched at start.
    static let scheduledRefreshInterval: TimeInterval = 24 * 60 * 60
    /// How soon a scheduled download that failed is tried again. A feed that
    /// fails before its first good download enforces nothing (fail open), and
    /// one that fails later enforces an ageing copy (#525), so waiting a whole
    /// day to recover from a network that was briefly down would leave the
    /// user unprotected or out of date for it.
    /// The wait doubles with every failure in a row, up to the normal day, so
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

        func isDue(at now: Date) -> Bool {
            guard !running else { return false }
            guard let last else { return true }
            let elapsed = now.timeIntervalSince(last)
            // A clock set back makes `elapsed` negative; that is treated as
            // due rather than as "wait until the clock catches up".
            return elapsed < 0 || elapsed >= BlocklistManager.scheduledWait(afterFailuresInARow: failuresInARow)
        }

        mutating func record(at now: Date, succeeded: Bool) {
            last = now
            failuresInARow = succeeded ? 0 : failuresInARow + 1
        }
    }
    private var domainSchedule = DownloadSchedule()
    private var feedSchedule = DownloadSchedule()

    static func scheduledWait(afterFailuresInARow failures: Int) -> TimeInterval {
        guard failures > 0 else { return scheduledRefreshInterval }
        let doubled = failedRefreshRetryInterval * pow(2, Double(min(failures - 1, 16)))
        return min(doubled, scheduledRefreshInterval)
    }

    init(store: RuleStore) {
        self.store = store
        // Only copies of feeds that are on, at the address they came from:
        // a copy whose removal at switch-off didn't reach the disk must not
        // come back with the helper.
        let feeds = ipFeeds()
        self.ipLastGoodDownload = store.ipFeedCopies().filter { id, copy in
            feeds.contains { $0.id == id && $0.enabled && $0.url == copy.url }
        }
    }

    /// Downloads the domain lists and the address feeds side by side. This is
    /// what "Refresh Lists", `freesnitch blocklists refresh` and a profile's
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

    /// Downloads whichever kind is due: a day after its last clean download,
    /// an hour after a first failure and twice as long after each further
    /// one, never longer than a day. Meant to be called on a short tick;
    /// wall-clock time is compared rather than a timer relied on, because a
    /// timer does not count while the Mac sleeps. Returns whether anything
    /// was downloaded.
    @discardableResult
    func refreshIfDue() async -> Bool {
        let now = clock()
        // Checked and claimed in one step, so two ticks can't both start.
        let (domainsDue, feedsDue): (Bool, Bool) = queue.sync {
            let due = (domainSchedule.isDue(at: now), feedSchedule.isDue(at: now))
            if due.0 { domainSchedule.running = true }
            if due.1 { feedSchedule.running = true }
            return due
        }
        guard domainsDue || feedsDue else { return false }
        await refresh(domains: domainsDue, feeds: feedsDue)
        return true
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
        let overtaken = feedsDone.flatMap { $0.published ? nil : $0.generation }
        return (domainDone, feedsDone?.failed ?? [], overtaken, feedsDone?.saved ?? true)
    }

    /// An enabled address feed whose download failed in a refresh (#497).
    struct FailedFeed: Sendable, Equatable {
        var name: String
        /// Whether it still blocks the addresses of its last good download.
        /// One that never downloaded, or whose address changed, blocks
        /// nothing until it downloads (fail open).
        var keptLastDownload: Bool
    }

    /// What one download round did. A list whose source could not be read,
    /// or whose download could not be saved, is named here, so a caller never
    /// reports a partial refresh as done.
    struct DomainRefreshResult: Sendable, Equatable {
        /// Enabled lists whose download failed. Their last saved entries are
        /// still what blocks for them.
        var failedLists: [String]
        /// Enabled lists that downloaded but whose names could not be saved
        /// (#278). Nothing of that download blocks: the saved copy, count and
        /// time stay as they were, and that saved copy is what blocks.
        var unsavedLists: [String] = []
        /// Enabled address feeds whose download failed (#497).
        var failedFeeds: [FailedFeed] = []
        /// The address feeds' settings (switches, counts, update times) could
        /// not be saved (#628). What is enforced now is right, but after a
        /// restart the feeds come back as they were last saved.
        var feedsNotSaved = false

        var isComplete: Bool { failedLists.isEmpty && unsavedLists.isEmpty && failedFeeds.isEmpty && !feedsNotSaved }

        /// A few short sentences for the app and the command-line tool, or nil
        /// when every enabled list downloaded and was saved.
        var failureMessage: String? {
            guard !isComplete else { return nil }
            var parts: [String] = []
            if !failedLists.isEmpty {
                parts.append("Could not download \(failedLists.sorted().joined(separator: ", ")).")
            }
            if !unsavedLists.isEmpty {
                let names = unsavedLists.sorted().joined(separator: ", ")
                parts.append(unsavedLists.count == 1
                    ? "Downloaded \(names) but could not save it."
                    : "Downloaded \(names) but could not save them.")
            }
            let count = failedLists.count + unsavedLists.count
            if count > 0 {
                parts.append(count == 1
                    ? "Its last saved entries are still blocked."
                    : "Their last saved entries are still blocked.")
            }
            parts.append(contentsOf: Self.feedSentences(failedFeeds))
            if feedsNotSaved {
                parts.append("The address feed settings could not be saved, so after a restart the feeds come back as they were last saved.")
            }
            return parts.joined(separator: " ")
        }

        /// One sentence for the feeds that still block their last download
        /// and one for those that block nothing, so the user can tell which
        /// addresses are still covered.
        private static func feedSentences(_ feeds: [FailedFeed]) -> [String] {
            var sentences: [String] = []
            let kept = feeds.filter(\.keptLastDownload).map(\.name).sorted()
            let empty = feeds.filter { !$0.keptLastDownload }.map(\.name).sorted()
            if !kept.isEmpty {
                let names = kept.joined(separator: ", ")
                sentences.append(kept.count == 1
                    ? "Could not download the address feed \(names). It still blocks the addresses from its last download."
                    : "Could not download the address feeds \(names). They still block the addresses from their last download.")
            }
            if !empty.isEmpty {
                let names = empty.joined(separator: ", ")
                sentences.append(empty.count == 1
                    ? "Could not download the address feed \(names). It blocks nothing until it downloads."
                    : "Could not download the address feeds \(names). They block nothing until they download.")
            }
            return sentences
        }
    }

    /// Test seam. When set, domain lists are read through this instead of the
    /// network; `nil` means the download failed.
    var domainListFetcher: (@Sendable (BlocklistInfo) async -> Set<String>?)?

    @discardableResult
    func refresh() async -> DomainRefreshResult {
        let lists = store.allBlocklists().filter { $0.enabled }
        /// What each list's source carried, before hand edits, and from which
        /// address. Edits and the address are checked again when the result is
        /// built, because either may change while the slowest list downloads.
        var downloaded: [UUID: (url: String, names: Set<String>)] = [:]
        var failed: [String] = []
        var unsaved: [String] = []
        await withTaskGroup(of: (BlocklistInfo, Set<String>?).self) { group in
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
                guard let source = fetched else {
                    failed.append(list.name)
                    PSLog.error(PSLog.dns,
                                "blocklist \(list.name) was not refreshed; its saved entries stay in effect")
                    continue
                }
                // Hand edits are reapplied after every download, which is the
                // whole reason they are stored apart from the entries (#97).
                // Edits that cannot be read are not "no edits": saving the
                // download without them would drop the names added by hand.
                // The list is named as unsaved and its saved copy, edits
                // applied, keeps blocking (#647).
                let edits: BlocklistEdits
                do {
                    edits = try store.blocklistEdits(id: list.id)
                } catch {
                    unsaved.append(list.name)
                    PSLog.error(PSLog.helper,
                                "hand edits of blocklist \(list.name) could not be read; its saved entries stay in effect: \(error: error)")
                    continue
                }
                let set = BlocklistManager.applying(edits, to: source)
                // Only the download's own fields are written, never `enabled`:
                // with downloads on a schedule (#491) the user may switch the
                // list off while one runs, and a stale copy would switch it
                // back on.
                // Kept per list, on disk, so the GUI can ask what is on a list
                // without anyone holding one in memory (#79). A list deleted
                // meanwhile, or whose address changed while this downloaded
                // the old one, keeps nothing of this download; the check and
                // the write are one transaction so no change can slip between
                // them (#529). A download that could not be stored counts as
                // failed: the list is named as unsaved (not as a failed
                // download, #278), blocks from its saved copy and is retried
                // on the failure schedule.
                do {
                    guard try self.store.storeBlocklistDownload(id: list.id, fromURL: list.url,
                                                                domains: Array(set), at: Date()) else {
                        continue
                    }
                } catch {
                    unsaved.append(list.name)
                    PSLog.error(PSLog.helper,
                                "blocklist entries for \(list.name) could not be stored: \(error: error)")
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
                merged.formUnion(BlocklistManager.applying(edits, to: fresh.names))
            } else {
                // Also when the edits can no longer be read: the saved copy
                // still has the last good edits applied, so it never drops a
                // name added by hand (#647).
                merged.formUnion(storedEntries(of: list))
            }
        }
        queue.sync { self.domains = merged }
        onUpdate?(merged.count)
        return DomainRefreshResult(failedLists: failed, unsavedLists: unsaved)
    }

    private static func applying(_ edits: BlocklistEdits, to source: Set<String>) -> Set<String> {
        var set = source
        set.formUnion(edits.added)
        set.subtract(edits.removed)
        return set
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

    /// Everything stored for one list, read in bounded pages.
    private func storedEntries(of list: BlocklistInfo) -> Set<String> {
        var entries: Set<String> = []
        var offset = 0
        while true {
            let page = store.blocklistEntries(blocklistID: list.id,
                                              search: "",
                                              offset: offset,
                                              limit: BlocklistEntryQuery.maximumLimit)
            entries.formUnion(page.entries)
            offset += page.entries.count
            if page.entries.isEmpty || offset >= page.total { break }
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

    /// `nil` means the download failed; an empty set means the source really
    /// carried no entries.
    private func fetch(_ list: BlocklistInfo) async -> Set<String>? {
        if let domainListFetcher { return await domainListFetcher(list) }
        // A hand-written list has no source. It has not failed to download;
        // there is nothing to download, and its entries are its edits (#97).
        if list.url.trimmingCharacters(in: .whitespaces).isEmpty { return [] }
        guard let url = URL(string: list.url) else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.setValue("FreeSnitch/0.1", forHTTPHeaderField: "User-Agent")
        do {
            // `data(for:)` holds the whole response before anything here can
            // look at its size, so a huge or endless body would grow the
            // helper without bound. Reading the bytes lets the download stop
            // at the ceiling instead (#208).
            let (bytes, response) = try await URLSession.shared.bytes(for: req)
            // Without this check an error page parses into junk "domains":
            // GitHub's 404 body alone yields an entry called "Found".
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                PSLog.error(PSLog.dns, "blocklist \(list.name) returned HTTP \(public: http.statusCode)")
                return nil
            }
            let limit = DomainListLimits.maxBytes
            if response.expectedContentLength > Int64(limit) {
                PSLog.error(PSLog.dns, "blocklist \(list.name) is larger than the \(public: limit) byte limit; not loaded")
                return nil
            }
            var data = Data()
            data.reserveCapacity(min(limit, 1 * 1024 * 1024))
            for try await byte in bytes {
                guard data.count < limit else {
                    PSLog.error(PSLog.dns, "blocklist \(list.name) is larger than the \(public: limit) byte limit; not loaded")
                    return nil
                }
                data.append(byte)
            }
            guard let text = String(data: data, encoding: .utf8) else { return nil }
            data = Data()
            guard let names = BlocklistManager.parse(text, maxEntries: DomainListLimits.maxEntries) else {
                PSLog.error(PSLog.dns,
                            "blocklist \(list.name) has more than \(public: DomainListLimits.maxEntries) names; not loaded")
                return nil
            }
            return names
        } catch {
            PSLog.error(PSLog.dns, "blocklist fetch failed: \(list.name) - \(error: error)")
            return nil
        }
    }

    /// The names on a list, or `nil` once more than `maxEntries` distinct
    /// names turn up: a list cut at the ceiling would silently block only
    /// part of what it says, so it is refused whole.
    static func parse(_ text: String, maxEntries: Int) -> Set<String>? {
        var out: Set<String> = []
        out.reserveCapacity(min(50_000, maxEntries))
        // One line at a time: `split` would first build an array of every
        // line, which for a body of tiny lines costs many times the body.
        var next = text.startIndex
        while next < text.endIndex {
            let end = text[next...].firstIndex(of: "\n") ?? text.endIndex
            let raw = text[next..<end]
            next = end < text.endIndex ? text.index(after: end) : end
            let line = raw.trimmingCharacters(in: .whitespaces)
            // "[Adblock Plus]" heads every Adblock-syntax list.
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("[") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if parts.isEmpty { continue }
            var host = parts.last ?? ""
            if parts.count >= 2, (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::1") {
                host = parts[1]
            }
            if host.hasPrefix("||") {
                let idx = host.firstIndex(of: "^") ?? host.endIndex
                host = String(host[host.index(host.startIndex, offsetBy: 2)..<idx])
            }
            host = host.lowercased()
            if host.contains("/") { continue }
            if host == "localhost" || host == "0.0.0.0" || host == "broadcasthost" { continue }
            if host.isEmpty { continue }
            out.insert(host)
            if out.count > maxEntries { return nil }
        }
        return out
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
                        ? "combined IP blocklist range limit reached by earlier feeds; this feed was not loaded"
                        : "combined IP blocklist range limit reached; feed tail was not loaded"
                }
            case .some(.failure(let reason)):
                keepLastDownload(of: feed, at: index, reason: reason, lastGood: lastGood,
                                 into: &entries, feeds: &feeds, kept: &keptGood)
                failed.append(FailedFeed(name: feed.name, keptLastDownload: feeds[index].keptLastDownload == true))
            case .none:
                keepLastDownload(of: feed, at: index, reason: "feed was not read", lastGood: lastGood,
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
            return .failure("feed URL is not an https URL")
        }
        var request = URLRequest(url: url, timeoutInterval: 30)
        request.setValue("FreeSnitch/0.1", forHTTPHeaderField: "User-Agent")
        do {
            // `data(for:)` waits for and allocates the complete response before
            // this code can inspect its size. AsyncBytes lets us stop at the
            // hard byte ceiling, so a hostile or accidentally huge feed never
            // becomes an unbounded allocation.
            let (bytes, response) = try await URLSession.shared.bytes(for: request)
            if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                return .failure("HTTP \(http.statusCode)")
            }
            var data = Data()
            data.reserveCapacity(min(IPBlocklistLimits.maxFeedBytes, 1 * 1024 * 1024))
            for try await byte in bytes {
                guard data.count < IPBlocklistLimits.maxFeedBytes else {
                    return .failure("feed is larger than the \(IPBlocklistLimits.maxFeedBytes) byte limit")
                }
                data.append(byte)
            }
            guard let text = String(data: data, encoding: .utf8) else {
                return .failure("feed body is not UTF-8")
            }
            return .body(text)
        } catch {
            return .failure("\(error.localizedDescription)")
        }
    }
}
