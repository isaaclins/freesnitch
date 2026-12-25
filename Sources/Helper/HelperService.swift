import Foundation

/// Owns the pending DNS "ask" decisions that sit between the DNS proxy and the
/// connected GUI clients.
///
/// Three properties matter here, and each one is a bug this type exists to
/// prevent:
/// - every completion runs exactly once, so a late GUI answer that arrives
///   after a timeout cannot reply to the same query twice
/// - no completion and no XPC call ever runs while the lock is held
/// - the table is bounded, so a missing or wedged GUI cannot grow it forever
final class DNSAskCoordinator: @unchecked Sendable {
    /// Fail open, exactly like the network extension's no-GUI path. FreeFirewall
    /// must never turn a missing or silent decision UI into a name resolution
    /// outage, so an ask that nobody answers resolves to allow and the query is
    /// forwarded normally. Blocking is only ever the result of a rule or of a
    /// human saying no.
    static let defaultDecision = true

    /// The same budget FilterDataProvider gives its own ask path, so both
    /// interactive paths wait the same 60 seconds for a human.
    static let askTimeout: TimeInterval = 60

    /// Hard bound on outstanding asks. Past this, new asks resolve with the
    /// default immediately instead of queueing, so a GUI that never answers
    /// cannot turn every asked domain into a retained closure.
    static let capacity = 128

    enum Admission: Equatable {
        /// The table was full: the completion already ran with the default and
        /// nothing is pending.
        case resolvedImmediately
        /// First waiter for this domain; the caller should broadcast an alert.
        case startedAsk
        /// An alert for this domain is already outstanding. Do not broadcast a
        /// second one; the answer wakes every waiter.
        case joinedAsk
    }

    private struct Waiter {
        let id: UInt64
        let completion: (Bool) -> Void
    }

    private var pendingAsks: [String: [Waiter]] = [:]
    private var waiterCount = 0
    private var nextWaiterID: UInt64 = 0
    private let askLock = NSLock()
    /// Timeouts fire on their own utility queue. They must never share a queue
    /// with DNS handling, because a timeout that waits behind query processing
    /// is the same hang it is supposed to break.
    private let askTimeoutQueue = DispatchQueue(label: "io.isaaclins.freesnitch.dns-ask-timeout", qos: .utility)

    /// Number of waiters currently parked. Test seam and diagnostics.
    var outstandingWaiters: Int {
        askLock.lock()
        let count = waiterCount
        askLock.unlock()
        return count
    }

    /// Number of distinct domains currently parked.
    var outstandingDomains: Int {
        askLock.lock()
        let count = pendingAsks.count
        askLock.unlock()
        return count
    }

    /// Runs one complete ask.
    ///
    /// `sendAlert` hands the question to the connected clients and returns how
    /// many of them actually received it. It runs outside the lock, because it
    /// performs XPC. A return of zero means there is nobody who could ever
    /// answer, and the ask resolves with the default right away.
    func ask(domain: String,
             timeout: TimeInterval? = nil,
             completion: @escaping (Bool) -> Void,
             sendAlert: (_ answer: @escaping (Bool) -> Void) -> Int) {
        switch admit(domain: domain, timeout: timeout, completion: completion) {
        case .resolvedImmediately:
            // The bound was hit; the completion already ran with the default.
            return
        case .joinedAsk:
            // An alert for this domain is already outstanding. Coalesce onto it
            // instead of raising a second identical prompt.
            return
        case .startedAsk:
            break
        }
        let delivered = sendAlert { [weak self] allow in
            self?.resolve(domain: domain, allow: allow)
        }
        if delivered <= 0 {
            // Nobody received the question, so nobody can ever answer it. Fail
            // open now instead of holding the query until the application's
            // resolver gives up, the same choice the network extension makes
            // when no GUI is attached.
            PSLog.error(PSLog.dns, "No client received the DNS alert for '\(domain)'; resolving with the fail-open default.")
            resolve(domain: domain, allow: Self.defaultDecision)
        }
    }

    /// Parks a completion until someone answers, the timeout expires, or the
    /// caller resolves it. `timeout` exists so tests can use a short budget;
    /// production always uses `askTimeout`.
    func admit(domain: String, timeout: TimeInterval? = nil, completion: @escaping (Bool) -> Void) -> Admission {
        askLock.lock()
        if waiterCount >= Self.capacity {
            askLock.unlock()
            PSLog.error(PSLog.dns, "DNS ask table is at its \(public: Self.capacity) entry bound; resolving '\(domain)' with the fail-open default.")
            completion(Self.defaultDecision)
            return .resolvedImmediately
        }
        nextWaiterID &+= 1
        let waiterID = nextWaiterID
        let isFirstForDomain = pendingAsks[domain] == nil
        pendingAsks[domain, default: []].append(Waiter(id: waiterID, completion: completion))
        waiterCount += 1
        askLock.unlock()

        let budget = timeout ?? Self.askTimeout
        askTimeoutQueue.asyncAfter(deadline: .now() + budget) { [weak self] in
            self?.expire(domain: domain, waiterID: waiterID)
        }
        return isFirstForDomain ? .startedAsk : .joinedAsk
    }

    /// Wakes every waiter parked on this domain. Coalescing is deliberate: one
    /// alert answers every in-flight query for the same name instead of the
    /// second query silently overwriting and abandoning the first completion.
    /// A second answer for the same domain finds an empty slot and does
    /// nothing, which is what makes each completion run exactly once.
    func resolve(domain: String, allow: Bool) {
        askLock.lock()
        let waiters = pendingAsks.removeValue(forKey: domain) ?? []
        waiterCount -= waiters.count
        askLock.unlock()
        for waiter in waiters { waiter.completion(allow) }
    }

    /// Resolves one specific waiter whose budget ran out, leaving any other
    /// waiter for the same domain still waiting for the human.
    private func expire(domain: String, waiterID: UInt64) {
        askLock.lock()
        var waiters = pendingAsks[domain] ?? []
        guard let index = waiters.firstIndex(where: { $0.id == waiterID }) else {
            askLock.unlock()
            return
        }
        let waiter = waiters.remove(at: index)
        if waiters.isEmpty {
            pendingAsks.removeValue(forKey: domain)
        } else {
            pendingAsks[domain] = waiters
        }
        waiterCount -= 1
        askLock.unlock()
        PSLog.error(PSLog.dns, "DNS ask for '\(domain)' went unanswered for the ask timeout; resolving with the fail-open default.")
        waiter.completion(Self.defaultDecision)
    }
}

final class HelperService: NSObject, HelperProtocol, @unchecked Sendable {
    private let store: RuleStore
    private let insights: InsightsStore?
    /// Why `insights` is nil: the error the store threw at startup, kept so
    /// the log and every refused Insights call, the overview report the app
    /// reads the switch from included, name the repair (#266). Nil while the
    /// store is open.
    private let insightsOpenFailure: String?
    /// The name lookups on their way into the Insights log (#888).
    private let lookupLog: DNSLookupLog?
    private var insightsUnavailable: String { InsightsStore.unavailableMessage(insightsOpenFailure) }
    private let pf = PFManager()
    /// Every enforcement on or off, and every direct pf install or flush,
    /// runs under this one at a time (#248).
    private let enforcement = EnforcementSwitch()
    /// Profiles are helper-owned: the coordinator decides which profile is
    /// active and the service is the only door into it from outside.
    private let profiles: ProfileCommandService
    private let profileCoordinator: ProfileCoordinator
    private let profileQueue = DispatchQueue(label: "io.isaaclins.freesnitch.profiles", qos: .userInitiated)
    private let dns: DNSProxy
    /// "Use FreeFirewall for this Mac's DNS" (#160).
    private let systemDNS: SystemDNSSwitch
    private let systemDNSSettingKey = "system_dns"
    private var systemDNSWanted: Bool { store.getSetting(systemDNSSettingKey) == "on" }
    /// DNS rebind protection (#852), off until the user turns it on.
    private let rebindProtectionSettingKey = "dns_rebind_protection"
    /// The backup DNS over HTTPS server (#899), empty or missing without one.
    private let dohBackupSettingKey = "doh_backup_url"
    private let netmon = NetMonitor()
    private let recentNames = RecentHostNames()
    private let blocklists: BlocklistManager
    private let listener: NSXPCListener
    private let insightsMaintenanceQueue = DispatchQueue(label: "io.isaaclins.freesnitch.insights-maintenance", qos: .utility)
    private var insightsMaintenanceTimer: DispatchSourceTimer?
    private let blocklistScheduleQueue = DispatchQueue(label: "io.isaaclins.freesnitch.blocklist-schedule", qos: .utility)
    private var blocklistScheduleTimer: DispatchSourceTimer?
    private let insightsObservationQueue = DispatchQueue(label: "io.isaaclins.freesnitch.insights-observations", qos: .utility)
    private let insightsObservationSlots = DispatchSemaphore(value: 64)
    private let insightsDNSQueue = DispatchQueue(label: "io.isaaclins.freesnitch.insights-dns", qos: .utility)
    private let insightsDNSSlots = DispatchSemaphore(value: 256)
    /// Reads are answered off the XPC connection queue so a slow disk cannot
    /// stall the connection that also carries policy calls.
    private let insightsQueryQueue = DispatchQueue(label: "io.isaaclins.freesnitch.insights-queries", qos: .userInitiated)
    private let insightsQuerySlots = DispatchSemaphore(value: 8)
    private let insightsContactCacheLock = NSLock()
    private var insightsContactSnapshot: InsightsContactSnapshot?
    /// Set when Delete History failed: the old database may still be open, so
    /// no known-destination list is built from it until a delete works (#229).
    /// Guarded by insightsMaintenanceQueue.
    private var insightsContactHistoryDeleteFailed = false
    private let insightsDropLock = NSLock()
    private var insightsDropCount = 0
    private var lastInsightsDropLog = Date.distantPast
    private var clientConnections: [NSXPCConnection] = []
    private let clientLock = NSLock()
    private let asks = DNSAskCoordinator()
    /// Connection alerts the running app has registered so they can be listed
    /// and answered from outside it. The helper never owns the flow itself; it
    /// owns the bounded, expiring index of what is answerable.
    private let pendingAlerts = PendingAlertRegistry()
    /// Which stored rule each recently remembered answer was merged into, so
    /// the retry of a save the firewall refused adds no second hit (#834).
    /// Guarded by `policyQueue`: read inside `mutatePolicy`, recorded in its
    /// own `policyQueue.sync` once the change committed.
    private var rememberedAnswerMerges = RememberedAnswerMerges()
    /// The helper is the sole owner of policy mutation and snapshot
    /// construction. This queue is never held across XPC replies, PF work, or
    /// other network operations.
    private let policyQueue = DispatchQueue(label: "io.isaaclins.freesnitch.policy")
    private var latestProcessUsage: [ProcessUsage] = []
    private var latestTrafficSample: TrafficSample?
    private var lastPFError: String?
    private let connectionHistoryHealth = ConnectionHistoryHealth()
    private let diagnosticsLock = NSLock()
    private var mode: AppMode = .alert
    private var policyGeneration: UInt64 = 0
    /// How many rules the last adopted policy carries. Status reports this
    /// when a fresh read fails, instead of a count of zero that would claim
    /// the user's rules are gone (#279).
    private var adoptedRuleCount = 0
    /// Bundle ids some stored rule has not learned the signing team for yet
    /// (#364). Nil means not computed since the last rule change. Guarded by
    /// `policyQueue`.
    private var teamlessBundleIds: Set<String>?
    /// Sightings that taught no rule anything since the last rule change (a
    /// rule for that id names another path), so they are not tried again on
    /// every observation batch. Guarded by `policyQueue`.
    private var fruitlessSightings = Set<RuleSigningTeam.Sighting>()

    init(listener: NSXPCListener) throws {
        let proxy = DNSProxy()
        self.dns = proxy
        let networkDNS = SystemNetworkDNSSettings()
        proxy.handPointed = { SystemDNSSwitch.handPointedFallback(settings: networkDNS) }
        self.systemDNS = SystemDNSSwitch(
            settings: networkDNS,
            backups: SystemDNSBackupFile(),
            probe: { SystemDNSProbe.answers(name: DNSProxy.probeName, port: proxy.port) },
            onFallbackChange: { servers in proxy.systemFallback = servers })
        let dbDir = "/Library/Application Support/FreeSnitch"
        let dbPath = (dbDir as NSString).appendingPathComponent("freesnitch.sqlite")
        // Root only: the store holds every rule and the connection history.
        self.store = try RuleStore(path: dbPath, owner: 0)
        let openedInsights = InsightsStore.openForHelper()
        self.insights = openedInsights.store
        self.insightsOpenFailure = openedInsights.failure
        self.lookupLog = openedInsights.store.map { [store] insights in
            DNSLookupLog(listNames: { store.blocklistNames(carrying: $0) }, save: insights.recordLookups)
        }
        if let failure = openedInsights.failure {
            PSLog.error(PSLog.helper, "Insights store failed to open: \(failure). Observation recording is unavailable.")
        }
        // Opening the session first advances the epoch and makes the current
        // generation durable, so the policy state read below already carries
        // both halves of the ordering the extension compares.
        let session = self.store.beginPolicySession()
        // The active profile's policy, as every later publication uses: the
        // raw store state carries every profile's rules (issue #184).
        // A rules read that fails here stops the helper like a database that
        // cannot be opened does, instead of starting it with no rules (#279).
        let persistedPolicy = try store.activePolicyState()
        self.mode = persistedPolicy.mode
        self.policyGeneration = persistedPolicy.generation
        self.adoptedRuleCount = persistedPolicy.rules.count
        self.blocklists = BlocklistManager(store: store)
        let coordinator = ProfileCoordinator(store: store)
        self.profileCoordinator = coordinator
        self.profiles = ProfileCommandService(store: store, coordinator: coordinator)
        self.listener = listener
        super.init()

        pf.onWarning = { [weak self] message in
            self?.broadcast { client in
                client.notifyLog(level: "error", message: message)
            }
        }
        // A failed automatic switch reaches the log and the Profiles screen
        // once, and its retries stay quiet until the failure changes (#269).
        coordinator.onPendingNetworkSwitchChanged = { [weak self] pending in
            _ = self?.broadcast { client in
                if let pending {
                    let target = pending.profileName.isEmpty
                        ? "this network's profile" : "the profile “\(pending.profileName)”"
                    client.notifyLog(
                        level: "error",
                        message: "Could not switch to \(target) on this network: "
                            + "\(pending.problem). FreeFirewall keeps trying.")
                }
                client.notifyLog(level: "info", message: AppConstants.profileNetworkSwitchStateChangedLogMessage)
            }
        }

        if session.persisted {
            PSLog.info(PSLog.helper,
                       "policy session \(public: session.epoch) opened at generation \(public: session.generation)")
        } else {
            PSLog.error(
                PSLog.helper,
                "policy session \(public: session.epoch) could not be persisted; this session stays authoritative, but a later helper start may reuse epoch \(public: session.epoch) and be compared by generation alone."
            )
        }

        dns.dohURL = Self.restoredDoHUpstream(from: store.getSetting("doh_url"))
        dns.backupDoHURL = Self.restoredDoHBackup(from: store.getSetting(dohBackupSettingKey))
        dns.rebindProtection = store.getSetting(rebindProtectionSettingKey) == "on"

        // One transition, so the DNS path can never observe the restored rules
        // paired with the default mode.
        dns.applyPolicy(mode: persistedPolicy.mode, rules: persistedPolicy.rules)
        dns.onBlock = { [weak self] domain, reason in
            self?.broadcast { c in
                let payload: [String: Any] = ["domain": domain, "reason": reason ?? ""]
                if let data = try? JSONSerialization.data(withJSONObject: payload) {
                    c.notifyLog(level: "block", message: Self.blockLogMessage(domain: domain, reason: reason))
                    _ = data
                }
            }
        }
        dns.onResolve = { [weak self] domain, ips in
            let observedAt = Date()
            for ip in ips { self?.recentNames.note(name: domain, for: ip, at: observedAt) }
            let mappings = ips.map {
                DNSMapping(domain: domain, ip: $0, observedAt: observedAt,
                           expiresAt: observedAt.addingTimeInterval(5 * 60))
            }
            self?.enqueueDNSMappings(mappings)
            self?.broadcast { c in
                c.notifyLog(level: "resolve", message: "\(domain) -> \(ips.joined(separator: ", "))")
            }
        }
        dns.onLookup = { [weak self] in self?.lookupLog?.add($0) }
        dns.onAsk = { [weak self] domain, completion in
            guard let self else { completion(DNSAskCoordinator.defaultDecision); return }
            self.handleDNSAsk(domain: domain, completion: completion)
        }
        blocklists.onUpdate = { [weak self] _ in
            self?.dns.blocklist = self?.blocklists.domains ?? []
        }
        // A download the user did not start by hand (switching a list on, a
        // profile change, the helper's start or schedule) saves its failures
        // on the lists; this is what makes a connected app show them (#513).
        blocklists.onDomainRefreshFinished = { [weak self] in
            self?.broadcast { client in
                client.notifyLog(level: "info", message: AppConstants.blocklistsDownloadedLogMessage)
            }
        }
        // The same signal once the next download is scheduled makes the app
        // read the status, which says when that is (#869).
        blocklists.onScheduleChanged = blocklists.onDomainRefreshFinished
        // Address feeds are a different kind of list from the domain lists:
        // they are enforced where addresses are actually seen, in the pf
        // anchor, not in the DNS proxy. PFManager renders them behind the
        // user's own rules and behind the explicit loopback, DHCP and resolver
        // passes, so a feed can never take this machine off the network.
        // A profile switch changes strictness and the selected rule layers. It
        // affects new flows only: nothing here touches an established
        // connection, which is the guarantee #31 required.
        profiles.onPolicyChanged = { [weak self] _ in
            self?.republishActivePolicy()
        }
        profiles.onBlocklistsChanged = { [weak self] in
            guard let self else { return }
            Task { await self.blocklists.refreshAll() }
        }
        // A hand edit is already stored. What it needs is the matching set
        // rebuilt from what is on disk, not another round of downloads (#97).
        profiles.onBlocklistEntriesChanged = { [weak self] in
            self?.blocklists.rebuildFromStore()
        }
        blocklists.onIPBlocklistUpdate = { [weak self] set, _ in
            guard let self else { return }
            do {
                try self.pf.setIPBlocklist(set, resolverAddresses: self.configuredResolverAddresses())
            } catch {
                PSLog.error(PSLog.pf,
                            "address feed could not be published to the pf anchor: \(error: error)")
            }
        }
        netmon.onConnections = { [weak self] conns in
            guard let self else { return }
            // A failed save is counted and logged, never dropped: the
            // command line reads only saved rows, and must be able to say
            // they are not current (#277). The live list below still goes out.
            for c in conns {
                do {
                    try self.store.recordConnection(c)
                    self.logConnectionHistory(self.connectionHistoryHealth.recordSuccess())
                } catch {
                    self.logConnectionHistory(self.connectionHistoryHealth.recordFailure(error), error: error)
                }
            }
            let named = self.recentNames.annotate(conns)
            self.broadcast { c in
                if let data = try? FreeSnitchWireCodec.encode(named) {
                    c.notifyConnection(connectionJSON: data)
                }
            }
        }
        netmon.onSample = { [weak self] sample in
            guard let self else { return }
            self.diagnosticsLock.lock()
            self.latestTrafficSample = sample
            self.diagnosticsLock.unlock()
            self.broadcast { c in
                if let data = try? FreeSnitchWireCodec.encode(sample) {
                    c.notifyTraffic(sampleJSON: data)
                }
            }
        }
        netmon.onProcessUsage = { [weak self] usages in
            guard let self else { return }
            self.diagnosticsLock.lock()
            self.latestProcessUsage = usages
            self.diagnosticsLock.unlock()
            self.broadcast { c in
                if let data = try? FreeSnitchWireCodec.encode(usages) {
                    c.notifyProcessUsage(usageJSON: data)
                }
            }
        }

        listener.delegate = self
    }

    func start() {
        // Before any client can turn enforcement on (issue #189).
        do { try pf.clearLeftoverAnchor() } catch { recordPFError(error) }
        // main.swift already put a crash's DNS settings back before this
        // service could fail to start. Should that have failed, this switch
        // tries again, keeps trying, and shows why on the DNS tab (#160).
        systemDNS.restore(reason: "the helper started")
        listener.resume()
        netmon.start()
        startInsightsMaintenance()
        startBlocklistSchedule()
        // Only a binding the user created can ever switch the active profile.
        profileCoordinator.startWatchingNetworks()
    }

    /// Republishes the active profile's policy to the DNS proxy and tells
    /// connected clients to resynchronize, so the extension is updated through
    /// the existing authoritative-snapshot path rather than from cached state.
    private func republishActivePolicy() {
        let published: Bool = policyQueue.sync {
            let state: RuleStore.PolicyState
            do {
                state = try store.activePolicyState()
            } catch {
                // Keep enforcing the last policy that was read in full. An
                // empty or partial one would drop the user's rules (#279).
                PSLog.error(PSLog.helper,
                            "the active profile's policy could not be read; the previous policy stays in force: \(error: error)")
                return false
            }
            teamlessBundleIds = nil
            fruitlessSightings.removeAll()
            adoptLocked(state)
            dns.applyPolicy(mode: state.mode, rules: state.rules)
            return true
        }
        guard published else {
            broadcast { client in
                client.notifyLog(level: "error",
                                 message: "The saved rules could not be read. FreeFirewall keeps enforcing the previous rules "
                                 + "until they can be read again.")
            }
            return
        }
        // pf follows the switch too, or it kept enforcing the previous
        // profile's rules until some unrelated rule change (issue #184).
        do { try applyRulesIfEnforcing() } catch {
            PSLog.error(PSLog.pf,
                        "the profile switch could not be applied to the pf anchor: \(error: error)")
        }
        broadcast { client in
            client.notifyLog(level: "info", message: AppConstants.profilePolicyChangedLogMessage)
        }
    }

    /// The resolvers that must stay reachable no matter what any feed lists.
    /// A DoH upstream is a hostname, so only literal addresses are passed on;
    /// PFManager treats an empty list as "exempt nothing extra", and the
    /// loopback and DHCP passes are unconditional in either case.
    private func configuredResolverAddresses() -> [String] {
        let policy = dns.policySnapshot()
        return [policy.dohURL, policy.backupDoHURL].compactMap { upstream in
            guard let upstream, let host = URL(string: upstream)?.host,
                  PFHostValidator.kind(for: host) != .hostname else { return nil }
            return host
        }
    }

    /// Exempts the DNS servers in use from the address feeds. Call it after
    /// every change to one of them (#902). The server is saved either way, so a
    /// pf failure goes to the status, like one after a rule change.
    private func publishResolverAddresses() {
        do {
            if try pf.setResolverAddresses(configuredResolverAddresses()) { clearPFError() }
        } catch {
            recordPFError(error)
        }
    }

    /// Downloads every enabled list and address feed now, then again on the
    /// interval the user chose, once a day by default (#491, #869). The tick
    /// only compares two dates to ask whether a download is due, so a Mac that
    /// slept through it catches up within two minutes of waking, and the time
    /// the app shows for the next one is when it happens.
    private func startBlocklistSchedule() {
        guard blocklistScheduleTimer == nil else { return }
        Task { await blocklists.refreshIfDue() }
        let timer = DispatchSource.makeTimerSource(queue: blocklistScheduleQueue)
        timer.schedule(deadline: .now() + BlocklistManager.tickInterval,
                       repeating: BlocklistManager.tickInterval, leeway: .seconds(10))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            Task { await self.blocklists.scheduledTick() }
        }
        blocklistScheduleTimer = timer
        timer.resume()
    }

    private func startInsightsMaintenance() {
        guard insights != nil, insightsMaintenanceTimer == nil else { return }
        insightsMaintenanceQueue.async { [weak self] in
            self?.pruneInsights()
            self?.refreshInsightsContactSnapshot()
        }
        let timer = DispatchSource.makeTimerSource(queue: insightsMaintenanceQueue)
        timer.schedule(deadline: .now() + 6 * 60 * 60, repeating: 6 * 60 * 60)
        timer.setEventHandler { [weak self] in
            self?.pruneInsights()
            self?.refreshInsightsContactSnapshot()
        }
        insightsMaintenanceTimer = timer
        timer.resume()
    }

    private func pruneInsights() {
        guard let insights else { return }
        do { try insights.prune() }
        catch { PSLog.error(PSLog.helper, "Insights prune failed: \(error: error)") }
    }

    private func enqueueDNSMappings(_ mappings: [DNSMapping]) {
        guard !mappings.isEmpty, let insights else { return }
        guard insightsDNSSlots.wait(timeout: .now()) == .success else {
            noteInsightsDrop("DNS mapping")
            return
        }
        insightsDNSQueue.async { [weak self] in
            defer { self?.insightsDNSSlots.signal() }
            do { try insights.recordDNSMappings(mappings) }
            catch { PSLog.error(PSLog.helper, "DNS mapping recording failed: \(error: error)") }
        }
    }

    /// Byte counts are recorded after the batch's observations, on the same
    /// serial queue, so a count always finds a record that came before it (#467).
    private func enqueueObservations(_ observations: [FlowObservation],
                                     byteCounts: [FlowByteCount],
                                     reply: @escaping (Bool, String?) -> Void) {
        guard let insights else {
            reply(false, insightsUnavailable)
            return
        }
        guard insightsObservationSlots.wait(timeout: .now()) == .success else {
            noteInsightsDrop("observation")
            reply(false, "insights recording queue is full")
            return
        }
        insightsObservationQueue.async { [weak self] in
            defer { self?.insightsObservationSlots.signal() }
            do {
                try insights.record(observations)
                if !observations.isEmpty {
                    self?.insightsMaintenanceQueue.async { [weak self] in self?.refreshInsightsContactSnapshot() }
                }
            } catch {
                PSLog.error(PSLog.helper, "Insights observation recording failed: \(error: error)")
            }
            do {
                try insights.recordByteCounts(byteCounts)
            } catch {
                PSLog.error(PSLog.helper, "Insights byte counts could not be saved: \(error.localizedDescription)")
            }
        }
        reply(true, nil)
    }

    /// Brings the first-contact evidence up to date on a utility queue. After
    /// a batch the store only looks at that batch (#622). The snapshot is
    /// swapped atomically only after the store query and validation succeed.
    private func refreshInsightsContactSnapshot() {
        guard let insights else { return }
        guard !insightsContactHistoryDeleteFailed else {
            insightsContactCacheLock.lock()
            insightsContactSnapshot = nil
            insightsContactCacheLock.unlock()
            return
        }
        do {
            let snapshot = try insights.updatedContactSnapshot()
            insightsContactCacheLock.lock()
            insightsContactSnapshot = snapshot
            insightsContactCacheLock.unlock()
        } catch {
            insightsContactCacheLock.lock()
            insightsContactSnapshot = nil
            insightsContactCacheLock.unlock()
            PSLog.error(PSLog.helper, "Insights contact history unavailable: \(error: error)")
        }
    }

    private func noteInsightsDrop(_ kind: String) {
        insightsDropLock.lock()
        insightsDropCount += 1
        let now = Date()
        let count: Int?
        if now.timeIntervalSince(lastInsightsDropLog) >= 60 {
            lastInsightsDropLog = now
            count = insightsDropCount
            insightsDropCount = 0
        } else {
            count = nil
        }
        insightsDropLock.unlock()
        if let count {
            PSLog.error(PSLog.helper, "Dropped \(public: count) queued \(public: kind) insights batches because the bounded writer queue was full.")
        }
    }

    func registerClient(_ conn: NSXPCConnection) {
        clientLock.lock(); defer { clientLock.unlock() }
        clientConnections.append(conn)
    }

    func unregisterClient(_ conn: NSXPCConnection) {
        clientLock.lock()
        clientConnections.removeAll { $0 === conn }
        clientLock.unlock()
        // A client that went away cannot answer anything it registered. Drop
        // its entries; the extension still resumes those flows on its own
        // timeout with the fail-open default.
        pendingAlerts.withdrawAll(ownerKey: ObjectIdentifier(conn))
    }

    /// Number of connected notification clients, which is what makes a
    /// connection alert possible at all.
    private var connectedClientCount: Int {
        clientLock.lock()
        let count = clientConnections.count
        clientLock.unlock()
        return count
    }

    /// Returns the number of clients the block was actually delivered to. A
    /// caller that is waiting for an answer needs to know that nobody received
    /// the question.
    @discardableResult
    private func broadcast(_ block: (HelperClientProtocol) -> Void) -> Int {
        clientLock.lock()
        let conns = clientConnections
        clientLock.unlock()
        var delivered = 0
        for conn in conns {
            if let proxy = conn.remoteObjectProxy as? HelperClientProtocol {
                block(proxy)
                delivered += 1
            }
        }
        return delivered
    }

    /// The DNS ask path. Every exit resolves the query: a human answer, the ask
    /// timeout, the capacity bound, or an immediate default when there is
    /// nobody to ask. A DNS query that reaches this function is never left
    /// without a reply.
    private func handleDNSAsk(domain: String, completion: @escaping (Bool) -> Void) {
        asks.ask(domain: domain, completion: completion) { answer in
            let ruleHost: String
            if PFHostValidator.kind(for: domain) == .hostname {
                ruleHost = domain
            } else {
                ruleHost = ""
                PSLog.error(
                    PSLog.dns,
                    "DNS query name '\(domain)' is not a connectable PF destination: \(public: PFHostValidator.rejectionReason(for: domain)); no remembered host will be offered."
                )
            }
            let stub = Connection(pid: 0, processName: Connection.dnsLookupProcessName, processPath: "", remoteHost: ruleHost, status: .pending)
            // An unencodable alert is the same situation as an unreachable
            // client: zero deliveries, so the coordinator fails open.
            guard let data = try? FreeSnitchWireCodec.encode(stub) else { return 0 }
            return broadcast { c in
                c.notifyAlert(connectionJSON: data) { allow, _ in answer(allow) }
            }
        }
    }

    /// The app log line for a refused lookup. A lookup refused for the name
    /// its answer led to, by a CNAME (#283) or an HTTPS or SVCB target
    /// (#549), names that target, since the name looked up is not the one
    /// any list or rule mentions.
    static func blockLogMessage(domain: String, reason: String?) -> String {
        guard let reason else { return "blocked: \(domain)" }
        if reason.hasPrefix(DNSRebind.blockReason) {
            return "blocked: \(domain) (DNS rebind protection: it points to \(reason.dropFirst(DNSRebind.blockReason.count)))"
        }
        guard reason.hasPrefix("via ") else { return "blocked: \(domain)" }
        return "blocked: \(domain) (\(reason))"
    }

    static func restoredDoHUpstream(from storedValue: String?) -> String {
        guard let storedValue else { return AppConstants.defaultDoHUpstream }
        guard let reason = DoHUpstreamValidator.rejectionReason(for: storedValue) else {
            return storedValue
        }
        PSLog.error(
            PSLog.helper,
            "Rejected stored DoH upstream `\(storedValue)`: \(public: reason). Falling back to `\(public: AppConstants.defaultDoHUpstream)`."
        )
        return AppConstants.defaultDoHUpstream
    }

    /// A stored backup that would be refused today is left out, never
    /// replaced by a server the user did not choose.
    static func restoredDoHBackup(from storedValue: String?) -> String? {
        guard let storedValue, !storedValue.isEmpty else { return nil }
        guard let reason = DoHUpstreamValidator.rejectionReason(for: storedValue) else { return storedValue }
        PSLog.error(PSLog.helper, "Rejected stored DoH backup `\(storedValue)`: \(public: reason). Running without a backup.")
        return nil
    }

    // MARK: - HelperProtocol
    // Report the build identity, not just the marketing version, so a caller
    // can tell a helper left over from an earlier build of the same release
    // from the one it shipped with.
    //
    // The reported value is the identity captured when this process started,
    // never the Info.plist as it reads right now. An in-place update replaces
    // the bundle under a still-running root daemon, and reading disk at call
    // time made that daemon answer with a build whose code it is not running.
    func getVersion(reply: @escaping (String) -> Void) {
        reply(Self.runningVersion)
    }

    /// The build this process is executing.
    static var runningVersion: String {
        AppBundleIdentity.running ?? AppConstants.version
    }

    /// The build sitting in the app bundle on disk right now.
    static var installedVersion: String {
        AppBundleIdentity.installed ?? AppConstants.version
    }

    /// True when this process is older than the bundle it was launched from,
    /// which means helper-side fixes in the installed build are not active.
    static var isStaleProcess: Bool {
        AppBundleIdentity.isStale(running: AppBundleIdentity.running,
                                  installed: AppBundleIdentity.installed)
    }

    /// Replaces this stale process with the installed one.
    ///
    /// The only supported restart is `launchctl kickstart -k`, run as root by
    /// the helper itself on request of the owning signed GUI. The service stays
    /// registered throughout: never bootout, never unregister, because #24
    /// showed that path can remove the helper entirely. A helper that is not
    /// stale refuses, so this cannot be used to bounce a healthy daemon.
    func restartForUpdate(reply: @escaping (Bool, String?) -> Void) {
        guard Self.isStaleProcess else {
            reply(false, "The running helper is \(Self.runningVersion) and the installed app is \(Self.installedVersion); no restart is needed.")
            return
        }
        PSLog.info(
            PSLog.helper,
            "Restarting for update: running \(public: Self.runningVersion), installed \(public: Self.installedVersion). Using launchctl kickstart -k; the service stays registered."
        )
        reply(true, nil)
        // Answer first, then restart. launchd keeps the registration and starts
        // the installed binary again because the job is KeepAlive.
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.5) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = AppConstants.helperKickstartArguments
            do {
                try process.run()
            } catch {
                PSLog.error(
                    PSLog.helper,
                    "launchctl kickstart failed: \(error: error). The helper stays registered; run `\(public: AppConstants.helperKickstartCommand)`."
                )
            }
        }
    }

    /// The policy status reports. When the store cannot be read, this is the
    /// policy the helper last adopted, which is the one still in force.
    private func authoritativePolicyState() -> (mode: AppMode, generation: UInt64, ruleCount: Int) {
        policyQueue.sync {
            do {
                let state = try store.activePolicyState()
                adoptLocked(state)
                return (state.mode, state.generation, state.rules.count)
            } catch {
                PSLog.error(PSLog.helper,
                            "status could not read the saved policy; reporting the policy in force: \(error: error)")
                return (mode, policyGeneration, adoptedRuleCount)
            }
        }
    }

    /// Adopts a policy state as this session's runtime state and makes its
    /// generation durable. The floor write is what stops a restarted helper
    /// from rewinding the generation inside one epoch; it is a no-op once the
    /// stored value already covers this generation.
    ///
    /// Callers must hold `policyQueue`.
    private func adoptLocked(_ state: RuleStore.PolicyState) {
        mode = state.mode
        policyGeneration = state.generation
        adoptedRuleCount = state.rules.count
        do {
            try store.recordPolicyGeneration(atLeast: state.generation)
        } catch {
            PSLog.error(PSLog.helper,
                        "policy generation \(public: state.generation) could not be persisted: \(error: error)")
        }
    }

    /// Snapshot construction is serialized with every policy mutation and
    /// reads the persisted helper state, never a GUI or CLI cache.
    ///
    /// Throws when the policy cannot be read in full. The snapshot is the
    /// extension's whole policy, so an empty or partial one must never be
    /// published as if it were valid (#279).
    private func authoritativeSnapshot() throws -> SharedRuleBridge.Snapshot {
        try policyQueue.sync {
            // The enforced policy is the ACTIVE profile's strictness plus the
            // two rule layers, Always and that profile. Publishing the raw
            // store state instead would enforce rules the active profile does
            // not select, which is the whole point of #31.
            let state = try store.activePolicyState()
            adoptLocked(state)
            return SharedRuleBridge.Snapshot(mode: state.mode,
                                             rules: state.rules,
                                             generation: state.generation,
                                             epoch: state.epoch)
        }
    }

    /// The database commit, generation advance, and runtime policy assignment
    /// are one ordered owner. PF work happens only after this returns.
    ///
    /// What is published is the active profile's policy, the same list and
    /// order the extension's snapshot carries. Publishing the store's raw
    /// state made pf and the DNS proxy enforce every profile's rules
    /// (issue #184).
    private func mutatePolicy(_ change: (inout RuleStore.PolicyDraft) throws -> Void) throws -> SharedRuleBridge.Snapshot {
        try policyQueue.sync {
            let state = try store.mutateActivePolicy(change)
            teamlessBundleIds = nil
            fruitlessSightings.removeAll()
            adoptLocked(state)
            // Mode and rules belong to the same committed generation, so they
            // are published together. Assigning them one after the other left a
            // window where a query was judged by the new mode against the old
            // rules, which is the tear #47 removed inside DNSProxy.
            dns.applyPolicy(mode: state.mode, rules: state.rules)
            return SharedRuleBridge.Snapshot(mode: state.mode,
                                             rules: state.rules,
                                             generation: state.generation,
                                             epoch: state.epoch)
        }
    }

    func getAuthoritativeSnapshot(reply: @escaping (Data) -> Void) {
        let snapshot: SharedRuleBridge.Snapshot
        do {
            snapshot = try authoritativeSnapshot()
        } catch {
            // The caller reports an empty reply as a failed snapshot and keeps
            // the policy it already has. The reason is logged here.
            PSLog.error(PSLog.helper,
                        "authoritative snapshot not published: \(error: error)")
            reply(Data())
            return
        }
        do {
            reply(try SharedRuleBridge.encode(snapshot))
        } catch {
            // Never answer with empty data and no reason. An empty reply reads
            // to the caller as a corrupt payload, which sent users chasing a
            // version mismatch that did not exist. See #57.
            PSLog.error(PSLog.helper,
                        "authoritative snapshot for session \(public: snapshot.epoch) generation \(public: snapshot.generation) could not be encoded: \(error: error)")
            reply(Data())
        }
    }

    func getStatus(reply: @escaping (Data) -> Void) {
        diagnosticsLock.lock()
        let pfctlError = lastPFError
        diagnosticsLock.unlock()
        let policy = authoritativePolicyState()
        let dnsState = dns.listenerState
        // One snapshot, so "active" and "only leftover" can't disagree (#510).
        let pfState = pf.reportedState
        let dnsStats = dns.statistics
        let s = HelperStatus(
            version: Self.runningVersion,
            running: netmon.isRunning,
            pfctlActive: pfState.active,
            pfctlError: pfctlError,
            dnsProxyActive: dnsState.running,
            dnsProxyPort: Int(dns.port),
            activeRules: policy.ruleCount,
            blockedToday: dnsStats.blocked,
            mode: policy.mode,
            policyGeneration: policy.generation,
            installedVersion: Self.installedVersion,
            appPath: HelperBundleWatchdog.shared.currentAppPath ?? AppBundleIdentity.runningAppPath,
            dnsProxyFailedListeners: dnsState.failed,
            connectionHistoryWriteFailure: connectionHistoryHealth.snapshot(),
            monitorSourceFailures: netmon.sourceFailures,
            pfctlLeftover: pfState.onlyLeftover ? true : nil,
            pfAnchorAttached: pf.isAnchorAttached,
            answersRefreshOutcome: true,
            dnsQueries: dnsStats.queries,
            systemDNS: systemDNSStatus,
            answersRememberRule: true,
            rebindProtection: dns.rebindProtection,
            blocklistSchedule: blocklists.schedule,
            dohBackup: DoHBackupStatus(url: dns.backupDoHURL,
                                       answeredRecently: dns.backupAnswers.count())
        )
        reply((try? FreeSnitchWireCodec.encode(s)) ?? Data())
    }

    func setMode(rawValue: String, reply: @escaping (Bool, String?) -> Void) {
        guard let m = AppMode(rawValue: rawValue) else { reply(false, "invalid mode"); return }
        do {
            // What is enforced is the active profile's mode, so a mode change
            // lands there as well, in the same transaction, as the app already
            // does (#128). Without it a mode set from the command line would
            // change nothing.
            _ = try mutatePolicy { draft in
                draft.mode = m
                draft.activeProfileMode = m
            }
            reply(true, nil)
            // The active profile's mode changed. Every open app window
            // refreshes its mode and its Profiles page, so a mode set from the
            // command line shows up there too (#452).
            broadcast { client in
                client.notifyLog(level: "info", message: AppConstants.profilePolicyChangedLogMessage)
            }
        } catch {
            reply(false, "could not persist mode: \(error)")
        }
    }

    // The helper is the trust boundary for rules. The CLI and the GUI validate
    // for a good error message; the helper validates because a malformed
    // address must never reach the store, whatever the caller did.
    private func rejectionReason(for rule: Rule) -> String? {
        if let reason = RuleAddressValidator.rejectionReason(forRemoteIP: rule.remoteIP) {
            return "rule \(rule.id.uuidString) has an invalid remote IP “\(rule.remoteIP ?? "")”: \(reason). \(RuleAddressValidator.remediation)"
        }
        if let reason = rule.nameOnlyRejectionReason {
            return "Refused: \(reason)."
        }
        return nil
    }

    private func mergedRules(_ incoming: [Rule], into existing: inout [Rule]) {
        for rule in incoming {
            if let index = existing.firstIndex(where: { $0.id == rule.id }) {
                // A backup from before #364 must not wipe a learned team.
                existing[index] = RuleSigningTeam.keepingLearnedTeam(rule, over: existing[index])
            } else {
                existing.append(rule)
            }
        }
    }

    func reloadRules(rulesJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try RuleTransportBoundary.validateRuleBatchBytes(rulesJSON)
            let rules = try FreeSnitchWireCodec.decode([Rule].self, from: rulesJSON)
            // Validate the whole batch before the helper opens its transaction.
            try RuleTransportBoundary.validate(rules: rules)
            if let reason = rules.compactMap({ rejectionReason(for: $0) }).first {
                reply(false, reason)
                return
            }
            _ = try mutatePolicy { draft in
                var merged = draft.rules
                mergedRules(rules, into: &merged)
                // The incoming rules were checked in full above. The stored
                // ones are only bounded: a row saved before a newer content
                // check (#57, #488) must not refuse every later change.
                try RuleTransportBoundary.validateBounds(rules: merged)
                draft.rules = merged
            }
            do {
                try applyRulesIfEnforcing()
                clearPFError()
            } catch {
                recordPFError(error)
                reply(false, "rules saved but the firewall refused the update: \(error)")
                return
            }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    /// An app from before #300 is still running against this newer helper,
    /// usually because the helper updated and the app was not reopened yet.
    /// Its import cannot say which deletions the user confirmed, so refuse it
    /// and write nothing (#344).
    func legacyReplaceRules(rulesJSON _: Data, reply: @escaping (Bool, String?) -> Void) {
        PSLog.notice(PSLog.helper, "rule import refused: request from an app older than this helper; nothing was imported")
        reply(false, HelperBridge.legacyImportRefusal)
    }

    func replaceRules(rulesJSON: Data, expectedRemovedIDsJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try RuleTransportBoundary.validateRuleBatchBytes(rulesJSON)
            let rules = try FreeSnitchWireCodec.decode([Rule].self, from: rulesJSON)
            try RuleTransportBoundary.validate(rules: rules)
            if let reason = rules.compactMap({ rejectionReason(for: $0) }).first {
                reply(false, reason)
                return
            }
            // Bounded by the rule batch limit: one ID per stored rule at most.
            guard expectedRemovedIDsJSON.count <= RuleTransportBoundary.maximumEncodedRuleBatchBytes else {
                reply(false, "the list of rules to delete is too large")
                return
            }
            let expectedRemovedIDs = try JSONDecoder().decode([UUID].self, from: expectedRemovedIDsJSON)
            // Only the profiles the file carries rules for are replaced. A
            // profile the file does not mention keeps its rules, so a backup
            // from an older build that held one profile cannot delete the
            // others (#247). The plan is built from the stored rules inside
            // the transaction, and every rule it deletes is logged by ID.
            var plan: RuleImportPlan?
            do {
                _ = try mutatePolicy { draft in
                    plan = try RuleImportPlan.apply(imported: rules,
                                                    confirmedIDs: Set(expectedRemovedIDs),
                                                    to: &draft)
                }
            } catch let conflict as RuleImportConflict {
                PSLog.error(PSLog.helper, "rule import refused: \(public: conflict.localizedDescription)")
                throw conflict
            }
            plan?.logMessages.forEach { PSLog.notice(PSLog.helper, $0) }
            do {
                try applyRulesIfEnforcing()
                clearPFError()
            } catch {
                recordPFError(error)
                reply(false, "rules saved but the firewall refused the update: \(error)")
                return
            }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func addRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try RuleTransportBoundary.validateSingleRuleBytes(ruleJSON)
            let rule = try FreeSnitchWireCodec.decode(Rule.self, from: ruleJSON)
            try RuleTransportBoundary.validate(rule: rule)
            if let reason = rejectionReason(for: rule) {
                reply(false, reason)
                return
            }
            _ = try mutatePolicy { draft in
                var updated = draft.rules
                if let index = updated.firstIndex(where: { $0.id == rule.id }) {
                    updated[index] = RuleSigningTeam.keepingLearnedTeam(rule, over: updated[index])
                } else {
                    updated.append(rule)
                }
                // The incoming rules were checked in full above. The stored
                // ones are only bounded: a row saved before a newer content
                // check (#57, #488) must not refuse every later change.
                try RuleTransportBoundary.validateBounds(rules: updated)
                draft.rules = updated
            }
            // Saved but not enforced is a real difference; say so instead of
            // reporting plain success.
            do { try applyRulesIfEnforcing() } catch {
                recordPFError(error)
                reply(false, "rule saved but the firewall refused it: \(error)")
                return
            }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func rememberRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        do {
            try RuleTransportBoundary.validateSingleRuleBytes(ruleJSON)
            let rule = try FreeSnitchWireCodec.decode(Rule.self, from: ruleJSON)
            try RuleTransportBoundary.validate(rule: rule)
            if let reason = rejectionReason(for: rule) {
                reply(false, reason)
                return
            }
            let now = Date()
            var storedID = rule.id
            _ = try mutatePolicy { draft in
                // Decided against the stored rules as this commits, the same
                // way `alerts answer --remember` does: a copy of a stored rule
                // adds a hit to it, and the profile is the one active now. A
                // retry of an answer merged before counts no second hit.
                var updated = draft
                storedID = updated.rememberInActiveProfile(
                    rule, at: now,
                    mergedBefore: rememberedAnswerMerges.rule(mergedFrom: rule.id)).id
                try RuleTransportBoundary.validateBounds(rules: updated.rules)
                draft = updated
            }
            // Recorded only once the change committed: a save that was never
            // written is merged afresh by its retry, and counts its one hit.
            policyQueue.sync { rememberedAnswerMerges.record(answer: rule.id, storedAs: storedID) }
            do { try applyRulesIfEnforcing() } catch {
                recordPFError(error)
                reply(false, "rule saved but the firewall refused it: \(error)")
                return
            }
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func removeRule(idString: String, reply: @escaping (Bool, String?) -> Void) {
        guard let id = UUID(uuidString: idString) else { reply(false, "bad uuid"); return }
        do {
            _ = try mutatePolicy { draft in
                draft.rules.removeAll { $0.id == id }
            }
            do { try applyRulesIfEnforcing() } catch {
                recordPFError(error)
                reply(false, "rule removed but the firewall refused the update: \(error)")
                return
            }
            reply(true, nil)
        } catch {
            reply(false, "\(error)")
        }
    }

    func listRules(profile: String, reply: @escaping (Data) -> Void) {
        do {
            let rules = try store.allRules(profile: profile.isEmpty ? nil : profile)
            reply(try RuleTransportBoundary.encodeRuleBatch(rules))
        } catch {
            PSLog.error(PSLog.helper,
                        "rule list could not be read or encoded for a caller: \(error: error)")
            reply(Data())
        }
    }

    /// Passive monitoring only. Starting the DNS proxy (which binds port 53 and
    /// takes over name resolution) and loading the pf anchor are *enforcement*
    /// and are gated behind setEnforcementEnabled. A monitor should never
    /// silently reconfigure the user's networking.
    /// Answers false, with which source and why, when nettop or lsof could
    /// not start; monitoring still runs with whatever did (#254).
    func startMonitoring(reply: @escaping (Bool, String?) -> Void) {
        let failed = netmon.start()
        guard failed.isEmpty else {
            reply(false, failed.map { "\($0.source) \($0.reason)" }.joined(separator: "; "))
            return
        }
        reply(true, nil)
    }

    /// Hands pf the policy in force. pf always records it but only writes the
    /// anchor while enforcement is on, deciding that under its own lock, so
    /// turning enforcement on later loads exactly these rules and nothing
    /// stale can come back (issue #185).
    private func applyRulesIfEnforcing() throws {
        do {
            if try pf.applyRules(dns.rules) { clearPFError() }
        } catch {
            recordPFError(error)
            throw error
        }
    }

    func setEnforcementEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void) {
        let requestedState = enabled ? "on" : "off"
        PSLog.error(PSLog.helper, "AUDIT: enforcement \(public: requestedState) requested")
        let (ok, message) = enforcement.setEnabled(enabled, steps: enforcementSteps)
        reply(ok, message)
    }

    /// What turning enforcement on and off does, in the helper. The ordering
    /// and rollback live in `EnforcementSwitch`, which runs them one request
    /// at a time (#248).
    private var enforcementSteps: EnforcementSwitch.Steps {
        EnforcementSwitch.Steps(
            installPF: { [pf, dns] in try pf.install(rules: dns.rules) },
            uninstallPF: { [pf] in try pf.uninstall() },
            startDNS: { [dns] in try dns.start(port: AppConstants.dnsProxyPort) },
            stopDNS: { [dns] in dns.stop() },
            pointSystemDNS: { [weak self] in
                guard let self, self.systemDNSWanted else { return }
                self.systemDNS.point()
            },
            restoreSystemDNS: { [systemDNS] in systemDNS.restore(reason: "enforcement turned off") },
            pfSucceeded: { [weak self] in self?.clearPFError() },
            pfFailed: { [weak self] error in self?.recordPFError(error) })
    }

    /// Stops only the network monitor, the mirror of `startMonitoring`. The
    /// DNS proxy belongs to enforcement and is stopped only by turning
    /// enforcement off, so stopping monitoring can never leave pf loaded with
    /// the proxy stopped while status still says enforcement is on (#594, #745).
    func stopMonitoring(reply: @escaping (Bool, String?) -> Void) {
        netmon.stop()
        reply(true, nil)
    }

    /// One log line when saving starts failing and one when it works again,
    /// not one per connection.
    private func logConnectionHistory(_ transition: ConnectionHistoryHealth.Transition, error: Error? = nil) {
        switch transition {
        case .none:
            break
        case .startedFailing:
            let reason: PSLogMessage = error.map { "\(error: $0)" } ?? "unknown error"
            PSLog.error(PSLog.helper,
                        "connections could not be saved: \(reason); the live list still updates, saved history and the command line fall behind")
        case .recovered(let unsaved):
            PSLog.notice(PSLog.helper,
                         "connections are saved again; \(public: unsaved) connections since the helper started were not saved")
        }
    }

    func currentConnections(reply: @escaping (Data) -> Void) {
        let conns = recentNames.annotate(store.recentConnections(limit: Connection.savedListLimit))
        reply((try? FreeSnitchWireCodec.encode(conns)) ?? Data())
    }

    func currentTrafficSample(reply: @escaping (Data) -> Void) {
        diagnosticsLock.lock()
        let sample = latestTrafficSample ?? TrafficSample(timestamp: Date(), bytesIn: 0, bytesOut: 0)
        diagnosticsLock.unlock()
        reply((try? FreeSnitchWireCodec.encode(sample)) ?? Data())
    }

    func currentProcessUsage(reply: @escaping (Data) -> Void) {
        diagnosticsLock.lock()
        let usages = latestProcessUsage
        diagnosticsLock.unlock()
        reply((try? FreeSnitchWireCodec.encode(usages)) ?? Data())
    }

    func enableBlocklist(idString: String, enabled: Bool, reply: @escaping (Bool, String?) -> Void) {
        guard let id = UUID(uuidString: idString) else {
            reply(false, "blocklist not found"); return
        }
        // Same audit trail as an address feed switch (#551). Only the parsed
        // id is logged: it is random and holds nothing about the user, unlike
        // the list's name or address.
        PSLog.error(PSLog.helper, "AUDIT: blocklist \(public: id.uuidString) \(public: enabled ? "enable" : "disable") requested")
        guard store.allBlocklists().contains(where: { $0.id == id }) else {
            reply(false, "blocklist not found"); return
        }
        // Only the on/off state is written, for the active profile, the same
        // way the app's switch does it. Writing back the whole list as it was
        // read could overwrite a download's newer entry count and time, and
        // the profile sync would undo a direct write to the global column
        // (#528). The active profile is read in the same transaction as the
        // write, so a network switch in between cannot land it on the profile
        // just left (#552).
        do {
            try store.setBlocklistEnabledForActiveProfile(id: id, enabled: enabled)
        } catch {
            // The message the app shows, not the enum case (#673).
            reply(false, error.localizedDescription); return
        }
        reply(true, nil)
        Task { await self.blocklists.refreshAll() }
    }

    func listBlocklists(reply: @escaping (Data) -> Void) {
        reply((try? FreeSnitchWireCodec.encode(store.allBlocklists())) ?? Data())
    }

    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void) {
        Task {
            // A list or address feed that could not be downloaded keeps
            // blocking what was saved for it (a feed that never downloaded
            // blocks nothing), but the caller hears which one failed instead
            // of a plain success (#252, #497).
            let result = await self.blocklists.refreshAll()
            reply(result.isComplete, result.failureMessage)
        }
    }

    func refreshBlocklistsOutcome(reply: @escaping (Data, String?) -> Void) {
        Task {
            let result = await self.blocklists.refreshAll()
            do {
                reply(try FreeSnitchWireCodec.encode(result), nil)
            } catch {
                // The refresh itself ran; only its answer could not be put
                // into words the app reads, so it gets the English ones.
                reply(Data(), result.failureMessage ?? "The refresh result could not be encoded: \(error.localizedDescription)")
            }
        }
    }

    func setBlocklistRefreshInterval(hours: Int, reply: @escaping (Bool, String?) -> Void) {
        guard BlocklistSchedule.choices.contains(hours) else {
            reply(false, "Blocklists can't be updated every \(hours) hours. Choose one of: \(BlocklistSchedule.choices.map(String.init).joined(separator: ", ")).")
            return
        }
        PSLog.error(PSLog.helper, "AUDIT: blocklist updates every \(public: hours) hours requested")
        do {
            try blocklists.setRefreshInterval(hours: hours)
        } catch {
            PSLog.error(PSLog.helper, "the blocklist update interval could not be saved: \(error: error)")
            reply(false, "The setting could not be saved: \(error.localizedDescription)")
            return
        }
        reply(true, nil)
        Task { await blocklists.refreshIfDue() }
    }

    /// The address feeds as the user should see them. Whether they block
    /// anything depends on the pf anchor actually being loaded, so that is what
    /// the report is told, not the preference (#22, #209).
    private func currentIPFeedsReport() -> IPFeedsReport {
        blocklists.ipFeedsReport(enforcementEnabled: pf.isLoaded,
                                 addressTableRefused: pf.isIPBlocklistRefused,
                                 resolverAddresses: configuredResolverAddresses())
    }

    func listIPFeeds(reply: @escaping (Data, String?) -> Void) {
        do {
            reply(try FreeSnitchWireCodec.encode(currentIPFeedsReport()), nil)
        } catch {
            reply(Data(), "The address feeds could not be encoded: \(error.localizedDescription)")
        }
    }

    /// Stores the choice, downloads the enabled feeds and hands the new set to
    /// pf before answering, so the reply carries the counts and errors of the
    /// download it caused rather than the ones from before it (#209).
    func setIPFeedEnabled(idString: String, enabled: Bool, reply: @escaping (Data, String?) -> Void) {
        guard idString.count <= 64 else {
            reply(Data(), "The feed id is not valid.")
            return
        }
        PSLog.error(PSLog.helper, "AUDIT: address feed \(idString) \(public: enabled ? "enable" : "disable") requested")
        Task {
            switch await self.blocklists.toggleIPFeedAndRefresh(idString: idString, enabled: enabled) {
            case .changed:
                break
            case .unknownFeed:
                reply(Data(), "No address feed has that id.")
                return
            case .notSaved(let reason):
                reply(Data(), "The address feed could not be switched \(enabled ? "on" : "off") because the change could not be saved: \(reason)")
                return
            }
            do {
                reply(try FreeSnitchWireCodec.encode(self.currentIPFeedsReport()), nil)
            } catch {
                reply(Data(), "The address feeds could not be encoded: \(error.localizedDescription)")
            }
        }
    }

    /// One page of one list. The query is re-bounded here rather than trusted:
    /// the caller is on the other side of an XPC connection (#79).
    func queryBlocklistEntries(request: Data, reply: @escaping (Data, String?) -> Void) {
        guard request.count <= 4096 else {
            reply(Data(), "The blocklist query exceeds the transport limit.")
            return
        }
        do {
            let query = try FreeSnitchWireCodec.decode(BlocklistEntryQuery.self, from: request).bounded()
            let result = store.blocklistEntries(blocklistID: query.blocklistID,
                                                search: query.search,
                                                offset: query.offset,
                                                limit: query.limit)
            let page = BlocklistEntryPage(entries: result.entries,
                                          total: result.total,
                                          offset: query.offset)
            reply(try FreeSnitchWireCodec.encode(page), nil)
        } catch {
            reply(Data(), "The blocklist query could not be answered: \(error.localizedDescription)")
        }
    }

    func setSystemDNSEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void) {
        PSLog.error(PSLog.helper, "AUDIT: system dns \(public: enabled ? "on" : "off") requested")
        do {
            try store.setSetting(systemDNSSettingKey, enabled ? "on" : "off")
        } catch {
            reply(false, "The setting could not be saved: \(error.localizedDescription)")
            return
        }
        // Under the enforcement lock, so it cannot interleave with turning
        // enforcement on or off.
        enforcement.serialized {
            if enabled {
                if dns.running {
                    systemDNS.point()
                } else if pf.isLoaded {
                    systemDNS.notPointed(because: "The DNS proxy is not running, so this Mac keeps its own DNS servers.")
                }
            } else {
                systemDNS.restore(reason: "the setting was turned off")
            }
        }
        reply(true, nil)
    }

    func setRebindProtectionEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void) {
        PSLog.error(PSLog.helper, "AUDIT: dns rebind protection \(public: enabled ? "on" : "off") requested")
        do {
            try store.setSetting(rebindProtectionSettingKey, enabled ? "on" : "off")
            dns.rebindProtection = enabled
            reply(true, nil)
        } catch {
            reply(false, "The setting could not be saved: \(error.localizedDescription)")
        }
    }

    /// Puts the Mac's own DNS settings back. The helper calls it when launchd
    /// stops it (#160).
    func restoreSystemDNSBeforeExit() {
        enforcement.serialized { systemDNS.restore(reason: "the helper is stopping") }
    }

    private var systemDNSStatus: SystemDNSStatus {
        let state = systemDNS.state
        return SystemDNSStatus(enabled: systemDNSWanted, pointed: state.pointed,
                               skipped: state.skipped, problem: state.problem,
                               unencryptedRecently: dns.plainFallbacks.count())
    }

    func getDoHUpstream(reply: @escaping (String) -> Void) {
        let effectiveURL = dns.dohURL
        reply(effectiveURL)
    }

    func setDoHUpstream(url: String, reply: @escaping (Bool, String?) -> Void) {
        if let reason = DoHUpstreamValidator.rejectionReason(for: url) {
            reply(false, "Invalid DoH upstream “\(url)”: \(reason). \(DoHUpstreamValidator.remediation)")
            return
        }
        guard url != dns.backupDoHURL else {
            reply(false, "“\(url)” is already the backup DoH server. Remove the backup first, or choose a different server.")
            return
        }
        do {
            try store.setSetting("doh_url", url)
            dns.dohURL = url
            publishResolverAddresses()
            reply(true, nil)
        } catch {
            reply(false, "Could not save DoH upstream “\(url)”: \(error.localizedDescription)")
        }
    }

    func setDoHBackup(url: String, reply: @escaping (Bool, String?) -> Void) {
        if !url.isEmpty, let reason = DoHUpstreamValidator.rejectionReason(for: url) {
            reply(false, "Invalid DoH backup “\(url)”: \(reason). \(DoHUpstreamValidator.remediation)")
            return
        }
        guard url != dns.dohURL else {
            reply(false, "“\(url)” is already the first DoH server. Choose a different one as the backup.")
            return
        }
        do {
            try store.setSetting(dohBackupSettingKey, url)
            dns.backupDoHURL = url.isEmpty ? nil : url
            publishResolverAddresses()
            reply(true, nil)
        } catch {
            reply(false, "Could not save DoH backup “\(url)”: \(error.localizedDescription)")
        }
    }

    /// pf records it even while enforcement is off, so turning it on later
    /// renders the right denies (#181).
    func setExtensionRules(_ rulesJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        let rules: [Rule]
        do {
            try RuleTransportBoundary.validateRuleBatchBytes(rulesJSON)
            rules = try FreeSnitchWireCodec.decode([Rule].self, from: rulesJSON)
            try RuleTransportBoundary.validateBounds(rules: rules)
        } catch {
            PSLog.error(PSLog.helper, "the rules the network extension holds could not be read: \(error: error)")
            reply(false, error.localizedDescription)
            return
        }
        do {
            if try pf.setExtensionRules(rules) { clearPFError() }
            reply(true, nil)
        } catch {
            recordPFError(error)
            reply(false, error.localizedDescription)
        }
    }

    func installPF(reply: @escaping (Bool, String?) -> Void) {
        PSLog.error(PSLog.helper, "AUDIT: pf install requested")
        let (ok, message) = enforcement.serialized { () -> (Bool, String?) in
            do {
                try pf.install(rules: dns.rules)
                clearPFError()
                return (true, nil)
            } catch {
                recordPFError(error)
                return (false, error.localizedDescription)
            }
        }
        reply(ok, message)
    }

    func uninstallPF(reply: @escaping (Bool, String?) -> Void) {
        PSLog.error(PSLog.helper, "AUDIT: pf uninstall requested")
        let (ok, message) = enforcement.serialized { () -> (Bool, String?) in
            do {
                try pf.uninstall()
                clearPFError()
                return (true, nil)
            } catch {
                recordPFError(error)
                return (false, error.localizedDescription)
            }
        }
        reply(ok, message)
    }

    func flushAll(reply: @escaping (Bool, String?) -> Void) {
        PSLog.error(PSLog.helper, "AUDIT: firewall flush requested")
        let (ok, message) = enforcement.serialized { () -> (Bool, String?) in
            do {
                try pf.uninstall()
                clearPFError()
                return (true, nil)
            } catch {
                recordPFError(error)
                return (false, error.localizedDescription)
            }
        }
        reply(ok, message)
    }

    func recentBlocked(limit: Int, reply: @escaping (Data) -> Void) {
        let conns = store.recentConnections(limit: limit, status: .denied)
        reply((try? FreeSnitchWireCodec.encode(conns)) ?? Data())
    }

    func recentDenied(limit: Int, reply: @escaping (Data) -> Void) {
        let conns = store.recentConnections(limit: limit, status: .denied)
        reply((try? FreeSnitchWireCodec.encode(conns)) ?? Data())
    }

    func ingestObservationBatch(observationBatch: Data, reply: @escaping (Bool, String?) -> Void) {
        guard observationBatch.count <= InsightsLimits.maxBatchBytes else {
            reply(false, "observation batch exceeds the byte limit")
            return
        }
        do {
            let batch = try FreeSnitchWireCodec.decode(FlowObservationBatch.self, from: observationBatch)
            try batch.validate(payloadBytes: observationBatch.count)
            recentNames.note(batch.observations)
            learnSigningTeams(from: batch.observations)
            recordRuleHits(batch.validRuleHits())
            let byteCounts = batch.validByteCounts()
            guard !batch.observations.isEmpty || !byteCounts.isEmpty else {
                reply(true, nil)
                return
            }
            enqueueObservations(batch.observations, byteCounts: byteCounts, reply: reply)
        } catch {
            PSLog.error(PSLog.helper, "Insights observation batch rejected: \(error: error)")
            reply(false, error.localizedDescription)
        }
    }

    private struct NothingLearned: Error {}

    /// Adds the extension's rule matches to each rule's hit count and
    /// last-used time (#434). Usage counters are not policy: this changes no
    /// generation and sends nothing to the extension. Kept even when Insights
    /// recording is off, because it is a property of the rule, not a record of
    /// connections. A rule deleted since the match is skipped.
    private func recordRuleHits(_ hits: [RuleHit]) {
        guard !hits.isEmpty else { return }
        do {
            try store.recordRuleHits(hits)
        } catch {
            PSLog.error(PSLog.helper, "Rule hit counts could not be saved: \(error: error)")
        }
    }

    /// Records the team that signed an app on the rules for its bundle id that
    /// do not know it yet (#364), the first time the extension sees that app
    /// signed. From then on an allow or ask rule only matches that team's
    /// code. Cheap when there is nothing to learn: one set lookup per signed
    /// observation, no database read.
    private func learnSigningTeams(from observations: [FlowObservation]) {
        var sightings: [RuleSigningTeam.Sighting] = []
        var seen = Set<RuleSigningTeam.Sighting>()
        for observation in observations {
            if let sighting = RuleSigningTeam.Sighting(observation), seen.insert(sighting).inserted {
                sightings.append(sighting)
            }
        }
        guard !sightings.isEmpty else { return }
        sightings = policyQueue.sync {
            if teamlessBundleIds == nil, let rules = try? store.allRules() {
                // Left nil on a failed read, so the next batch tries again.
                teamlessBundleIds = RuleSigningTeam.teamlessBundleIds(rules)
            }
            return sightings.filter {
                teamlessBundleIds?.contains($0.bundleId) == true && !fruitlessSightings.contains($0)
            }
        }
        guard !sightings.isEmpty else { return }
        var taught: [RuleSigningTeam.Sighting] = []
        do {
            _ = try mutatePolicy { draft in
                guard let learned = RuleSigningTeam.learn(rules: draft.rules, from: sightings) else {
                    // Recorded here, while `policyQueue` is still held and
                    // against these very rules: a rule change that lands later
                    // clears it, so a stale "nothing to learn" can never hide
                    // a newly added rule.
                    if fruitlessSightings.count >= 4096 { fruitlessSightings.removeAll() }
                    fruitlessSightings.formUnion(sightings)
                    throw NothingLearned()
                }
                draft.rules = learned.rules
                taught = learned.taught
            }
        } catch is NothingLearned {
            return
        } catch {
            PSLog.error(PSLog.helper, "the signing team of an app could not be saved on its rules: \(error: error)")
            return
        }
        for sighting in taught {
            PSLog.info(PSLog.helper, "Allow and ask rules for \(sighting.bundleId) now only apply when it is signed by \(RuleSigningTeam.label(sighting.team)), the signer seen at \(sighting.processPath).")
        }
        // pf never sees a process, so it has nothing to reload: the extension
        // is the only one that matches by team.
        _ = broadcast { client in
            client.notifyLog(level: "info", message: AppConstants.ruleSigningTeamsLearnedLogMessage)
        }
    }

    func getInsightsContactSnapshot(reply: @escaping (Data, String?) -> Void) {
        insightsContactCacheLock.lock()
        let snapshot = insightsContactSnapshot
        insightsContactCacheLock.unlock()
        guard let snapshot else {
            reply(Data(), "insights contact history is unavailable")
            return
        }
        do {
            let data = try FreeSnitchWireCodec.encode(snapshot)
            try snapshot.validate()
            guard data.count <= InsightsLimits.maxReportBytes else {
                reply(Data(), "insights contact history is oversized")
                return
            }
            reply(data, nil)
        } catch {
            reply(Data(), "insights contact history is malformed: \(error.localizedDescription)")
        }
    }

    // MARK: - Pending connection alerts

    func registerPendingAlert(descriptor: Data, reply: @escaping (Data, String?) -> Void) {
        guard descriptor.count <= PendingAlertLimits.maxDescriptorBytes else {
            reply(Data(), "the pending alert descriptor exceeds its byte limit")
            return
        }
        // The CLI is not an alert owner. It cannot receive the extension's
        // question, so letting it register one would only invent alerts that
        // nothing can answer.
        if let connection = NSXPCConnection.current(), XPCPeerValidator.isCLI(connection) {
            reply(Data(), "only the FreeFirewall app can register a pending connection alert")
            return
        }
        let alert: PendingAlertDescriptor
        do {
            alert = try FreeSnitchWireCodec.decode(PendingAlertDescriptor.self, from: descriptor)
            try alert.validate()
        } catch {
            reply(Data(), "the pending alert descriptor was rejected: \(error.localizedDescription)")
            return
        }
        let ownerKey = NSXPCConnection.current().map(ObjectIdentifier.init)
        // One reply per XPC request, whichever exit runs first.
        let replyLock = NSLock()
        var replied = false
        let answerOnce: (PendingAlertResolution) -> Void = { resolution in
            replyLock.lock()
            guard !replied else {
                replyLock.unlock()
                return
            }
            replied = true
            replyLock.unlock()
            guard let data = try? FreeSnitchWireCodec.encode(resolution) else {
                reply(Data(), "the pending alert resolution could not be encoded")
                return
            }
            reply(data, nil)
        }
        pendingAlerts.register(alert, ownerKey: ownerKey, onResolve: answerOnce)
    }

    func withdrawPendingAlert(idString: String, reply: @escaping (Bool, String?) -> Void) {
        guard let id = UUID(uuidString: idString) else {
            reply(false, "bad uuid")
            return
        }
        switch pendingAlerts.withdraw(id: id) {
        case .answered:
            reply(true, nil)
        case .alreadyAnswered(let answerer, _):
            reply(false, "the alert was already answered by the \(answerer.rawValue)")
        case .expired:
            reply(false, "the alert had already expired")
        case .ownerDisconnected:
            reply(false, "the app that showed the alert had disconnected")
        case .unknown:
            reply(false, "no such pending alert")
        }
    }

    func listPendingAlerts(reply: @escaping (Data, String?) -> Void) {
        let listing = PendingAlertListing(alerts: pendingAlerts.pending(),
                                          guiAttached: connectedClientCount > 0)
        do {
            let data = try FreeSnitchWireCodec.encode(listing)
            guard data.count <= PendingAlertLimits.maxListingBytes else {
                reply(Data(), "the pending alert listing exceeds its byte limit")
                return
            }
            reply(data, nil)
        } catch {
            reply(Data(), "the pending alert listing could not be encoded: \(error.localizedDescription)")
        }
    }

    func answerPendingAlert(request: Data, reply: @escaping (Data, String?) -> Void) {
        guard request.count <= PendingAlertLimits.maxRequestBytes else {
            reply(Data(), "the pending alert answer exceeds its byte limit")
            return
        }
        let decoded: PendingAlertAnswerRequest
        do {
            decoded = try FreeSnitchWireCodec.decode(PendingAlertAnswerRequest.self, from: request)
            try decoded.answer.validate()
        } catch {
            reply(Data(), error.localizedDescription)
            return
        }
        // A domain level that is not one of this alert's (#831) is refused
        // before the claim, so a typo answers nothing and the alert can still
        // be answered. Only an alert that is still waiting is checked; any
        // other gets its own reason from the claim below.
        if let refusal = PendingAlertRuleFactory.refusalBeforeAnswer(decoded,
                                                                    waiting: pendingAlerts.pending(),
                                                                    suffixes: PublicSuffixList.bundled) {
            reply(Data(), "\(refusal); the alert was not answered and is still waiting")
            return
        }
        let now = Date()
        // Claim first. The claim is what makes the flow resolve exactly once,
        // so it must not wait behind rule storage.
        let outcome = pendingAlerts.answer(id: decoded.id, allow: decoded.answer.allow, by: .cli, now: now)
        let response: PendingAlertAnswerResponse
        switch outcome {
        case .answered(let alert):
            PSLog.error(PSLog.helper,
                        "AUDIT: pending alert \(public: alert.id.uuidString) answered \(public: decoded.answer.allow ? "allow" : "deny") from the command line")
            response = storeRememberedRule(for: alert, answer: decoded.answer, now: now)
        case .alreadyAnswered(let answerer, let at):
            response = PendingAlertAnswerResponse(
                id: decoded.id,
                state: .alreadyAnswered,
                answeredBy: answerer,
                resolvedAt: at,
                message: "Alert \(decoded.id.uuidString) was already answered by the \(answerer.rawValue). An alert is answered exactly once.")
        case .expired(let at):
            response = PendingAlertAnswerResponse(
                id: decoded.id,
                state: .expired,
                resolvedAt: at,
                message: "Alert \(decoded.id.uuidString) expired before it was answered. The flow resumed with the fail-open default.")
        case .ownerDisconnected(let at):
            response = PendingAlertAnswerResponse(
                id: decoded.id,
                state: .ownerDisconnected,
                resolvedAt: at,
                message: "Alert \(decoded.id.uuidString) can no longer be answered: the FreeFirewall app that showed it disconnected from the helper. The network extension resumes the flow with the fail-open default when its own ask timeout runs out.")
        case .unknown:
            response = PendingAlertAnswerResponse(
                id: decoded.id,
                state: .unknown,
                message: "No alert with ID \(decoded.id.uuidString) is or was pending on this helper.")
        }
        do {
            reply(try FreeSnitchWireCodec.encode(response), nil)
        } catch {
            reply(Data(), "the pending alert answer could not be encoded: \(error.localizedDescription)")
        }
    }

    /// Stores the remembered rule for an answered alert through the same
    /// validated policy path every other rule uses. The flow is already
    /// answered at this point, so a rejected rule is reported, never retried
    /// against the flow.
    private func storeRememberedRule(for alert: PendingAlertDescriptor,
                                     answer: PendingAlertAnswer,
                                     now: Date) -> PendingAlertAnswerResponse {
        let verdict = answer.allow ? "Allowed" : "Denied"
        let base = "\(verdict) \(alert.processName.isEmpty ? "an unnamed process" : alert.processName) to \(alert.destination)."
        let rule: Rule?
        do {
            // The rule belongs to the profile the user is in, like a rule the
            // GUI alert panel remembers. Stored under "default" while another
            // profile was active, it was reported remembered but never
            // enforced there (#201). The name is read again when the rule
            // commits, below.
            rule = try PendingAlertRuleFactory.rule(for: alert,
                                                    answer: answer,
                                                    profile: try store.readActiveProfileName(),
                                                    suffixes: PublicSuffixList.bundled,
                                                    stored: try store.activeLayeredRules(),
                                                    now: now)
        } catch {
            return PendingAlertAnswerResponse(id: alert.id,
                                              state: .answered,
                                              allow: answer.allow,
                                              answeredBy: .cli,
                                              resolvedAt: now,
                                              descriptor: alert,
                                              ruleMessage: error.localizedDescription,
                                              message: "\(base) No rule was stored: \(error.localizedDescription)")
        }
        guard let rule else {
            return PendingAlertAnswerResponse(id: alert.id,
                                              state: .answered,
                                              allow: answer.allow,
                                              answeredBy: .cli,
                                              resolvedAt: now,
                                              descriptor: alert,
                                              message: "\(base) Nothing was remembered.")
        }
        if let reason = rejectionReason(for: rule) {
            return PendingAlertAnswerResponse(id: alert.id,
                                              state: .answered,
                                              allow: answer.allow,
                                              answeredBy: .cli,
                                              resolvedAt: now,
                                              descriptor: alert,
                                              ruleMessage: reason,
                                              message: "\(base) No rule was stored: \(reason)")
        }
        var storedRule = rule
        do {
            try RuleTransportBoundary.validate(rule: rule)
            _ = try mutatePolicy { draft in
                // Stamp the profile that is active as this commits, so a
                // profile switch between building the rule and storing it
                // cannot park the rule in a profile that is not enforced.
                // A rule that is already stored counts one more hit instead
                // of being stored again.
                var updated = draft
                storedRule = updated.rememberInActiveProfile(rule, at: now)
                // The incoming rules were checked in full above. The stored
                // ones are only bounded: a row saved before a newer content
                // check (#57, #488) must not refuse every later change.
                try RuleTransportBoundary.validateBounds(rules: updated.rules)
                draft = updated
            }
        } catch {
            return PendingAlertAnswerResponse(id: alert.id,
                                              state: .answered,
                                              allow: answer.allow,
                                              answeredBy: .cli,
                                              resolvedAt: now,
                                              descriptor: alert,
                                              ruleMessage: error.localizedDescription,
                                              message: "\(base) No rule was stored: \(error.localizedDescription)")
        }
        var ruleMessage: String?
        do { try applyRulesIfEnforcing() } catch {
            recordPFError(error)
            ruleMessage = "rule saved but the firewall refused the update: \(error.localizedDescription)"
        }
        let remembered = answer.remember.kind == .forever
            ? "permanently"
            : "for \(answer.remember.describedValue)"
        let scope = (answer.scope ?? PendingAlertRuleFactory.defaultScope(for: alert)).rawValue
        return PendingAlertAnswerResponse(id: alert.id,
                                          state: .answered,
                                          allow: answer.allow,
                                          answeredBy: .cli,
                                          resolvedAt: now,
                                          descriptor: alert,
                                          ruleStored: true,
                                          ruleID: storedRule.id,
                                          ruleMessage: ruleMessage,
                                          message: "\(base) Remembered \(remembered) with \(scope) scope in the \(storedRule.profile) profile.")
    }

    /// Kept for apps from before #267; the app now reads the switch from the
    /// overview report, which fails with the reason when the setting can't be
    /// read. This reply has no room for a reason, so a failed read is logged
    /// and answered as off, the same answer as a store that never opened,
    /// rather than as on.
    func getInsightsRecordingEnabled(reply: @escaping (Bool) -> Void) {
        guard let insights else {
            reply(false)
            return
        }
        do {
            reply(try insights.recordingEnabled())
        } catch {
            PSLog.error(PSLog.helper, "Insights recording setting could not be read: \(error: error)")
            reply(false)
        }
    }

    func setInsightsRecordingEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void) {
        guard let insights else {
            reply(false, insightsUnavailable)
            return
        }
        do {
            try insights.setRecordingEnabled(enabled)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func purgeInsights(reply: @escaping (Bool, String?) -> Void) {
        // Both copies go: the Insights store, and the saved connection list in
        // the policy database, which records every connection whether or not
        // Insights recording is on (#294). The second runs even when the
        // first fails, so one failure never leaves more behind than it has to.
        //
        // The known-destination list the GUI asks for is rebuilt from the
        // emptied store before the reply, on the queue every rebuild runs on,
        // so no rebuild that read the old history can land after it (#229).
        var failures: [String] = []
        insightsMaintenanceQueue.sync {
            insightsContactCacheLock.lock()
            insightsContactSnapshot = nil
            insightsContactCacheLock.unlock()
            if let insights {
                do {
                    try insights.purge()
                    insightsContactHistoryDeleteFailed = false
                    refreshInsightsContactSnapshot()
                } catch {
                    // The old database may still be open. Keep the list
                    // unavailable, so alert mode asks, rather than rebuild
                    // known destinations from history the user deleted.
                    insightsContactHistoryDeleteFailed = true
                    PSLog.error(PSLog.helper, "Insights purge failed: \(error: error)")
                    failures.append(error.localizedDescription)
                }
            } else {
                failures.append(insightsUnavailable)
            }
        }
        do {
            try store.purgeConnections()
        } catch {
            PSLog.error(PSLog.helper, "connection history purge failed: \(error: error)")
            failures.append(error.localizedDescription)
        }
        reply(failures.isEmpty, failures.isEmpty ? nil : failures.joined(separator: "; "))
    }

    /// The request is bounded and its content validated, because it is an
    /// instruction arriving from another process. The rows going back out are
    /// bounded but never content-judged: this store's own data must not be
    /// hidden from the user because one row looks unusual (#57).
    /// Profiles are answered off the XPC connection queue, like Insights, so a
    /// profile command can never stall connection handling. The request is
    /// bounded before it is decoded.
    func handleProfileCommand(request: Data, reply: @escaping (Data, String?) -> Void) {
        guard request.count <= ProfileTransportBoundary.maximumRequestBytes else {
            reply(Data(), "profile request exceeds the request byte limit")
            return
        }
        profileQueue.async { [weak self] in
            guard let self else {
                reply(Data(), "the helper is shutting down")
                return
            }
            let (data, message) = self.profiles.handle(requestData: request)
            reply(data, message)
        }
    }

    func queryInsights(request: Data, reply: @escaping (Data, String?) -> Void) {
        guard request.count <= InsightsLimits.maxQueryRequestBytes else {
            reply(Data(), "insights query exceeds the request byte limit")
            return
        }
        guard let insights else {
            reply(Data(), insightsUnavailable)
            return
        }
        let query: InsightsQuery
        do {
            query = try FreeSnitchWireCodec.decode(InsightsQuery.self, from: request)
            try query.validate(payloadBytes: request.count)
        } catch {
            reply(Data(), error.localizedDescription)
            return
        }
        // Never block the XPC connection queue: it also carries policy calls.
        guard insightsQuerySlots.wait(timeout: .now()) == .success else {
            reply(Data(), "too many Insights queries are already running; try again")
            return
        }
        insightsQueryQueue.async { [weak self] in
            defer { self?.insightsQuerySlots.signal() }
            do {
                let report = try insights.report(for: query)
                let data = try FreeSnitchWireCodec.encode(report)
                try report.validateBounds(payloadBytes: data.count)
                reply(data, nil)
            } catch {
                PSLog.error(PSLog.helper, "Insights query failed: \(error: error)")
                reply(Data(), error.localizedDescription)
            }
        }
    }

    private func recordPFError(_ error: Error) {
        diagnosticsLock.lock()
        lastPFError = error.localizedDescription
        diagnosticsLock.unlock()
        PSLog.error(PSLog.helper, "PF diagnostic: \(error: error)")
    }

    /// Keeps the error while old pf rules a helper start could not clear may
    /// still be in force: a rule edit loads nothing then, and clearing it would
    /// leave status showing pf active with no reason why (#510). A turn-off or
    /// install that settles the anchor clears the leftover first.
    private func clearPFError() {
        if pf.reportedState.onlyLeftover { return }
        diagnosticsLock.lock()
        lastPFError = nil
        diagnosticsLock.unlock()
    }
}

extension HelperService: NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        guard XPCPeerValidator.isTrustedGUI(newConnection) else {
            PSLog.error(PSLog.helper, "SECURITY: rejected XPC peer failing the FreeFirewall GUI code requirement (pid \(public: newConnection.processIdentifier))")
            return false
        }
        newConnection.exportedInterface = HelperBridge.remoteInterface()
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = HelperBridge.exportedInterface()
        newConnection.invalidationHandler = { [weak self, weak newConnection] in
            if let c = newConnection { self?.unregisterClient(c) }
        }
        newConnection.interruptionHandler = { [weak self, weak newConnection] in
            if let c = newConnection { self?.unregisterClient(c) }
        }
        if !XPCPeerValidator.isCLI(newConnection) {
            registerClient(newConnection)
        }
        newConnection.resume()
        return true
    }

}
