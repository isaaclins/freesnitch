import Foundation
import SwiftUI
import AppKit
import Combine

@MainActor
final class AppState: ObservableObject {
    /// The mode the helper enforces: the active profile's. Until the helper
    /// first answers, it is the last mode the helper reported, not a guess, so
    /// Insights does not claim Silent Allow on launch while Alert is in force
    /// (#452).
    @Published var mode: AppMode = AppPreferences.string(forKey: AppPreferences.Key.mode)
        .flatMap(AppMode.init(rawValue:)) ?? .silentAllow
    @Published var connections: [Connection] = []
    /// The policy in force: the Always rules and the active profile's. This
    /// is what the extension enforces and what the Network Monitor judges by.
    @Published var rules: [Rule] = []
    /// Every profile's rules, read from the helper for the Rules window and
    /// the Profiles counts. Display only: nothing is enforced from it.
    /// Nil until a read has succeeded, or when the newest read failed.
    @Published private(set) var rulesInEveryProfile: [Rule]?
    /// The reads behind `rulesInEveryProfile`. Not published, so starting a
    /// read on every policy sync redraws nothing.
    private var everyProfileReads = RulesInEveryProfile()
    /// What the Rules window lists. Rules of a profile that isn't active are
    /// shown as not in force; showing only `rules` left every other profile
    /// looking empty.
    var displayedRules: [Rule] { everyProfileReads.displayed(inForce: rules) }
    @Published var profiles: [Profile] = []
    /// The profile the helper says is active, mirrored here so the views that
    /// already observe AppState redraw when it changes.
    ///
    /// There is exactly one writer, `adoptActiveProfile`, driven by
    /// ProfileClient's snapshot. It used to be a stored default that nothing
    /// ever assigned, so every rule written from an alert, from the Monitor or
    /// from Insights was filed under "default" while the user was in another
    /// profile, and never applied (#127).
    @Published private(set) var activeProfile: String = Profile.defaultName
    @Published var trafficHistory: [TrafficSample] = []
    @Published var currentIn: Int64 = 0
    @Published var currentOut: Int64 = 0
    @Published var totalIn: Int64 = 0
    @Published var totalOut: Int64 = 0
    @Published var deniedCount: Int = 0
    @Published var unconfirmedCount: Int = 0
    @Published var incomingCount: Int = 0
    @Published var pendingAlerts: [PendingAlert] = []
    /// Remembered answers whose rule the helper did not save, shown in the
    /// alert window until each is retried or dismissed (#246).
    @Published var unsavedRememberedAnswers = UnsavedRememberedAnswers()
    @Published private(set) var firstContactAskedToday = 0
    @Published private(set) var knownContactsAllowedToday = 0
    /// Connections allowed because the question queue was full. This used to
    /// happen with nothing counted, logged or shown (#130).
    @Published private(set) var overflowAllowedToday = 0
    /// Whether Alert mode asks about destinations an app already uses.
    @Published var askAboutKnownContacts = AppPreferences.bool(forKey: AppPreferences.Key.askKnownContacts) {
        didSet {
            guard !applyingExternalPreferences, oldValue != askAboutKnownContacts else { return }
            AppPreferences.set(askAboutKnownContacts, forKey: AppPreferences.Key.askKnownContacts)
        }
    }
    /// The day the counters above belong to. Without it, "today" meant "since
    /// launch" and the sentence in the dialog was wrong after midnight (#129).
    private var countersDay = Calendar.current.startOfDay(for: Date())
    @Published var helperConnected: Bool = false
    @Published var helperInstallState: HelperInstallState = .unknown
    @Published var helperVersionState: HelperVersionState = .unknown
    @Published var helperRepairState: HelperRepairState = .idle
    /// A Repair Helper attempt still holds the gate, so another click would do nothing (#216).
    @Published var helperRepairRunning: Bool = false
    /// The automatic restart after an in-place update is under way, so Repair
    /// Helper waits for it to report back (#547).
    @Published var helperUpdateRestartRunning: Bool = false
    @Published var helperNeedsRepair: Bool = false
    /// The other FreeFirewall copy the helper is running from, when the helper
    /// reports one that isn't this app (#418). Nil when they match or when the
    /// helper is too old to say.
    @Published var helperOtherCopyPath: String?
    @Published var pfctlEnabled: Bool = false
    @Published var dnsProxyEnabled: Bool = false
    /// "Use FreeFirewall for this Mac's DNS" as the helper reports it (#160).
    /// Nil while no helper that has the switch is connected.
    @Published var systemDNS: SystemDNSStatus?
    /// The switch was flipped and the helper has not answered yet.
    @Published var systemDNSChangePending = false
    /// Why the last flip did not take.
    @Published var systemDNSFailure: String?
    /// DNS rebind protection as the helper reports it (#852). Nil while no
    /// helper that has the switch is connected.
    @Published var rebindProtection: Bool?
    @Published var rebindProtectionChangePending = false
    @Published var rebindProtectionFailure: String?
    /// The backup DNS over HTTPS server (#899). Nil until a helper that has
    /// it says so.
    @Published var dohBackup: DoHBackupStatus?
    @Published var dohBackupChangePending = false
    @Published var dohBackupFailure: String?
    /// How often the helper updates the blocklists, as it reports it (#869).
    /// Nil until a helper that has the choice has answered. It stays from the
    /// last answer when the helper goes away, so views also check
    /// `helperConnected`.
    @Published var blocklistSchedule: BlocklistSchedule?
    @Published var blocklistScheduleChangePending = false
    /// Why the last change of the interval did not take.
    @Published var blocklistScheduleFailure: String?
    /// When lookups last reached the DNS proxy, from the helper's count (#437).
    @Published private(set) var dnsLookupArrivals = DNSLookupArrivals()
    /// The port the helper says the proxy is on, rather than the port the GUI
    /// assumes it should be on.
    @Published var dnsProxyPort: Int = Int(AppConstants.dnsProxyPort)
    /// Why pf is not loaded, when the helper knows.
    @Published var pfctlFailure: String?
    /// The monitor's data sources that are not running, so the Monitor can
    /// say why per-app usage or the connection list is empty (#254).
    @Published var monitorSourceFailures: [MonitorSourceFailure] = []
    /// The pf anchor holds the rules but the running ruleset only attaches it
    /// after the next restart (#485).
    @Published var pfAnchorWaitsForRestart = false
    /// Why the last mode change did not take, shown next to the picker.
    @Published var modeChangeFailure: String?
    @Published var logs: [LogEntry] = []
    @Published var topProcesses: [ProcessStats] = []
    @Published var topDomains: [DomainStats] = []
    @Published var topCountries: [CountryStats] = []
    /// Credit for the offline geolocation database. DB-IP City Lite is CC BY
    /// 4.0 and requires this to be visible wherever its results are shown, so
    /// any view that draws geolocated endpoints must render it.
    let geoAttribution = IPGeoCache.attribution
    /// What the offline geolocation database currently knows. A view can use
    /// this to say "still downloading" or "unavailable" instead of drawing an
    /// empty map as though there were no traffic.
    @Published private(set) var geoStatus: IPGeoCache.Status = IPGeoCache.shared.status
    /// What the offline network owner database (ASN, organisation, range)
    /// knows, so the Monitor can say "still downloading" rather than nothing
    /// (#194).
    @Published private(set) var asnStatus: IPASNCache.Status = IPASNCache.shared.status
    @Published var searchQuery: String = ""
    @Published var filterSnapshotStatus = SharedRuleBridge.SnapshotStatus.unavailable(
        String(localized: "Network extension IPC is not connected.")
    )
    /// What the network extension last said about the rules it holds. A helper
    /// that can't be read doesn't change it: the extension keeps filtering
    /// with those rules (#863).
    @Published private(set) var extensionRules = ExtensionRulesHeld()
    /// The last rules the extension accepted from this app, nil before it
    /// accepted any since it was last found not filtering (#181).
    private var acceptedRules: [Rule]?
    /// The rules the extension enforces, as last told to the helper. Nil
    /// until known: a relaunched app must not take back what the app before
    /// it said while the extension went on filtering.
    private var extensionPolicy: [Rule]?
    @Published var authoritativeSnapshotGeneration: UInt64?
    /// The helper session the last authoritative snapshot came from. Shown
    /// beside the generation because only the pair explains an ordering
    /// rejection.
    @Published var authoritativeSnapshotEpoch: UInt64?
    @Published var filterPersistenceDegraded = false
    /// Why the current rules cannot be kept for the next start, if so (#320).
    @Published var filterPersistenceUnsavable: String?
    /// What the app is doing, or wants the user to do, about an extension that
    /// refused the helper's policy. Never a request to restart the Mac.
    @Published var filterRecoveryMessage: String?
    /// Set by SystemExtensionManager so the published snapshot state can also
    /// drive the extension lifecycle status without making the view model own
    /// that lifecycle.
    var filterSnapshotStatusHandler: ((SharedRuleBridge.SnapshotStatus) -> Void)?
    /// SystemExtensionManager owns persisted provider configuration. Keeping
    /// this callback separate from live XPC lets a save failure leave the
    /// active in-memory policy untouched.
    var filterSnapshotPersistenceHandler: ((SharedRuleBridge.Snapshot) -> Void)?

    /// Menu-bar speed readout. Off by default: the status item is a plain
    /// template glyph unless the user asks for numbers.
    @Published var showSpeedsInMenuBar: Bool = AppPreferences.bool(forKey: AppPreferences.Key.showSpeeds) {
        didSet {
            guard !applyingExternalPreferences else { return }
            AppPreferences.set(showSpeedsInMenuBar, forKey: AppPreferences.Key.showSpeeds)
        }
    }
    @Published var showAlertsOnAllSpaces: Bool = AppPreferences.defaults.object(forKey: AppPreferences.Key.alertsAllSpaces) as? Bool ?? true {
        didSet {
            guard !applyingExternalPreferences else { return }
            AppPreferences.set(showAlertsOnAllSpaces, forKey: AppPreferences.Key.alertsAllSpaces)
        }
    }

    @Published var showDockIcon: Bool = AppPreferences.defaults.object(forKey: AppPreferences.Key.showDockIcon) as? Bool ?? true {
        didSet {
            applyDockIconPolicy()
            guard !applyingExternalPreferences else { return }
            AppPreferences.set(showDockIcon, forKey: AppPreferences.Key.showDockIcon)
        }
    }

    /// Info.plist declares LSUIElement, so the app starts without a Dock icon
    /// and this is what puts one there. Leaving accessory mode deactivates
    /// the app, which would drop the Settings window the switch was flipped
    /// in behind every other app, so it is brought back to the front.
    func applyDockIconPolicy() {
        let policy: NSApplication.ActivationPolicy = showDockIcon ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
        if NSApp.windows.contains(where: { $0.isVisible && $0.canBecomeMain }) {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    /// pf anchor + DNS proxy. Off until the user asks for it.
    @Published var enforcementEnabled: Bool = AppPreferences.bool(forKey: AppPreferences.Key.enforcement) {
        didSet {
            guard !suppressEnforcementSideEffect, !applyingExternalPreferences else { return }
            enforcementToggle.userChose(enforcementEnabled)
            updateEnforcementOnlyLeftover()
            AppPreferences.set(enforcementEnabled, forKey: AppPreferences.Key.enforcement)
            helper.setEnforcementEnabled(enforcementEnabled)
        }
    }
    /// True from the moment the helper is asked to change enforcement until it
    /// answers. The toggle is disabled for that window, so the UI never shows a
    /// state no daemon has agreed to yet (#80).
    @Published var enforcementChangePending = false
    /// Why the last enforcement change did not take. Shown next to the toggle,
    /// not just written to the log where nobody looks.
    @Published var enforcementFailure: String?
    private var suppressEnforcementSideEffect = false
    private var applyingExternalPreferences = false
    private var preferencesObserver: NSObjectProtocol?
    /// Only the newest helper getter response may update the GUI cache or
    /// publish a snapshot. This protects against out-of-order XPC replies.
    private var snapshotRequestSequence: UInt64 = 0
    /// Whether the latest snapshot request is still waiting for its answer.
    /// The status ping leaves it alone instead of replacing it (#452).
    private var snapshotFetchInFlight = false
    /// The last snapshot failure written to the log. The ping retries every
    /// few seconds, and the same failure is logged once, not on every retry.
    private var lastSnapshotFailure: String?
    private var lastEveryProfileFailure: String?
    /// Prepared by the helper from retained Insights history. This cache is
    /// memory-only on the alert path; an unavailable or stale classifier asks.
    private var contactCache = InsightsContactCache()
    private var contactClassifier: InsightsContactClassifier { contactCache.classifier }
    private var contactRefreshTimer: Timer?

    /// What the toggle shows and what it saves as the user's choice (#510).
    /// Every change below goes through it, then `applyEnforcementToggle()`
    /// mirrors it into the toggle and the saved preference.
    private var enforcementToggle = EnforcementToggle(saved: AppPreferences.bool(forKey: AppPreferences.Key.enforcement))

    /// Puts the toggle where `enforcementToggle` says, without bouncing
    /// another request off it, and saves its choice when that changed.
    private func applyEnforcementToggle() {
        updateEnforcementOnlyLeftover()
        if enforcementEnabled != enforcementToggle.shown {
            suppressEnforcementSideEffect = true
            enforcementEnabled = enforcementToggle.shown
            suppressEnforcementSideEffect = false
        }
        if AppPreferences.bool(forKey: AppPreferences.Key.enforcement) != enforcementToggle.saved {
            AppPreferences.set(enforcementToggle.saved, forKey: AppPreferences.Key.enforcement)
        }
    }

    /// Demo only: what the app shows when a helper start could not clear the
    /// rules a previous helper left in pf (#510). Saves nothing.
    func showDemoPFLeftover() {
        pfctlEnabled = true
        dnsProxyEnabled = false
        pfctlFailure = "FreeFirewall could not empty its pf anchor, so its last firewall rules may still be active. "
            + "Flushing it failed: pfctl: Operation not permitted. Loading an empty rule set failed: pfctl: Operation not permitted"
        enforcementToggle.statusArrived(active: true, onlyLeftover: true, changePending: false)
        applyEnforcementToggle()
    }

    /// The helper runs the build from before an in-place update and the
    /// automatic restart is still waiting to report back (#547).
    func showDemoHelperUpdateRestart() {
        let helper = "1.1.0 (40)", installed = "1.2.0 (41)"
        helperVersionState = .mismatch(helper: helper, app: installed)
        helperRepairState = .manualRequired(HelperRecovery.restartingMessage(helper: helper, app: installed))
        helperNeedsRepair = true
        helperUpdateRestartRunning = true
    }

    /// The extension filters with the rules it has while the helper did not
    /// return the current ones (#863).
    func showDemoSlowHelper() {
        extensionRules.answered(SharedRuleBridge.SnapshotStatus(state: .ready))
        filterSnapshotStatus = .unavailable(HelperClient.snapshotTimeoutMessage)
    }

    /// pf holds the rules but the DNS proxy lost a 127.0.0.1 listener, so
    /// enforcement stays on while lookups are only partly filtered (#500).
    /// The switch keeps showing on: pf is loaded and the listener that
    /// survived still answers, and the user never turned it off. Settings and
    /// the switch on Profiles say so and how to restart the proxy. Cleared by the
    /// next status once pf is unloaded or the proxy runs again.
    @Published var dnsProxyLostListeners: [DNSListenerFailure] = []

    /// The toggle reads on only because of old pf rules a helper start could
    /// not clear; the user's current rules are not in force (#510).
    @Published private(set) var enforcementOnlyLeftover = false

    private func updateEnforcementOnlyLeftover() {
        let leftover = enforcementToggle.shown && enforcementToggle.onlyLeftover
        if enforcementOnlyLeftover != leftover { enforcementOnlyLeftover = leftover }
    }

    /// Demo only: shows enforcement as on without asking a helper and
    /// without saving the preference, so a demo run leaves nothing behind.
    func showDemoEnforcement(on: Bool = true) {
        enforcementToggle.showDemo(on: on)
        applyEnforcementToggle()
    }

    /// Flips "Use FreeFirewall for this Mac's DNS" (#160). The switch shows the
    /// new value only once the helper agreed; the status that follows says
    /// whether the Mac now points at the proxy. A demo never reaches a helper.
    func setSystemDNS(_ enabled: Bool) {
        guard var current = systemDNS, !systemDNSChangePending else { return }
        systemDNSFailure = nil
        if DemoMode.isOn {
            current.enabled = enabled
            current.pointed = enabled && enforcementEnabled
            systemDNS = current
            return
        }
        systemDNSChangePending = true
        helper.setSystemDNSEnabled(enabled) { [weak self] ok, message in
            guard let self else { return }
            self.systemDNSChangePending = false
            if ok {
                current.enabled = enabled
                self.systemDNS = current
            } else {
                self.systemDNSFailure = message ?? String(localized: "The helper refused the change.")
            }
            self.helper.refreshStatus()
        }
    }

    /// Sets the backup DNS over HTTPS server, or removes it with an empty URL
    /// (#899). A demo never reaches a helper.
    func setDoHBackup(_ url: String) {
        guard var current = dohBackup, !dohBackupChangePending else { return }
        dohBackupFailure = nil
        current.url = url.isEmpty ? nil : url
        if DemoMode.isOn { dohBackup = current; return }
        dohBackupChangePending = true
        helper.setDoHBackup(url: url) { [weak self] ok, message in
            guard let self else { return }
            self.dohBackupChangePending = false
            if ok {
                self.dohBackup = current
            } else {
                self.dohBackupFailure = message ?? String(localized: "The helper refused the change.")
            }
            self.helper.refreshStatus()
        }
    }

    /// Flips DNS rebind protection (#852). The switch shows the new value only
    /// once the helper agreed. A demo never reaches a helper.
    func setRebindProtection(_ enabled: Bool) {
        guard rebindProtection != nil, !rebindProtectionChangePending else { return }
        rebindProtectionFailure = nil
        if DemoMode.isOn { rebindProtection = enabled; return }
        rebindProtectionChangePending = true
        helper.setRebindProtectionEnabled(enabled) { [weak self] ok, message in
            guard let self else { return }
            self.rebindProtectionChangePending = false
            if ok {
                self.rebindProtection = enabled
            } else {
                self.rebindProtectionFailure = message ?? String(localized: "The helper refused the change.")
            }
            self.helper.refreshStatus()
        }
    }

    /// Changes how often the blocklists are updated (#869). The picker shows
    /// the new value only once the helper saved it.
    func setBlocklistInterval(hours: Int) {
        guard var current = blocklistSchedule, current.everyHours != hours, !blocklistScheduleChangePending else { return }
        blocklistScheduleFailure = nil
        if DemoMode.isOn {
            blocklistSchedule = BlocklistSchedule(everyHours: hours, next: Date().addingTimeInterval(Double(hours) * 3600))
            return
        }
        blocklistScheduleChangePending = true
        helper.setBlocklistRefreshInterval(hours: hours) { [weak self] ok, message in
            guard let self else { return }
            self.blocklistScheduleChangePending = false
            if ok {
                // When the next one is due comes with the status below.
                current.everyHours = hours
                self.blocklistSchedule = current
            } else {
                self.blocklistScheduleFailure = message ?? String(localized: "The helper refused the change.")
            }
            self.helper.refreshStatus()
        }
    }

    /// The helper carried the change out.
    func enforcementChangeSucceeded() {
        enforcementToggle.changeSucceeded()
        updateEnforcementOnlyLeftover()
        enforcementChangePending = false
        enforcementFailure = nil
    }

    /// The helper refused, or never heard the request. The toggle goes back to
    /// the state the system is really in, carrying the reason.
    func enforcementChangeFailed(revertingTo value: Bool, message: String) {
        enforcementToggle.changeFailed(revertingTo: value)
        applyEnforcementToggle()
        enforcementChangePending = false
        enforcementFailure = message
    }

    /// Enforcement as the helper reports it: the pf anchor is loaded or the
    /// DNS proxy is listening, so either one can still block. This is what the
    /// toggle shows, so a helper that was restarted, or that stood enforcement
    /// down on its own, corrects the GUI instead of being contradicted by it.
    /// A turn-off that could not empty the pf anchor keeps the anchor loaded
    /// with the DNS proxy stopped; requiring both made the toggle read off
    /// while the old rules could still block (issue #211). Answers that arrive
    /// while a change is in flight are stale by definition and are dropped.
    func adoptHelperEnforcement(_ status: HelperStatus?) {
        guard let status else { return }
        // The two component states are reported whatever the toggle is doing.
        // They were published and never assigned, so the DNS proxy row read
        // "Not running" forever, including while it was running (#131).
        pfctlEnabled = status.pfctlActive
        dnsProxyEnabled = status.dnsProxyActive
        dnsProxyPort = status.dnsProxyPort
        if !systemDNSChangePending, status.systemDNS != systemDNS { systemDNS = status.systemDNS }
        if !rebindProtectionChangePending, status.rebindProtection != rebindProtection { rebindProtection = status.rebindProtection }
        if !dohBackupChangePending, status.dohBackup != dohBackup { dohBackup = status.dohBackup }
        if !blocklistScheduleChangePending, status.blocklistSchedule != blocklistSchedule {
            blocklistSchedule = status.blocklistSchedule
        }
        var arrivals = dnsLookupArrivals
        arrivals.record(count: status.dnsProxyActive ? status.dnsQueries : nil, at: Date())
        if arrivals != dnsLookupArrivals { dnsLookupArrivals = arrivals }
        pfctlFailure = status.pfctlError
        pfAnchorWaitsForRestart = status.pfAnchorWaitsForRestart
        let lostListeners = status.dnsProxyLostListeners
        if lostListeners != dnsProxyLostListeners { dnsProxyLostListeners = lostListeners }
        let monitorFailures = status.running ? (status.monitorSourceFailures ?? []) : []
        if monitorFailures != monitorSourceFailures { monitorSourceFailures = monitorFailures }
        // Old pf rules a helper start could not clear read as on; they are
        // shown without being saved as the user's choice (#510).
        enforcementToggle.statusArrived(active: status.enforcementActive,
                                        onlyLeftover: status.enforcementIsOnlyLeftover,
                                        changePending: enforcementChangePending)
        applyEnforcementToggle()
    }

    enum Prefs {
        static let enforcement = AppPreferences.Key.enforcement
        static let showSpeeds = AppPreferences.Key.showSpeeds
        static let alertsAllSpaces = AppPreferences.Key.alertsAllSpaces
    }

    let helper = HelperClient()
    private var processUsages: [ProcessUsage] = []

    /// A question on screen. The queue's rules live in AlertQuestionQueue.swift,
    /// where Scripts/test_pending_alerts.sh drives them (#511).
    typealias PendingAlert = PendingConnectionAlert

    struct LogEntry: Identifiable {
        let id = UUID()
        let timestamp: Date
        let level: String
        let message: String
        /// The line names something this Mac looked up or reached, so it is
        /// removed with Insights history (#295).
        var namesHistory = false
    }

    struct ProcessStats: Identifiable {
        let id: String
        let name: String
        let bytesIn: Int64
        let bytesOut: Int64
        let icon: NSImage?
        /// The Network Monitor's row this app stands for in the menu bar panel.
        let monitorRow: MenubarActivityPicks.MonitorRow?
        var total: Int64 { bytesIn + bytesOut }
    }

    struct DomainStats: Identifiable {
        let id: String
        let domain: String
        let bytesIn: Int64
        let bytesOut: Int64
        var total: Int64 { bytesIn + bytesOut }
    }

    struct CountryStats: Identifiable {
        let id: String
        let country: String
        let countryCode: String
        let bytesIn: Int64
        let bytesOut: Int64
        var total: Int64 { bytesIn + bytesOut }
    }

    init() {
        helper.state = self
        preferencesObserver = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name(AppPreferences.changeNotification),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.adoptExternalPreferences() }
        }
        IPGeoCache.shared.onReady { [weak self] in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.geoStatus = IPGeoCache.shared.status
                self.updateConnections(self.connections)
            }
        }
        IPASNCache.shared.onReady { [weak self] in
            DispatchQueue.main.async { [weak self] in
                self?.asnStatus = IPASNCache.shared.status
            }
        }
        // One writer for the active profile, fed by the helper's snapshot
        // rather than by a hardcoded default (#127).
        activeProfile = ProfileClient.shared.activeProfileName
        ProfileClient.shared.$snapshot
            .receive(on: RunLoop.main)
            .sink { [weak self] snapshot in
                self?.adoptActiveProfile(snapshot?.activeProfile ?? Profile.defaultName)
            }
            .store(in: &cancellables)
    }

    private var cancellables = Set<AnyCancellable>()

    private func adoptActiveProfile(_ name: String) {
        guard activeProfile != name else { return }
        activeProfile = name
    }

    private func adoptExternalPreferences() {
        applyingExternalPreferences = true
        showSpeedsInMenuBar = AppPreferences.bool(forKey: AppPreferences.Key.showSpeeds)
        showAlertsOnAllSpaces = AppPreferences.defaults.object(forKey: AppPreferences.Key.alertsAllSpaces) as? Bool ?? true
        showDockIcon = AppPreferences.defaults.object(forKey: AppPreferences.Key.showDockIcon) as? Bool ?? true
        enforcementToggle.savedChoiceChanged(to: AppPreferences.bool(forKey: AppPreferences.Key.enforcement),
                                             changePending: enforcementChangePending)
        enforcementEnabled = enforcementToggle.shown
        updateEnforcementOnlyLeftover()
        askAboutKnownContacts = AppPreferences.bool(forKey: AppPreferences.Key.askKnownContacts)
        let externalMode = AppPreferences.string(forKey: AppPreferences.Key.mode).flatMap(AppMode.init(rawValue:))
        applyingExternalPreferences = false

        // The distributed preference says that a policy change happened, not
        // what rules the GUI should send. Ask the helper for both mode and
        // rules, and never construct a replacement from this cache.
        if externalMode != nil, externalMode != mode {
            syncSharedRules()
        }
    }

    /// Runs once the helper is reachable. Monitoring only: enabling pf and the
    /// DNS proxy rewrites the machine's firewall and resolver, so that stays an
    /// explicit opt-in in Settings rather than something that happens the first
    /// time the app launches.
    func bootstrap() {
        helper.startMonitoring()
        // Before enforcement is turned on below, so pf does not start out
        // blocking what only the extension can tell apart (#181). A helper
        // that restarted has forgotten it.
        if let extensionPolicy { helper.setExtensionRules(extensionPolicy) }
        refreshRules()
        refreshContactClassifier()
        if contactRefreshTimer == nil {
            let timer = Timer(timeInterval: 30, repeats: true) { [weak self] _ in
                self?.refreshContactClassifier()
            }
            RunLoop.main.add(timer, forMode: .common)
            contactRefreshTimer = timer
        }
        // The saved choice, not the toggle: the toggle can show old pf rules
        // left over at a helper start, which the user never turned on (#510).
        if enforcementToggle.reconnectTurnsOn { helper.setEnforcementEnabled(true) }
    }

    private func refreshContactClassifier() {
        let token = contactCache.beginRefresh()
        helper.insightsContactSnapshot { [weak self] snapshot in
            guard let self else { return }
            // The classifier validates freshness and fields again. A helper
            // transport error therefore cannot turn into a silent allow.
            self.contactCache.apply(snapshot, for: token)
        }
    }

    /// Delete History. The known destinations are forgotten before the helper
    /// is asked, and fetched again from the emptied history as soon as it
    /// answers, so no connection in between is allowed as known (#229).
    ///
    /// If the helper never answers (the connection dropped), the delete ends
    /// after `contactDeleteTimeout` anyway, so known destinations don't stay
    /// switched off until the app is relaunched.
    func purgeInsightsHistory(completion: @MainActor @escaping (Bool, String?) -> Void) {
        let id = UUID()
        runningContactDeletes.insert(id)
        contactCache.beginDelete()
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: Self.contactDeleteTimeout)
            self?.finishContactDelete(id)
        }
        helper.purgeInsights { [weak self] ok, message in
            self?.finishContactDelete(id)
            // Recent activity holds lines naming what this Mac looked up or
            // reached. Once the history is gone they go too (#295).
            if ok, let self {
                self.logs = RecentActivityHistoryDelete.afterDelete(self.logs) { $0.namesHistory }
            }
            completion(ok, message)
        }
    }

    private static let contactDeleteTimeout: UInt64 = 60 * 1_000_000_000
    private var runningContactDeletes: Set<UUID> = []

    private func finishContactDelete(_ id: UUID) {
        guard runningContactDeletes.remove(id) != nil else { return }
        contactCache.endDelete()
        refreshContactClassifier()
    }

    /// Refreshes the display cache and synchronizes the extension from one
    /// helper-owned snapshot. A getter failure leaves the extension and boot
    /// persistence untouched, so stale GUI rules cannot be sent.
    func refreshRules() {
        syncSharedRules()
    }

    /// Brings each rule's hit count and last-used time up to date from the
    /// helper (#434), without touching policy: nothing is sent to the
    /// extension and no generation changes. Rules the helper no longer has
    /// are left to the next `refreshRules()`.
    func refreshRuleUsage() {
        helper.listRules { [weak self] fresh in
            guard let self, !fresh.isEmpty else { return }
            var stored: [UUID: Rule] = [:]
            for rule in fresh { stored[rule.id] = rule }
            var updated = self.rules
            var changed = false
            for index in updated.indices {
                guard let latest = stored[updated[index].id],
                      latest.hitCount != updated[index].hitCount || latest.lastUsedAt != updated[index].lastUsedAt
                else { continue }
                updated[index].hitCount = latest.hitCount
                updated[index].lastUsedAt = latest.lastUsedAt
                changed = true
            }
            if changed { self.rules = updated }
            if self.everyProfileReads.applyUsage(stored) {
                self.rulesInEveryProfile = self.everyProfileReads.rules
            }
        }
    }

    /// Ask the helper for its authoritative mode, rules, and generation before
    /// either live delivery or boot persistence. No caller supplies policy
    /// content to this method. A demo never talks to the helper, so it
    /// shows its sample rules instead of a failed fetch (#428).
    func syncSharedRules() {
        guard !DemoMode.isOn else { return }
        snapshotRequestSequence &+= 1
        let request = snapshotRequestSequence
        snapshotFetchInFlight = true
        helper.authoritativeSnapshot { [weak self] snapshot, error in
            guard let self, request == self.snapshotRequestSequence else { return }
            self.snapshotFetchInFlight = false
            guard let snapshot else {
                let message = error ?? String(localized: "The helper did not return an authoritative rule snapshot.")
                self.publishFilterSnapshotStatus(.unavailable(message))
                if message != self.lastSnapshotFailure {
                    self.lastSnapshotFailure = message
                    self.appendLog(level: "error", message: message)
                }
                return
            }
            self.lastSnapshotFailure = nil

            self.mode = snapshot.mode
            self.rules = snapshot.rules
            self.refreshRulesInEveryProfile()
            self.authoritativeSnapshotGeneration = snapshot.generation
            self.authoritativeSnapshotEpoch = snapshot.epoch
            AppPreferences.set(snapshot.mode.rawValue, forKey: AppPreferences.Key.mode, notify: false)
            self.filterSnapshotPersistenceHandler?(snapshot)

            guard let data = try? RuleTransportBoundary.encodeSnapshot(snapshot) else {
                let status = SharedRuleBridge.SnapshotStatus.invalid(String(localized: "Could not encode the helper authoritative rule snapshot within the transport limits."),
                                                                     generation: snapshot.generation,
                                                                     epoch: snapshot.epoch)
                self.publishFilterSnapshotStatus(status)
                return
            }
            IPCConnection.shared.sendSnapshot(data) { [weak self] status in
                Task { @MainActor in
                    guard let self else { return }
                    // Also when a newer request is running: the extension has
                    // these rules whatever becomes of that one.
                    self.extensionRules.answered(status)
                    if status.isReady { self.acceptedRules = ExtensionHeldRules.accepted(snapshot.rules) }
                    guard request == self.snapshotRequestSequence else { return }
                    self.publishFilterSnapshotStatus(status)
                }
            }
        }
    }

    /// Reads every profile's rules for display. A failed read falls back to
    /// the policy in force rather than keeping a list that may be stale; only
    /// the newest request may publish.
    private func refreshRulesInEveryProfile() {
        let request = everyProfileReads.beginRead()
        helper.allRulesInEveryProfile { [weak self] every, error in
            guard let self, self.everyProfileReads.finishRead(request, with: every) else { return }
            self.rulesInEveryProfile = self.everyProfileReads.rules
            guard every != nil else {
                if let error, error != self.lastEveryProfileFailure {
                    self.lastEveryProfileFailure = error
                    self.appendLog(level: "error", message: error)
                }
                return
            }
            self.lastEveryProfileFailure = nil
        }
    }

    /// Demo mode has no helper to read every profile's rules from.
    func adoptDemoRulesInEveryProfile(_ every: [Rule]) {
        everyProfileReads.finishRead(everyProfileReads.beginRead(), with: every)
        rulesInEveryProfile = everyProfileReads.rules
    }

    /// The extension's answer when the app connects to it. It can hold rules
    /// from its last start before the helper has answered anything.
    func extensionRegistered(_ status: SharedRuleBridge.SnapshotStatus) {
        extensionRules.answered(status)
        filterSnapshotStatus = status
    }

    /// The link to the extension dropped, or its filter was stopped.
    func extensionRulesLost() {
        extensionRules.lost()
    }

    /// The extension filters with the rules it last accepted, or not at all.
    /// Passes a change on to the helper; `bootstrap` repeats it to a helper
    /// that was not reachable or restarted. An extension that has only
    /// answered from its saved rules is not reported: which ones it holds is
    /// known once it accepts the current ones, which are sent right after.
    func setExtensionFiltering(_ filtering: Bool) {
        if !filtering { acceptedRules = nil }
        guard let policy = filtering ? acceptedRules : [], policy != extensionPolicy else { return }
        extensionPolicy = policy
        helper.setExtensionRules(policy)
    }

    private func publishFilterSnapshotStatus(_ status: SharedRuleBridge.SnapshotStatus) {
        filterSnapshotStatus = status
        filterSnapshotStatusHandler?(status)
    }

    /// Recorded by SystemExtensionManager while it clears a rejected snapshot.
    /// A ready snapshot clears the message, so the UI never keeps warning about
    /// a state that has already recovered.
    func recordFilterRecovery(_ message: String?) {
        filterRecoveryMessage = message
        if let message { appendLog(level: "info", message: message) }
    }

    /// `unsavable` is set when the current rules can never be kept for the
    /// next start (over the boot policy's limit, #320), with the reason.
    func recordFilterPersistenceFailure(_ message: String, unsavable: String? = nil, writeLog: Bool = true) {
        filterPersistenceDegraded = true
        filterPersistenceUnsavable = unsavable
        if writeLog { appendLog(level: "error", message: message) }
    }

    func clearFilterPersistenceFailure() {
        filterPersistenceDegraded = false
        filterPersistenceUnsavable = nil
    }

    /// Sets the mode the app actually enforces.
    ///
    /// What the extension obeys is the ACTIVE PROFILE's mode
    /// (`RuleStore.activePolicyState`), not the global policy mode. Writing only
    /// the global one meant the picker moved, the helper answered yes, and the
    /// next snapshot put the old value straight back, so the app's most
    /// consequential control looked broken (#128). Both are written, in the
    /// order that leaves them consistent if the second call fails.
    func setMode(_ m: AppMode) {
        // A helper from 1.1.0 or older writes only the global mode, so the
        // app still writes the profile's itself until that helper is updated.
        if let profile = ProfileClient.shared.activeProfile, profile.mode != m {
            var updated = profile
            updated.mode = m
            ProfileClient.shared.updateProfile(updated)
        }
        helper.setMode(m) { [weak self] ok, message in
            guard let self else { return }
            guard ok else {
                self.appendLog(level: "error", message: String(localized: "The helper rejected the mode change: \(message ?? String(localized: "unknown error"))"))
                self.modeChangeFailure = message ?? String(localized: "The helper rejected the mode change.")
                return
            }
            self.modeChangeFailure = nil
            self.syncSharedRules()
        }
    }

    /// Which profile a mode change lands in, said out loud, because the same
    /// picker in two windows edits whichever profile is active.
    var modeOwnerDescription: String? {
        let name = activeProfile
        guard name != Profile.defaultName else { return nil }
        return String(localized: "Changing the mode here changes it for the \(Profile.quoted(name)) profile, which is active.")
    }

    /// Takes the mode from the helper's status, which is the active profile's
    /// mode and so the one the helper enforces. It is shown at once and does
    /// not wait for the full rule snapshot: when that snapshot could not be
    /// fetched, the app kept showing its launch default while another mode was
    /// enforced (#452). The snapshot is fetched again on every ping until the
    /// app holds the one for the status's generation, because that snapshot is
    /// what the extension enforces.
    /// After a failed fetch it is also fetched again for a generation the app
    /// already has, or the app would keep saying the rules are not applied
    /// after the helper is back (#863).
    func adoptHelperStatus(mode statusMode: AppMode, generation: UInt64?) {
        let sync = EnforcedModeSync.decide(statusMode: statusMode,
                                           statusGeneration: generation,
                                           shownMode: mode,
                                           snapshotGeneration: lastSnapshotFailure == nil ? authoritativeSnapshotGeneration : nil,
                                           fetchInFlight: snapshotFetchInFlight)
        if let shown = sync.showMode {
            mode = shown
            AppPreferences.set(shown.rawValue, forKey: AppPreferences.Key.mode, notify: false)
        }
        if sync.fetchSnapshot { syncSharedRules() }
    }

    func updateConnections(_ conns: [Connection]) {
        let enriched = WebContentOwner.attribute(conns).map { connection -> Connection in
            var connection = connection
            if let geo = IPGeoCache.shared.lookup(connection.remoteIP) {
                connection.country = geo.country
                connection.countryCode = geo.countryCode
                // Nil city means the answer is the country centroid. The map
                // must present that as country level, not as a place.
                connection.city = geo.city
                connection.latitude = geo.lat
                connection.longitude = geo.lon
            }
            return connection
        }
        connections = enriched
        deniedCount = enriched.filter { $0.status == .denied }.count
        incomingCount = enriched.filter { $0.direction == .incoming }.count
        unconfirmedCount = enriched.filter { $0.status == .pending }.count
        Task { await self.recomputeAggregates() }
    }

    func updateProcessUsages(_ usages: [ProcessUsage]) {
        processUsages = usages
        Task { await self.recomputeAggregates() }
    }

    func appendSample(_ s: TrafficSample) {
        trafficHistory.append(s)
        if trafficHistory.count > 600 { trafficHistory.removeFirst(trafficHistory.count - 600) }
        currentIn = s.bytesIn
        currentOut = s.bytesOut
        totalIn &+= s.bytesIn
        totalOut &+= s.bytesOut
    }

    /// Beyond this many queued questions the UI stops being answerable, so the
    /// overflow is allowed rather than piling up behind an unclickable window.
    private static let maxPendingAlerts = 12

    /// Zeroes the day counters when the day turns, so "today" means today.
    private func rollCountersIfDayChanged() {
        let today = Calendar.current.startOfDay(for: Date())
        guard today != countersDay else { return }
        countersDay = today
        firstContactAskedToday = 0
        knownContactsAllowedToday = 0
        overflowAllowedToday = 0
    }

    /// Writes a line of the question queue to Recent activity. "Allowed <app>
    /// to reach <host>" lines are marked as history (#295).
    private func appendAlertLog(_ line: AlertLogLine) {
        appendLog(level: line.level, message: line.message, namesHistory: line.namesHistory)
    }

    /// Alerts answered "allow" here without anyone deciding (#447).
    private var unansweredAlerts = UnansweredAlertLedger()

    /// The observation batch to forward to the helper: unchanged, unless it
    /// holds flows this app let through without anyone answering, which are
    /// then recorded as not filtered rather than allowed (#447). A batch that
    /// does not decode is forwarded as it came, for the helper to judge.
    func relabelUnansweredAlerts(in data: Data) -> Data {
        guard let batch = try? FreeSnitchWireCodec.decode(FlowObservationBatch.self, from: data),
              let relabelled = unansweredAlerts.relabel(batch),
              let encoded = try? FreeSnitchWireCodec.encode(relabelled),
              encoded.count <= InsightsLimits.maxBatchBytes else { return data }
        return encoded
    }

    func presentAlert(for connection: Connection, reply: @escaping (Bool, Bool) -> Void) {
        // Now, while the process waits for the answer and is sure to run.
        let c = WebContentOwner.attribute([connection])[0]
        rollCountersIfDayChanged()
        // Alert mode's known-contact verdict is the settled #26 behavior:
        // allow silently, like the existing Silent Allow fallback, because a
        // retained observation is evidence that this app/destination pair is
        // known. Explicit rules have already been matched by the extension and
        // remain authoritative. If the cache is unavailable, stale, or
        // malformed, this falls through to the existing ask behavior.
        //
        // It is now switchable, and every silent allow leaves a line behind, so
        // the mode can be checked rather than trusted (#130).
        let knownContact = mode == .alert
            && !askAboutKnownContacts
            && contactClassifier.decision(for: c) == .knownContact
        // Admitted on a copy, so a connection let through without touching the
        // queue does not republish it to the alert window.
        var queue = pendingAlerts
        let (arrival, lines) = queue.admit(c, allowAsKnownContact: knownContact,
                                           capacity: Self.maxPendingAlerts, reply: reply)
        if arrival.changesQueue { pendingAlerts = queue }
        switch arrival {
        case .knownContact:
            knownContactsAllowedToday += 1
        case .repeatOf:
            unansweredAlerts.note(c.id)
        case .queueFull:
            overflowAllowedToday += 1
            unansweredAlerts.note(c.id)
        case .asked(let alert):
            firstContactAskedToday += 1
            registerPendingAlertWithHelper(alert)
            scheduleAlertTimeout(alert.id)
        }
        lines.forEach(appendAlertLog)
        if arrival.letThroughNow { reply(true, false) }
    }

    /// When each question on screen stops being answerable (#225).
    private var alertDeadlines = PendingAlertDeadlines()

    private func scheduleAlertTimeout(_ id: UUID) {
        alertDeadlines.start(id, at: .now)
        Task { @MainActor [weak self] in
            // Same clock as the deadline: paused during sleep, deaf to the
            // wall clock, like the extension's own ask timeout (#559).
            try? await Task.sleep(for: .seconds(PendingAlertLimits.maxLifetime), clock: .suspending)
            self?.expireDueAlerts(now: .now)
        }
    }

    private func expireDueAlerts(now: SuspendingClock.Instant) {
        for id in alertDeadlines.due(at: now) {
            expireUnansweredAlert(id: id)
        }
    }

    private func expireUnansweredAlert(id: UUID) {
        alertDeadlines.end(id)
        guard let alert = pendingAlerts.first(where: { $0.id == id }) else { return }
        // Nobody decided, so the flow is recorded as not filtered, like every
        // other connection this app lets through without an answer (#447).
        unansweredAlerts.note(alert.connection.id)
        closeAlert(id: id, because: .unanswered)
    }

    /// Publishes the alert this app is already showing to the helper's bounded
    /// registry so `freefirewall alerts` can see and answer it.
    ///
    /// This is an index entry, not the flow. The extension's callback stays
    /// here, the registry entry expires before the flow's own budget, and a
    /// helper that is unreachable, too old, or full changes nothing about the
    /// alert this app is presenting.
    private func registerPendingAlertWithHelper(_ alert: PendingAlert) {
        guard let proxy = helper.remote else { return }
        guard proxy.registerPendingAlert != nil else {
            appendLog(level: "info",
                      message: String(localized: "The running helper is too old to index pending alerts, so “freefirewall alerts” cannot see this one."))
            return
        }
        let now = Date()
        let descriptor = PendingAlertDescriptor(id: alert.id,
                                                connection: alert.connection,
                                                askedAt: now,
                                                expiresAt: now.addingTimeInterval(PendingAlertLimits.maxLifetime))
        guard let data = try? FreeSnitchWireCodec.encode(descriptor),
              data.count <= PendingAlertLimits.maxDescriptorBytes else {
            appendLog(level: "error", message: String(localized: "A pending alert could not be encoded for the helper registry."))
            return
        }
        proxy.registerPendingAlert?(descriptor: data) { [weak self] payload, message in
            Task { @MainActor in
                self?.applyPendingAlertResolution(id: alert.id, payload: payload, message: message)
            }
        }
    }

    /// The helper reports how a registered alert finished. Only an answer from
    /// the command line, the registry's own overflow and its expiry change
    /// anything here.
    private func applyPendingAlertResolution(id: UUID, payload: Data, message: String?) {
        if let message, !message.isEmpty {
            appendLog(level: "error", message: String(localized: "The helper refused to index a connection alert: \(message)"))
            return
        }
        guard let resolution = try? FreeSnitchWireCodec.decode(PendingAlertResolution.self, from: payload) else {
            appendLog(level: "error", message: String(localized: "The helper returned an unreadable pending alert resolution."))
            return
        }
        // A withdrawal was answered here, so it changes nothing.
        guard let closing = AlertClosing(helperResolution: resolution) else { return }
        switch closing {
        case .unanswered:
            // Nobody answered in time, from here or from the command line.
            // Usually the app's own timeout has already closed it (#225).
            expireUnansweredAlert(id: id)
        case .registryOverflow:
            // The registry is full. Do not queue a question nobody can answer:
            // resume with the same fail-open default this view model already
            // uses when its own alert queue overflows.
            if let alert = pendingAlerts.first(where: { $0.id == id }) {
                unansweredAlerts.note(alert.connection.id)
            }
            closeAlert(id: id, because: closing)
        case .answeredFromCommandLine:
            closeAlert(id: id, because: closing)
        case .answeredHere, .decidedByRememberedRule:
            // Never comes from the helper: an answer given in this app closed
            // the question, and the ones its rule decides, in resolveAlert
            // already.
            break
        }
    }

    private func withdrawPendingAlertFromHelper(_ id: UUID) {
        guard let proxy = helper.remote, proxy.withdrawPendingAlert != nil else { return }
        proxy.withdrawPendingAlert?(idString: id.uuidString) { [weak self] ok, message in
            guard !ok, let message, !message.isEmpty else { return }
            Task { @MainActor in
                self?.appendLog(level: "info", message: String(localized: "The pending alert registry did not accept this answer: \(message)"))
            }
        }
    }

    /// Answers one pending alert exactly once. A second attempt, from the
    /// window or from a command line verdict that arrives at the same moment,
    /// finds nothing and does nothing.
    @discardableResult
    private func closeAlert(id: UUID, because closing: AlertClosing) -> Bool {
        guard let closed = pendingAlerts.closeAlert(id: id, because: closing) else { return false }
        alertDeadlines.end(id)
        closed.answer()
        closed.logLines.forEach(appendAlertLog)
        return true
    }

    func firstContactContext(for connection: Connection) -> String? {
        guard contactClassifier.isAvailable else { return nil }
        let count = contactClassifier.knownDestinationCount(for: connection) ?? 0
        // The history is kept per process, and this one is every app's.
        if WebContentProcess.matchesRule(processName: connection.processName, path: connection.processPath) {
            return String(localized: "First time web content has contacted this destination. You have allowed web content from Safari and other apps to reach \(count) other places in retained history.")
        }
        return String(localized: "First time this app has contacted this destination. You have allowed it to reach \(count) other places in retained history.")
    }

    /// Whether this app has been allowed to enough places that the alert
    /// should say how to stop the questions about it (#880).
    func asksOften(about connection: Connection) -> Bool {
        (contactClassifier.knownDestinationCount(for: connection) ?? 0) >= 5
    }

    /// Demo mode has no helper to load the history from.
    func loadDemoContacts(_ contacts: [InsightsContact]) {
        contactCache.apply(InsightsContactSnapshot(contacts: contacts), for: contactCache.beginRefresh())
    }

    /// How much of the connection a remembered answer should cover, in
    /// Shared so the rule it makes can be tested (#129, #223).
    typealias RememberScope = AlertRememberScope

    /// How long a remembered answer lasts. Every option here is one the helper
    /// can actually deliver: the matcher drops a rule once `expiresAt` passes,
    /// so these are real expiries and not labels.
    enum RememberDuration: String, CaseIterable, Identifiable {
        case forever
        case oneDay
        case oneHour
        var id: String { rawValue }
        var title: String {
            switch self {
            case .forever: return String(localized: "Forever")
            case .oneDay: return String(localized: "24 hours")
            case .oneHour: return String(localized: "1 hour")
            }
        }
        var interval: TimeInterval? {
            switch self {
            case .forever: return nil
            case .oneDay: return 24 * 60 * 60
            case .oneHour: return 60 * 60
            }
        }
    }

    func resolveAlert(
        _ alert: PendingAlert,
        allow: Bool,
        remember: Bool,
        scope: RememberScope = .thisHost,
        duration: RememberDuration = .forever
    ) {
        guard closeAlert(id: alert.id, because: .answeredHere(allow: allow, remember: remember)) else { return }
        // Claim the registry entry too, so a command line answer arriving after
        // this one is told the app already answered instead of appearing to
        // decide a flow that is already decided.
        withdrawPendingAlertFromHelper(alert.id)
        guard remember else { return }
        let expiresAt = duration.interval.map { Date().addingTimeInterval($0) }
        guard let remembered = alert.connection.rememberedRule(scope: scope, allow: allow,
                                                               profile: activeProfile, expiresAt: expiresAt) else {
            // The dialog does not offer "This address and port" without both,
            // so this only catches an answer that arrives anyway (#223).
            if scope == .thisAddressAndPort {
                appendLog(level: "info", message: String(localized: "This connection has no address and port to remember, so the answer applied to this connection only."))
            }
            return
        }
        let rule = alert.connection.placingBelowOtherRules(remembered, stored: rules)
        // The same app often asks again for the host's other addresses or
        // ports while this question waited. The rule just made decides those
        // too, so they close with this answer instead of each needing one.
        for id in pendingAlerts.idsDecided(by: rule, alongside: rules) {
            if closeAlert(id: id, because: .decidedByRememberedRule(allow: allow)) {
                withdrawPendingAlertFromHelper(id)
            }
        }
        saveRememberedRule(UnsavedRememberedAnswer(processName: alert.connection.processName,
                                                   destination: alert.connection.remoteHost.isEmpty
                                                       ? alert.connection.remoteIP
                                                       : alert.connection.remoteHost,
                                                   allow: allow,
                                                   rule: rule,
                                                   reason: ""))
    }

    /// Saves the rule a remembered answer made. The alert has already closed
    /// and the connection has its answer, so a save that fails is brought back
    /// to the alert window with the reason, instead of only a log line in
    /// Settings that nobody answering an alert would see (#246).
    private func saveRememberedRule(_ answer: UnsavedRememberedAnswer) {
        // The helper decides inside its own transaction whether a stored rule
        // already says this, and then adds a hit to it instead of storing a
        // copy. Deciding it here from the app's copy of the rules could write
        // an old copy over a rule changed since.
        helper.rememberRule(answer.rule) { [weak self] ok, message in
            guard let self else { return }
            guard ok else {
                let reason = message.flatMap { $0.isEmpty ? nil : $0 }
                    ?? String(localized: "The helper did not say why.")
                self.appendLog(level: "error", message: String(localized: "The helper rejected the remembered rule: \(reason)"))
                self.unsavedRememberedAnswers.record(UnsavedRememberedAnswer(processName: answer.processName,
                                                                             destination: answer.destination,
                                                                             allow: answer.allow,
                                                                             rule: answer.rule,
                                                                             reason: reason))
                // A refusal can come after the rule was stored ("saved but
                // the firewall refused it"), so the Rules list is read again
                // either way rather than guessed.
                self.refreshRules()
                return
            }
            // A retry that worked clears its notice.
            self.unsavedRememberedAnswers.take(id: answer.id)
            self.refreshRules()
        }
    }

    /// Sends the same rule again. It keeps its id, and the helper replaces a
    /// rule with the same id, so a retry after a partial save cannot leave two.
    func retryUnsavedRememberedAnswer(id: UUID) {
        guard let answer = unsavedRememberedAnswers.beginRetry(id: id) else { return }
        saveRememberedRule(answer)
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(UnsavedRememberedAnswers.retryPatience))
            self?.unsavedRememberedAnswers.endRetry(id: id)
        }
    }

    func dismissUnsavedRememberedAnswer(id: UUID) {
        unsavedRememberedAnswers.take(id: id)
    }

    func appendLog(level: String, message: String, namesHistory: Bool = false) {
        let entry = LogEntry(timestamp: Date(), level: level, message: message, namesHistory: namesHistory)
        logs.append(entry)
        if logs.count > 1000 { logs.removeFirst(logs.count - 1000) }
    }

    func recomputeAggregates() async {
        let conns = self.connections
        let usages = self.processUsages
        // Helper process usage is the better number when it exists: it is the
        // process total, not the sum of the connections we happen to be
        // holding. But it is not always there, and summing nothing produced a
        // Top Processes list reading 0 B for every row while Top Domains right
        // below it showed gigabytes from the same connections (#66). So both
        // are tracked and the connection sum is used only as the fallback.
        struct ProcAggregate {
            var usageIn: Int64 = 0
            var usageOut: Int64 = 0
            var connectionIn: Int64 = 0
            var connectionOut: Int64 = 0
            var hasUsage = false
            var name = ""
            var icon: NSImage?
        }
        // A web page counts for the app that loads it, together with what that
        // app connects to itself (#881).
        var bundleIDs: [String: String?] = [:]
        func identity(_ c: Connection) -> (key: String, name: String, icon: () -> NSImage?) {
            if let app = c.webContentApp, let name = c.webContentAppName {
                let bundleID = bundleIDs[app] ?? Bundle(path: app)?.bundleIdentifier
                bundleIDs[app] = .some(bundleID)
                return (bundleID ?? app, name, { AppIcon.resolve(bundleId: bundleID, path: app, name: name) })
            }
            let key = c.processBundleId ?? c.processPath
            let name = WebContentProcess.matches(processName: c.processName, path: c.processPath)
                ? WebContentProcess.title : c.processName
            return (key, name, { AppIcon.resolve(bundleId: c.processBundleId, path: c.processPath, name: c.processName) })
        }
        var byProc: [String: ProcAggregate] = [:]
        let monitorRows = MenubarActivityPicks.monitorRows(for: conns) { identity($0).key }
        var byDom: [String: (Int64, Int64)] = [:]
        var byCountry: [String: (String, Int64, Int64)] = [:]
        for c in conns {
            let who = identity(c)
            let pkey = who.key
            var entry = byProc[pkey] ?? ProcAggregate()
            entry.connectionIn += c.bytesIn
            entry.connectionOut += c.bytesOut
            if entry.name.isEmpty { entry.name = who.name }
            if entry.icon == nil {
                entry.icon = who.icon()
            }
            byProc[pkey] = entry
            let dom = c.remoteHost.isEmpty ? c.remoteIP : c.remoteHost
            let cd = byDom[dom] ?? (0, 0)
            byDom[dom] = (cd.0 + c.bytesIn, cd.1 + c.bytesOut)
            if let cc = c.countryCode, !cc.isEmpty {
                let cur = byCountry[cc] ?? (c.country ?? cc, 0, 0)
                byCountry[cc] = (cur.0, cur.1 + c.bytesIn, cur.2 + c.bytesOut)
            }
        }
        for usage in usages {
            let connection = usage.pid.flatMap { pid in
                conns.first { $0.pid == pid }
            } ?? conns.first {
                // Every app's web process has the same name, so only a pid
                // says whose traffic this is.
                $0.processName == usage.processName && (usage.pid == nil || $0.webContentApp == nil)
            }
            guard let connection else { continue }
            let who = identity(connection)
            let pkey = who.key
            var entry = byProc[pkey] ?? ProcAggregate()
            entry.usageIn += usage.bytesIn
            entry.usageOut += usage.bytesOut
            entry.hasUsage = true
            if entry.name.isEmpty { entry.name = who.name }
            if entry.icon == nil {
                entry.icon = who.icon()
            }
            byProc[pkey] = entry
        }
        topProcesses = byProc.map { (k, v) in
            // The key is a bundle id when we have one, and a bundle id is not a
            // name: `lastPathComponent` left rows reading "com.google.Chrome".
            let displayName = v.name.isEmpty ? (k as NSString).lastPathComponent : v.name
            return ProcessStats(id: k,
                                name: displayName,
                                bytesIn: v.hasUsage ? v.usageIn : v.connectionIn,
                                bytesOut: v.hasUsage ? v.usageOut : v.connectionOut,
                                icon: v.icon,
                                monitorRow: monitorRows[k])
        }.sorted { $0.total > $1.total }.prefix(20).map { $0 }
        topDomains = byDom.map { (k, v) in
            DomainStats(id: k, domain: k, bytesIn: v.0, bytesOut: v.1)
        }.sorted { $0.total > $1.total }.prefix(20).map { $0 }
        topCountries = byCountry.map { (cc, v) in
            CountryStats(id: cc, country: v.0, countryCode: cc, bytesIn: v.1, bytesOut: v.2)
        }.sorted { $0.total > $1.total }.prefix(20).map { $0 }
    }

}
