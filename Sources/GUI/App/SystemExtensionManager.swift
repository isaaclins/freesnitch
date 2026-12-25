import Foundation
import AppKit
import SystemExtensions
import NetworkExtension
import os.log

/// Drives the per-process firewall: activates the embedded Network System
/// Extension, enables the content filter via NEFilterManager, and opens the XPC
/// channel so the extension can prompt the user (reusing the connection-alert
/// UI). Mirrors Apple's "SimpleFirewall" sample.
@MainActor
final class SystemExtensionManager: NSObject, ObservableObject {
    enum Status: Equatable {
        case idle
        case activating
        case needsApproval
        case active
        case unsupported
        case failed(String)
    }

    /// What macOS actually reported about removing the extension.
    ///
    /// Deactivation is a deliberate, user-initiated uninstall, never a repair
    /// (see #24). Accepting the request is not success, so there is no state
    /// for "we asked": the value only moves past `.deactivating` when the
    /// system answers.
    ///
    /// `.pendingReboot` is macOS's "terminated waiting to uninstall on
    /// reboot": the extension process has stopped and, with the filter
    /// configuration already removed, nothing filters any more. Only the
    /// record stays until the next restart. That is a finished uninstall for
    /// the user, not a step they still have to take (#391).
    enum UninstallState: Equatable {
        case idle
        case deactivating
        case notInstalled
        case pendingReboot
        case removed
        case failed(String)

        /// The extension no longer runs and no filter is left: the uninstall
        /// may go on to remove the helper and the app.
        var extensionIsGone: Bool {
            switch self {
            case .notInstalled, .pendingReboot, .removed: return true
            case .idle, .deactivating, .failed: return false
            }
        }
    }

    /// How long the uninstall waits for macOS to answer the deactivation
    /// before macOS asks the person anything. Without a bound a
    /// request macOS never answers left the uninstall waiting for good.
    static let deactivationAnswerTimeout: TimeInterval = 120
    /// Once macOS asks the person to allow the removal, they get this long.
    static let approvalTimeout: TimeInterval = 600
    static let noAnswer = String(localized: "macOS did not answer in time.")
    static let filterSettingsKept = String(localized: "macOS did not let FreeFirewall remove its network filter settings.")

    @Published var status: Status = .idle
    @Published var uninstallState: UninstallState = .idle
    /// macOS wants the person to allow removing the extension before it
    /// answers, so the uninstall can say where.
    @Published private(set) var uninstallNeedsApproval = false
    @Published var snapshotStatus = SharedRuleBridge.SnapshotStatus.unavailable(
        String(localized: "Network extension IPC is not connected.")
    )

    private weak var state: AppState?
    private let extensionIdentifier = AppConstants.bundleIdNetExt
    private let log = OSLog(subsystem: AppConstants.bundleIdGUI, category: "sysext")
    private var bridge: AppCommunicationBridge?
    /// The system extension request an answer from macOS must belong to. An
    /// answer to an older one, like a launch activation approved after the
    /// uninstall sent its deactivation, is ignored (#395).
    private var requests = SystemExtensionRequests()
    /// Tells a timeout from an earlier attempt apart from the current one.
    private var deactivationAttempt = 0
    private var filterConfigurationActive = false
    /// The boot-policy save cycle's decisions: queue, bounded retries of a
    /// failed save (#213), the enable request and cancellations (#310).
    private var persistenceCycle = SharedRuleBridge.BootPolicySaveCycle()
    /// True once the current rules being too big for the boot policy has been
    /// written to the logs. Kept here, not in the banner state, and not keyed
    /// on the reason text (it carries the rule count): every rule edit over
    /// the limit fails to encode again, and it is logged once per change of
    /// state, not once per edit (#342).
    private var unsavableLogged = false
    /// Ends the boot-policy save cycle's turn on `filterPreferences`.
    private var persistenceCycleDone: (() -> Void)?
    /// Every load-then-save on the shared NEFilterManager (boot-policy saves,
    /// turning the filter off, removing it, restarting it) waits here for the
    /// one before it, so the last thing asked for is what gets saved (#309).
    /// Closed in demo mode: the demo never touches the real filter (#388).
    private let filterPreferences: FilterPreferencesLine
    /// `FREESNITCH_DEMO=1`: sample data only. Nothing here reads or saves the
    /// content filter configuration or submits a system extension request, so
    /// a demo on a Mac where FreeFirewall is installed leaves it alone (#388).
    private let demo: Bool
    private var persistenceWorkItem: DispatchWorkItem?
    /// Whether the filter is turned off (by the app, or in System Settings) or
    /// has no configuration, as last seen. A failed boot-policy save then has no
    /// restart to affect: it is logged, but the could-not-save banner stays
    /// down, and turning the filter on saves the current rules again (#321).
    private var filterOff = FilterOffState()
    /// Bumped whenever the filter is turned off or removed, so an enabling
    /// save that was already running can tell it was overtaken and must not
    /// report the firewall as active (#318).
    private var filterTurnOffs = 0
    /// The pending turn-on follows the filter being turned on in System
    /// Settings, so it must not turn it on against a later turn-off there.
    private var turnOnFromSettings = false
    /// The status shows a turn-on that was given up because the helper had
    /// no rules. Turning the filter off in System Settings afterwards means
    /// not filtering, not that failure (#382).
    private var abandonedTurnOnShown = false
    /// The status shows a turn-on that failed while the extension was
    /// running (the filter configuration couldn't be loaded or saved, or the
    /// helper gave no rules), whoever asked for it. Turning the filter on in
    /// System Settings then runs the turn-on again; a failed activation of
    /// the extension itself still doesn't (#383, #390).
    private var turnOnFailureShown = false
    /// Bounded, spaced automatic recovery from an extension that is holding a
    /// policy it will not let the helper replace (#70).
    private var snapshotRecovery = FilterRestartRecovery()
    private var filterRestartInFlight = false
    /// Bounded, spaced attempts to register with the extension again after
    /// the link dropped, for example when a filter restart replaced the
    /// extension process (#212).
    private var ipcReconnect = ExtensionReconnect()
    /// Bumped by every registration and every reset, so a late answer or a
    /// scheduled attempt from before it is ignored.
    private var ipcRegistration = 0
    /// "Extension IPC unavailable." was logged for the current outage, so the
    /// spaced retries do not repeat it.
    private var ipcUnavailableLogged = false

    init(state: AppState, demo: Bool = DemoMode.isOn) {
        self.state = state
        self.demo = demo
        self.filterPreferences = FilterPreferencesLine(closed: demo)
        super.init()
        state.filterSnapshotStatusHandler = { [weak self] snapshotStatus in
            self?.recordSnapshotStatus(snapshotStatus, delivered: true)
        }
        state.filterSnapshotPersistenceHandler = { [weak self] snapshot in
            self?.requestPersistedSnapshot(snapshot)
        }
        // The demo shows sample data: what System Settings does to the real
        // filter is none of its business, and reacting to it could save the
        // demo's rules into the real filter (#388).
        guard !demo else { return }
        // The filter can be turned on or off in System Settings too. Without
        // this, a failure before the next save cycle's load (an encode over
        // the size limit, or a failed load) would go by a stale answer (#321).
        NotificationCenter.default.addObserver(forName: .NEFilterConfigurationDidChange,
                                               object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor [weak self] in self?.refreshFilterOffState() }
        }
        // The link to the extension drops when its filter is restarted or
        // macOS replaces its process. Register again, or rule changes and
        // alerts stop until the app is relaunched (#212).
        IPCConnection.shared.onAppConnectionLost = { [weak self] in
            Task { @MainActor [weak self] in self?.extensionLinkLost() }
        }
        // The filter may have been left off. Read it once at launch, so a
        // failure before the first save cycle's load (an encode over the size
        // limit, or a failed load) follows the same rule as later ones (#348).
        if hasEmbeddedExtension { refreshFilterOffState() }
    }

    private func apply(_ change: FilterOffState.Change) {
        switch change {
        case .none:
            break
        case .clearBanner:
            // Nothing restarts with these rules while it is off.
            state?.clearFilterPersistenceFailure()
            // Also at launch, when the filter was turned off while the app
            // was not running (#181).
            state?.setExtensionFiltering(false)
            // Turned off or removed in System Settings: nothing filters, so
            // stop saying the firewall is active (#361). Only a firewall shown
            // as on changes; approval or a turn-on in progress keep their state.
            // A turn-on shown as failed for lack of rules counts too (#382).
            if (filterConfigurationActive || abandonedTurnOnShown) && !persistenceCycle.enableRequested {
                showNotFiltering()
            }
        case .saveCurrentRules:
            // Turned on outside the app: turn it on as activation at launch
            // does, so the current rules are saved again and the firewall
            // shows as active once that save went through (#361). After a
            // turn-on that failed with the extension running, it runs the
            // turn-on again (#390). A build without the extension only saves
            // the rules, as before, and so does any other state: an
            // activation waiting for approval or running turns the filter on
            // and reports the state itself, and after a failed activation the
            // status stays failed until the extension really connects (#383).
            if hasEmbeddedExtension && settingsTurnOnMayRun {
                enableFilter(fromSettings: true)
            } else {
                state?.syncSharedRules()
            }
        }
    }

    /// Shown as not filtering, or an earlier turn-on failed with the
    /// extension running (from System Settings or after activation): turning
    /// it on there runs the turn-on, so a failed one can be tried again
    /// (#390). A failed activation is not, it stays failed until the
    /// extension connects (#383).
    private var settingsTurnOnMayRun: Bool {
        switch status {
        case .idle: return true
        case .failed: return turnOnFromSettings || turnOnFailureShown
        default: return false
        }
    }

    /// Reads whether the filter is on, in its turn on the preferences line,
    /// so `filterOff` follows changes made outside the app. It only reads.
    private func refreshFilterOffState() {
        filterPreferences.run { [weak self] done in
            NEFilterManager.shared().loadFromPreferences { error in
                DispatchQueue.main.async {
                    guard let self else { done(); return }
                    let mgr = NEFilterManager.shared()
                    guard error == nil, !self.persistenceCycle.enableRequested else { done(); return }
                    let change = self.filterOff.observed(configured: mgr.providerConfiguration != nil,
                                                         enabled: mgr.isEnabled, fromOutside: true)
                    done()
                    self.apply(change)
                }
            }
        }
    }

    /// False in demo mode, so the demo treats this build like the monitor-only
    /// one and never submits a system extension request (#388).
    /// Only a bundle known to embed the extension turns the filter on. One
    /// whose extension folder can't be read never does (fail open), but it
    /// isn't taken for the monitor-only build either: activation says why
    /// the filter stays off, and an uninstall still asks macOS to remove the
    /// extension (#602).
    private var hasEmbeddedExtension: Bool {
        embeddedExtension == .present
    }

    /// The one place the bundle is read; demo mode reads as monitor-only.
    private var embeddedExtension: EmbeddedExtensionPresence {
        guard !demo else { return .absent }
        return InstallLocation.embeddedExtension(Bundle.main.bundleURL)
    }

    /// Activate the extension (no-op if this build doesn't embed one).
    func activate() {
        switch embeddedExtension {
        case .present:
            break
        case .absent:
            state?.setExtensionFiltering(false)
            status = .unsupported
            return
        case .unreadable(let error):
            fail(String(localized: "FreeFirewall couldn't check its own app for the network extension, so the network filter stays off: \(error). Reinstall FreeFirewall from the disk image, then open it again."),
                 logged: "FreeFirewall couldn't check its own app for the network extension, so the network filter stays off: \(error). Reinstall FreeFirewall from the disk image, then open it again.")
            return
        }
        status = .activating
        // A failure from here on is the activation's, not a System Settings
        // turn-on's (#383).
        turnOnFromSettings = false
        submit(.activationRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main), kind: .activation)
    }

    func deactivate() {
        disableFilter()
        // Unreadable may still be a firewall build: ask macOS anyway (#602).
        guard embeddedExtension != .absent else { return }
        submit(.deactivationRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main), kind: .deactivation)
    }

    /// Sends a system extension request. From here on only its answers count.
    ///
    /// Each request gets its own delegate, so every answer arrives with the
    /// request it belongs to whatever object macOS hands back. The request
    /// holds its delegate weakly: the tracker keeps the current one alive, and
    /// a replaced one is released or its answers are ignored.
    private func submit(_ request: OSSystemExtensionRequest, kind: SystemExtensionRequests.Kind) {
        let answers = SystemExtensionRequestAnswers(manager: self)
        requests.submitted(answers, kind: kind)
        request.delegate = answers
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    /// Replaces any running limit on the deactivation answer with a new one.
    private func startDeactivationTimeout(after seconds: TimeInterval) {
        deactivationAttempt &+= 1
        let attempt = deactivationAttempt
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { [weak self] in
            guard let self, self.deactivationAttempt == attempt, self.uninstallState == .deactivating else { return }
            self.uninstallState = .failed(Self.noAnswer)
        }
    }

    /// Entry point for the uninstall flow in Settings. Under SIP the app is the
    /// only component macOS allows to deactivate this extension, so this is the
    /// real removal path, not a convenience wrapper.
    ///
    /// It touches the extension and the content filter only. Unregistering the
    /// privileged helper is a later step of the same flow, and that flow is the
    /// only place FreeFirewall is allowed to do it: unregistering the service
    /// outside an uninstall the user confirmed is the failure #24 was filed for.
    func deactivateForUninstall() {
        // The demo's uninstall screen walks through the steps on sample data:
        // the real extension and filter configuration stay as they are (#389).
        guard !demo else {
            uninstallState = .removed
            return
        }
        uninstallState = .deactivating
        uninstallNeedsApproval = false
        // The deactivation only goes out once the filter settings are removed.
        // Until then the launch activation would still be the request answers
        // count for, and an approval landing in that window turned the filter
        // on again in the middle of the uninstall. From here no answer to it
        // counts (#684). One still waiting means nothing filters yet, so the
        // status says so instead of waiting for an answer that is ignored, and
        // a failed uninstall leaves it reading "not filtering", which is true.
        if requests.withdraw() == .activation, status == .activating || status == .needsApproval {
            status = .idle
        }
        startDeactivationTimeout(after: Self.deactivationAnswerTimeout)
        // An unreadable bundle may still have staged an extension, so only a
        // build known to be monitor-only skips macOS's answer (#602).
        guard embeddedExtension != .absent else {
            // Nothing was ever staged from this bundle, so there is no OS
            // answer to wait for. Still drop the filter configuration, and
            // answer once that is done.
            removeFilterConfiguration { [weak self] removed in
                self?.uninstallState = removed ? .notInstalled : .failed(Self.filterSettingsKept)
            }
            return
        }
        // Remove the filter configuration and WAIT for it, then deactivate.
        //
        // Both halves of that sentence were wrong before. The configuration was
        // only disabled, not removed, so network preferences still held a
        // NEFilterProviderConfiguration pointing at this extension, and macOS
        // keeps an extension record alive while something still references it,
        // which is a large part of why uninstalling always ended in "waiting to
        // uninstall on reboot". And the deactivation request was submitted
        // without waiting for the asynchronous save, so the two raced.
        removeFilterConfiguration { [weak self] removed in
            guard let self else { return }
            // A filter configuration left in place keeps filtering with the
            // user's rules. Going on would remove the app that controls it.
            guard removed else {
                self.uninstallState = .failed(Self.filterSettingsKept)
                return
            }
            self.submit(.deactivationRequest(forExtensionWithIdentifier: self.extensionIdentifier, queue: .main),
                        kind: .deactivation)
        }
    }

    /// Removes the content filter configuration entirely, for uninstall.
    ///
    /// Distinct from `disableFilter`, which deliberately keeps the
    /// configuration installed so enforcement can be switched back on without
    /// re-approving anything. Removal is only correct when the user is taking
    /// FreeFirewall off the machine.
    ///
    /// The completion runs on the main queue in every path and says whether no
    /// configuration is left: removed now, or there was none. A failed read or
    /// removal is false, so the uninstall stops instead of removing the app
    /// that controls a filter that still runs (#391).
    private func removeFilterConfiguration(completion: @escaping (Bool) -> Void) {
        unsavableLogged = false
        cancelPendingPersistence()
        filterTurnOffs &+= 1
        persistenceCycle.dropEnableRequest()
        filterPreferences.run { [weak self] done in
            NEFilterManager.shared().loadFromPreferences { error in
                DispatchQueue.main.async {
                    guard let self else { done(); completion(false); return }
                    let mgr = NEFilterManager.shared()
                    if error != nil {
                        self.recordFilterDiagnostic(state: "unknown",
                                                    detail: "Could not read the content filter preferences while removing them.")
                        done()
                        completion(false)
                        return
                    }
                    guard mgr.providerConfiguration != nil else {
                        // Never installed, or already removed: nothing to do.
                        done()
                        completion(true)
                        return
                    }
                    mgr.removeFromPreferences { removeError in
                        DispatchQueue.main.async {
                            if let removeError {
                                self.recordFilterDiagnostic(state: "unknown",
                                                            detail: "The content filter configuration could not be removed: \(removeError.sentence)")
                            } else {
                                self.recordFilterDiagnostic(state: "removed",
                                                            detail: "The content filter configuration was removed.")
                                // No filter is left to save rules for, so a warning
                                // about an earlier failed save no longer applies (#311).
                                self.state?.clearFilterPersistenceFailure()
                                // A turn-on asked for meanwhile waits behind this
                                // and decides the state, not this late answer.
                                if self.filterOff.turnedOff(turnOnPending: self.persistenceCycle.enableRequested) {
                                    self.showNotFiltering()
                                }
                            }
                            done()
                            completion(removeError == nil)
                        }
                    }
                }
            }
        }
    }

    /// Asks the system whether a record for the extension still exists, so the
    /// UI can report what macOS holds rather than what we requested.
    private func checkExtensionPresence() {
        submit(.propertiesRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main), kind: .properties)
    }

    /// Opens the System Settings location where a staged system extension is
    /// approved. The query selects Network Extensions on current macOS; the
    /// parent pane remains the fallback for releases that do not understand it.
    func openNetworkExtensionsSettings() {
        let networkExtensionsURL = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension?NetworkExtensions")
        let loginItemsURL = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
        if let networkExtensionsURL, NSWorkspace.shared.open(networkExtensionsURL) { return }
        if let loginItemsURL { NSWorkspace.shared.open(loginItemsURL) }
    }

    // MARK: - Content filter configuration

    private func enableFilter(fromSettings: Bool = false) {
        turnOnFromSettings = fromSettings
        abandonedTurnOnShown = false
        turnOnFailureShown = false
        // A snapshot kept for a retry is never the policy activation saves:
        // only the helper's fresh answer below may enable the filter.
        dropScheduledSave()
        persistenceCycle.requestEnable()
        filterOff.turnedOn()
        // AppState fetches the helper-owned snapshot and invokes the
        // persistence callback only after it has updated its display cache.
        // There is no cached-rule fallback during activation.
        state?.syncSharedRules()
    }

    /// Queue the newest policy for NEFilterManager.providerConfiguration. The
    /// manager is the sole persistence owner. Saves are serialized because
    /// NEFilterManager's load/save callbacks are asynchronous, and a newer
    /// request always remains pending until the older save completes. The
    /// decisions live in `SharedRuleBridge.BootPolicySaveCycle`; this only
    /// talks to the system and carries them out.
    private func requestPersistedSnapshot(_ snapshot: SharedRuleBridge.Snapshot) {
        do {
            persistenceCycle.enqueue(try SharedRuleBridge.encodeBootSnapshot(snapshot))
            unsavableLogged = false
            schedulePersistence(immediate: persistenceCycle.enableRequested)
        } catch {
            // This policy cannot be kept for the next start (for example it is
            // over the boot policy's rule limit), but the extension enforces it
            // live all the same (#320). The cycle drops an older snapshot kept
            // for a retry and a save in flight, and removes the saved policy
            // instead of leaving an older one behind: the next start then fails
            // open until this app sends the live rules. Turning the filter on
            // goes ahead with the live policy.
            dropScheduledSave()
            persistenceCycle.queueRemoval()
            let reason = Self.unsavableReason(SharedRuleBridge.BootSnapshotProblem(error, ruleCount: snapshot.rules.count),
                                              error: error)
            // Without the per-process filter there is nothing to keep for a
            // restart: no banner and no log (it would only flash, #342). The
            // removal still runs, so an installed but disabled filter never
            // starts with older rules.
            if filterConfigurationActive || persistenceCycle.enableRequested {
                // Each rule edit over the limit lands here again: the banner
                // follows every edit, the logs only the change of state.
                let firstTime = !unsavableLogged
                unsavableLogged = true
                recordPersistenceFailure("encode", error: error, unsavable: reason, writeLog: firstTime)
            }
            schedulePersistence(immediate: persistenceCycle.enableRequested)
        }
    }

    private func schedulePersistence(immediate: Bool, after retryDelay: TimeInterval? = nil) {
        persistenceWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            Task { @MainActor [weak self] in
                self?.flushPersistence()
            }
        }
        persistenceWorkItem = work
        let delay = retryDelay ?? (immediate ? 0 : 0.2)
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func flushPersistence() {
        // Activation waits for a successful helper getter before it can save
        // or enable the filter: the cycle starts only with a snapshot queued.
        guard persistenceCycle.begin() != nil else { return }
        // Waits for a turn-off, removal or restart that was asked for earlier
        // to finish saving, and makes one asked for later wait for this cycle.
        filterPreferences.run { [weak self] done in
            guard let self else { done(); return }
            self.persistenceCycleDone = done
            self.runPersistenceCycle()
        }
    }

    private func runPersistenceCycle() {
        let load = persistenceCycle.currentLoad
        let turnOffsAtLoad = filterTurnOffs
        let mgr = NEFilterManager.shared()
        mgr.loadFromPreferences { [weak self] loadError in
            DispatchQueue.main.async {
                guard let self else { return }
                // Before the cycle may drop it: a removal of the saved policy
                // that fails while the filter isn't in use shows no banner (#349).
                let removalQueued = self.persistenceCycle.queue.peekNewest == SharedRuleBridge.bootSnapshotRemoval
                // Turned on in System Settings and turned off or removed there
                // again before this load: what is set there wins, so this
                // cycle neither turns it back on nor recreates it (#361).
                if loadError == nil && self.persistenceCycle.enableRequested
                    && !FilterOffState.turnOnStands(fromSettings: self.turnOnFromSettings,
                                                    configured: mgr.providerConfiguration != nil,
                                                    enabled: mgr.isEnabled) {
                    self.persistenceCycle.dropEnableRequest()
                }
                let decision = self.persistenceCycle.afterLoad(
                    load, loadFailed: loadError != nil,
                    configurationExists: mgr.providerConfiguration != nil,
                    hasSavedPolicy: mgr.providerConfiguration?.vendorConfiguration?[SharedRuleBridge.bootSnapshotVendorConfigurationKey] != nil)
                let save: SharedRuleBridge.BootPolicySaveCycle.Save
                switch decision {
                case .save(let decided):
                    save = decided
                case .loadFailed(let failActivation, let next):
                    self.endPersistenceTurn()
                    if let loadError {
                        if removalQueued && self.state?.filterPersistenceUnsavable == nil {
                            // A removal while the filter isn't in use: no banner
                            // was shown for it, so none for this (#349).
                            PSLog.info(self.log, "Loading the filter configuration to remove the saved boot policy failed: \(loadError.sentence)")
                        } else {
                            // While the newest rules are over the limit, the pending
                            // save is the removal: keep the over-limit banner (#340).
                            self.recordPersistenceFailure("load", error: loadError,
                                                          unsavable: self.unsavableLogged ? self.state?.filterPersistenceUnsavable : nil)
                        }
                        if failActivation {
                            self.failTurnOn(String(localized: "filter load: \(loadError.localizedDescription)"),
                                            logged: "filter load: \(error: loadError)")
                        }
                    }
                    self.carryOut(next, removal: removalQueued)
                    return
                case .cancelledLoadFailed(let next):
                    // The filter was turned on, off or removed meanwhile; this
                    // load no longer matters and must not raise a warning or
                    // fail an activation that has not run yet.
                    self.endPersistenceTurn()
                    PSLog.info(self.log, "A cancelled boot policy load failed: \(loadError?.sentence ?? "")")
                    self.carryOut(next, removal: removalQueued)
                    return
                case .stop(.noConfiguration):
                    self.endPersistenceTurn()
                    // Nothing to save rules for, so an earlier save-failure
                    // warning no longer applies (#311).
                    self.state?.clearFilterPersistenceFailure()
                    self.filterOff.turnedOff(turnOnPending: false)
                    // Removed outside the app before the change notice came:
                    // nothing filters any more (#361).
                    if self.filterConfigurationActive && !self.persistenceCycle.enableRequested { self.showNotFiltering() }
                    return
                case .stop(.cancelledDuringLoad):
                    self.endPersistenceTurn()
                    self.noticeFilterOff(mgr)
                    return
                case .stop:
                    self.endPersistenceTurn()
                    return
                case .nothingToRemove(let next):
                    self.endPersistenceTurn()
                    self.noticeFilterOff(mgr)
                    self.carryOut(next, removal: true)
                    return
                }
                if !save.enable {
                    self.noticeFilterOff(mgr)
                }

                let shouldEnable = save.enable
                let removesBootSnapshot = save.removesSavedPolicy
                // What the preferences hold, put back on the shared manager if
                // turning the filter on fails (#345). Every later operation
                // reloads first, so this is defensive: no path that ever skips
                // the reload can save the failed attempt's enable.
                let loadedEnabled = mgr.isEnabled
                // A copy: the configuration below is changed in place.
                let loadedConfiguration = mgr.providerConfiguration?.copy() as? NEFilterProviderConfiguration
                let loadedDescription = mgr.localizedDescription
                let configuration = mgr.providerConfiguration ?? NEFilterProviderConfiguration()
                configuration.filterSockets = true
                configuration.filterPackets = false
                if let snapshotData = save.pending?.data {
                    var vendorConfiguration = configuration.vendorConfiguration ?? [:]
                    if removesBootSnapshot {
                        vendorConfiguration.removeValue(forKey: SharedRuleBridge.bootSnapshotVendorConfigurationKey)
                    } else {
                        vendorConfiguration[SharedRuleBridge.bootSnapshotVendorConfigurationKey] = snapshotData
                    }
                    configuration.vendorConfiguration = vendorConfiguration
                }
                mgr.providerConfiguration = configuration
                // Every save sets the name System Settings shows for the
                // filter, so a filter saved as FreeSnitch before the rename
                // (#812) is called FreeFirewall after the next save, not only
                // after it is turned off and on again.
                mgr.localizedDescription = "FreeFirewall"
                if shouldEnable {
                    mgr.isEnabled = true
                }
                mgr.saveToPreferences { saveError in
                    DispatchQueue.main.async {
                        if saveError != nil {
                            mgr.localizedDescription = loadedDescription
                        }
                        if saveError != nil && shouldEnable {
                            // Before the next preferences operation may start.
                            mgr.isEnabled = loadedEnabled
                            mgr.providerConfiguration = loadedConfiguration
                        }
                        // Turned on or off in System Settings after the load:
                        // the system refused to write back what was loaded (#368).
                        let changedOutside = Self.changedOutside(saveError)
                        let result = self.persistenceCycle.afterSave(save, saveFailed: saveError != nil,
                                                                     changedOutside: changedOutside)
                        self.endPersistenceTurn()
                        // Turned off or removed while this enabling save
                        // was running: the turn-off is saved after it, so
                        // this save must not report the firewall as on (#318).
                        let completion = FilterSaveCompletion.decide(enabling: shouldEnable,
                                                                     turnOffsAtLoad: turnOffsAtLoad,
                                                                     turnOffsNow: self.filterTurnOffs,
                                                                     enableRequestedNow: self.persistenceCycle.enableRequested,
                                                                     saveFailed: saveError != nil)
                        if completion == .stayedOff {
                            self.filterConfigurationActive = false
                            self.state?.setExtensionFiltering(false)
                            self.status = .idle
                            self.state?.appendLog(level: "info",
                                                  message: String(localized: "The filter was turned off while it was being turned on; it stays off."))
                        }
                        if let saveError {
                            if changedOutside && result.runAgainNow {
                                // Saved again below onto what the user set.
                                PSLog.info(self.log, "The filter settings changed outside FreeFirewall during a boot policy save; saving the rules again onto them: \(saveError.sentence)")
                            } else if removesBootSnapshot && self.state?.filterPersistenceUnsavable == nil {
                                // A removal while the filter isn't in use: no
                                // banner was shown for it, so none for this.
                                PSLog.info(self.log, "Removing the saved boot policy failed: \(saveError.sentence)")
                            } else if result.reportFailure {
                                // A failed removal is still about rules that
                                // can't be kept: keep that reason and banner.
                                self.recordPersistenceFailure("save", error: saveError,
                                                              unsavable: removesBootSnapshot ? self.state?.filterPersistenceUnsavable : nil)
                            } else {
                                // The filter was turned on, off or removed
                                // meanwhile; this save no longer matters and
                                // must not bring the warning back.
                                PSLog.info(self.log, "A cancelled boot policy save failed: \(saveError.sentence)")
                            }
                            if result.failActivation && completion == .failed {
                                self.failTurnOn(String(localized: "filter save: \(saveError.localizedDescription)"),
                                                logged: "filter save: \(error: saveError)")
                            }
                        } else {
                            if result.removedSavedPolicy {
                                // The live rules could not be kept for the next
                                // start; the warning stays until a policy that
                                // can be kept is saved.
                                let reason = self.state?.filterPersistenceUnsavable ?? "The current rules could not be saved for the next start."
                                if save.hadSavedPolicy {
                                    self.state?.appendLog(level: "info", message: String(localized: "Removed the saved rules for the next start. \(self.state?.filterPersistenceUnsavable ?? String(localized: "The current rules could not be saved for the next start.")) After a restart the per-process filter lets every connection through until FreeFirewall sends the current rules."))
                                    // The reason can hold an error's text (#617).
                                    PSLog.info(self.log, "Removed the saved rules for the next start. \(reason) After a restart the per-process filter lets every connection through until FreeFirewall sends the current rules.")
                                }
                                if completion == .active || self.filterConfigurationActive {
                                    self.recordFilterDiagnostic(state: "degraded", detail: "The content filter is enabled, but no valid boot policy could be persisted. Future starts will fail open.")
                                }
                            } else if result.savedPolicy {
                                if result.clearWarning {
                                    self.state?.clearFilterPersistenceFailure()
                                }
                                if completion == .active || self.filterConfigurationActive {
                                    self.recordFilterDiagnostic(state: "installed-enabled", detail: "The content filter configuration is installed and enabled.")
                                }
                            }
                            if completion == .active {
                                self.filterConfigurationActive = true
                                self.filterOff.turnedOn()
                                self.status = .active
                                // Deliberately does NOT touch `helperConnected`: the
                                // content filter and privileged helper are separate.
                                self.state?.appendLog(level: "info", message: String(localized: "Per-process firewall active."))
                                self.ipcReconnect.reset()
                                self.registerIPC()
                            }
                        }
                        // A failed save kept for a retry: schedule it, or say
                        // once that the retries are used up.
                        self.carryOut(result.next, removal: removesBootSnapshot)
                        // Newer work, or an enable request, arrived during
                        // this cycle: start another one now.
                        if result.runAgainNow {
                            self.schedulePersistence(immediate: true)
                        }
                    }
                }
            }
        }
    }

    /// The system refused a save because the filter preferences changed after
    /// they were loaded, for example the filter was turned on or off in System
    /// Settings (#368).
    static func changedOutside(_ error: Error?) -> Bool {
        error.map { ($0 as NSError).domain == NEFilterErrorDomain && ($0 as NSError).code == NEFilterManagerError.configurationStale.rawValue } ?? false
    }

    /// The save cycle's turn on `filterPreferences` is over: the next
    /// preferences operation may run.
    private func endPersistenceTurn() {
        let done = persistenceCycleDone
        persistenceCycleDone = nil
        done?()
    }

    /// Cancels the timer of a queued save or retry; the cycle decides what
    /// stays queued.
    private func dropScheduledSave() {
        persistenceWorkItem?.cancel()
        persistenceWorkItem = nil
    }

    /// Drops a queued or scheduled boot-policy save. Used when the filter is
    /// turned off or removed, so a late retry can neither enable nor recreate
    /// it. Also invalidates a save already in flight: if it fails, it can no
    /// longer be put back and retried.
    private func cancelPendingPersistence() {
        dropScheduledSave()
        persistenceCycle.cancel()
    }

    /// A save cycle that is not turning the filter on found it configured:
    /// turned off here or in System Settings, the saved rules only matter once
    /// it is turned on, and that saves the current ones again (#321).
    private func noticeFilterOff(_ mgr: NEFilterManager) {
        self.apply(self.filterOff.observed(configured: true, enabled: mgr.isEnabled,
                                           fromOutside: false))
    }

    /// `removal` says the save that failed removes the saved boot policy
    /// because the rules are over its limit; Send Rules Again can't fix that.
    private func carryOut(_ next: SharedRuleBridge.BootPolicySaveCycle.Next, removal: Bool) {
        switch next {
        case .none:
            break
        case .now:
            schedulePersistence(immediate: true)
        case .retry(let delay):
            PSLog.info(log, "Retrying the boot policy save in \(public: String(format: "%.0f", delay)) s (attempt \(public: persistenceCycle.retry.attempts))")
            schedulePersistence(immediate: false, after: delay)
        case .retriesUsedUp:
            let retries = persistenceCycle.retry.delays.count
            if removal && state?.filterPersistenceUnsavable == nil {
                // The filter isn't in use, so no banner was shown for this
                // removal: keep it out of the activity log (#349).
                PSLog.info(log, "The older saved rules could not be removed after \(public: retries) retries. FreeFirewall tries again with the next rule change or when the app restarts.")
                return
            }
            let message: PSLogMessage = removal
                ? "The older saved rules could still not be removed after \(public: retries) retries. FreeFirewall tries again with the next rule change or when the app restarts."
                : "The current rules are still not saved for the next start after \(public: retries) retries. FreeFirewall saves them again with the next rule change, with Send Rules Again, or when the app restarts."
            state?.appendLog(level: "error", message: removal
                ? String(localized: "The older saved rules could still not be removed after \(retries) retries. FreeFirewall tries again with the next rule change or when the app restarts.")
                : String(localized: "The current rules are still not saved for the next start after \(retries) retries. FreeFirewall saves them again with the next rule change, with Send Rules Again, or when the app restarts."))
            PSLog.error(log, message)
        }
    }

    /// What the banner says about rules that could not be kept for the next
    /// start. Only a size or count problem is solved by removing rules; for
    /// anything else it says what happened instead (#341).
    static func unsavableReason(_ problem: SharedRuleBridge.BootSnapshotProblem, error: Error) -> String {
        switch problem {
        case .tooManyRules(let count, let maximum):
            return String(localized: "There are \(count) rules and at most \(maximum) can be kept for the next start. Remove some rules to keep them across restarts.")
        case .tooLarge(_, let maximumBytes):
            return String(localized: "The rules take up more than the \(maximumBytes / 1024) KB that can be kept for the next start. Remove some rules or shorten long notes to keep them across restarts.")
        case .datedInFuture:
            return String(localized: "They are dated later than the Mac's clock, which happens when the clock is set back. This fixes itself the next time the rules are saved, for example with the next rule change.")
        case .other:
            return String(localized: "They could not be saved for the next start: \(error.sentence)")
        }
    }

    /// `unsavable` says why the current rules can't be kept for the next
    /// start; a retry or Send Rules Again cannot fix that (#320).
    private func recordPersistenceFailure(_ operation: String, error: Error, unsavable: String? = nil,
                                          writeLog: Bool = true) {
        let detail = "Persisted boot policy \(operation) failed: \(error.sentence) Live filtering remains unchanged. "
            + (unsavable == nil
                ? "If the filter restarts before a save succeeds, it normally skips saved rules older than the ones it last enforced and allows everything until this app sends the current ones."
                : "FreeFirewall removes the saved policy, so after a restart the filter allows everything until this app sends the current rules.")
        if !filterOff.saveFailureShowsBanner {
            // Nothing restarts with these rules while the filter is off, so
            // the banner's warning does not apply; keep it in the log only.
            if writeLog {
                state?.appendLog(level: "error", message: String(localized: "Persisted boot policy \(operation) failed while the filter is off: \(error.sentence) Turning the filter on saves the current rules again."))
                PSLog.error(log, "Persisted boot policy \(public: operation) failed while the filter is off: \(error.sentence) Turning the filter on saves the current rules again.")
            }
            return
        }
        recordFilterDiagnostic(state: "degraded", detail: detail)
        // The diagnostic and the system log keep the English; Recent activity
        // shows it in the app's language.
        let shown = unsavable == nil
            ? String(localized: "Persisted boot policy \(operation) failed: \(error.sentence) Live filtering remains unchanged. If the filter restarts before a save succeeds, it normally skips saved rules older than the ones it last enforced and allows everything until this app sends the current ones.")
            : String(localized: "Persisted boot policy \(operation) failed: \(error.sentence) Live filtering remains unchanged. FreeFirewall removes the saved policy, so after a restart the filter allows everything until this app sends the current rules.")
        state?.recordFilterPersistenceFailure(shown, unsavable: unsavable, writeLog: writeLog)
        if writeLog {
            let consequence = unsavable == nil
                ? "If the filter restarts before a save succeeds, it normally skips saved rules older than the ones it last enforced and allows everything until this app sends the current ones."
                : "FreeFirewall removes the saved policy, so after a restart the filter allows everything until this app sends the current rules."
            PSLog.error(log, "Persisted boot policy \(public: operation) failed: \(error.sentence) Live filtering remains unchanged. \(public: consequence)")
        }
    }

    private func disableFilter() {
        // Turned back on while still over the limit is a new state: log it.
        unsavableLogged = false
        cancelPendingPersistence()
        // Turning the filter on and then off before the helper answered must
        // not let that answer turn it back on.
        persistenceCycle.dropEnableRequest()
        filterTurnOffs &+= 1
        // A save cycle already loading or saving finishes first; this load
        // then sees what it wrote and the off is saved last (#309).
        filterPreferences.run { [weak self] done in
            NEFilterManager.shared().loadFromPreferences { error in
                DispatchQueue.main.async {
                    guard let self else { done(); return }
                    let mgr = NEFilterManager.shared()
                    guard error == nil else {
                        self.recordFilterDiagnostic(state: "unknown", detail: "Could not read the content filter preferences while disabling them.")
                        done()
                        return
                    }
                    mgr.isEnabled = false
                    mgr.saveToPreferences { saveError in
                        DispatchQueue.main.async {
                            if let saveError {
                                self.recordFilterDiagnostic(state: "unknown", detail: "The content filter could not be disabled: \(saveError.sentence)")
                            } else {
                                self.recordFilterDiagnostic(state: "installed-disabled", detail: "The content filter configuration is installed but disabled.")
                                // With the filter off there is nothing to restart with
                                // these rules; turning it on saves the current ones again.
                                self.state?.clearFilterPersistenceFailure()
                                // A turn-on asked for meanwhile waits behind this
                                // and decides the state, not this late answer.
                                if self.filterOff.turnedOff(turnOnPending: self.persistenceCycle.enableRequested) {
                                    self.showNotFiltering()
                                }
                            }
                            done()
                        }
                    }
                }
            }
        }
    }

    /// The filter configuration was turned off or removed, so nothing is
    /// filtering any more. Uninstalling usually gets "finishes after a
    /// restart" from macOS rather than a completed deactivation, and the
    /// menu bar and banner must not keep saying the firewall is active until
    /// then (#335). A build without the extension stays "unsupported".
    private func showNotFiltering() {
        filterConfigurationActive = false
        // Nothing to reconnect to while nothing filters.
        ipcRegistration &+= 1
        ipcReconnect.reset()
        ipcUnavailableLogged = false
        abandonedTurnOnShown = false
        state?.extensionRulesLost()
        state?.setExtensionFiltering(false)
        if status != .unsupported { status = .idle }
    }

    /// Tells the helper whether the extension is filtering, which decides
    /// what pf leaves to it (#181). `answered`: the extension just answered
    /// rules the app sent it. Until this app has seen the filter on it says
    /// nothing; the places that find it off say so themselves.
    private func reportFiltering(answered: Bool = false) {
        guard filterConfigurationActive, let state, let filtering = ExtensionFilteringReport.decide(
            holdsRules: state.extensionRules.holdsRules, answered: answered,
            gaveUpReconnecting: ipcReconnect.hasGivenUp) else { return }
        state.setExtensionFiltering(filtering)
    }

    private func recordFilterDiagnostic(state: String, detail: String) {
        AppPreferences.set(state, forKey: AppPreferences.Key.filterConfigurationState, notify: false)
        AppPreferences.set(detail, forKey: AppPreferences.Key.filterConfigurationDetail, notify: false)
    }

    private func registerIPC() {
        guard let state else { return }
        // This registration supersedes any attempt still scheduled.
        ipcRegistration &+= 1
        ipcReconnect.attemptStarted()
        let registration = ipcRegistration
        let bridge = AppCommunicationBridge(state: state)
        self.bridge = bridge
        IPCConnection.shared.register(delegate: bridge) { [weak self] ok, remoteStatus in
            DispatchQueue.main.async {
                // A newer registration, or the filter being turned off, made
                // this answer moot: its "unavailable" must not overwrite the
                // newer link's status or schedule another attempt.
                guard let self, registration == self.ipcRegistration else { return }
                if ok {
                    self.ipcUnavailableLogged = false
                    state.appendLog(level: "info", message: String(localized: "Connected to network extension."))
                } else if !self.ipcUnavailableLogged {
                    // Logged once per outage, not for every spaced retry.
                    self.ipcUnavailableLogged = true
                    state.appendLog(level: "error", message: String(localized: "Extension IPC unavailable."))
                }
                // A new extension may answer "ready" here from its saved boot
                // rules. That is not proof the live rules get through, so it
                // does not return the reconnect budget.
                state.extensionRegistered(remoteStatus)
                self.recordSnapshotStatus(remoteStatus, delivered: false)
                // The extension starts with no in-memory snapshot, so hand the
                // current one over as soon as the link is up, not only after a
                // later rule or mode change.
                if ok {
                    state.syncSharedRules()
                } else {
                    self.extensionLinkLost()
                }
            }
        }
    }

    /// The link to the extension dropped, or an attempt to restore it failed.
    /// While the filter is on, try again a bounded number of times, spaced
    /// out; a new extension process may not be listening yet (#212).
    private func extensionLinkLost() {
        state?.extensionRulesLost()
        guard !demo, hasEmbeddedExtension, filterConfigurationActive else { return }
        switch ipcReconnect.linkLost() {
        case .alreadyScheduled, .gaveUp:
            return
        case .exhausted:
            reportFiltering()
            // Shown in the banner, whose Send Rules Again tries again; it
            // goes away once rules get through.
            state?.recordFilterRecovery(String(localized: "FreeFirewall lost its connection to the network extension. Send Rules Again, quit and reopen FreeFirewall, or turn the filter off and on to get rule changes and alerts back."))
            PSLog.error(log, "FreeFirewall lost its connection to the network extension and stopped trying to reconnect.")
        case .retry(let delay):
            let registration = ipcRegistration
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self, registration == self.ipcRegistration else { return }
                guard self.filterConfigurationActive else {
                    self.ipcReconnect.reset()
                    return
                }
                self.registerIPC()
            }
        }
    }

    /// Clears an extension that refused the helper's authoritative policy.
    ///
    /// The refusal lives entirely in the provider's memory, so restarting the
    /// provider is the whole remedy and a reboot is never the answer. This
    /// deliberately does not deactivate the system extension, does not remove
    /// the filter configuration, and never touches the privileged helper.
    private func recoverFromSnapshotRejection(_ snapshotStatus: SharedRuleBridge.SnapshotStatus) {
        switch snapshotRecovery.decide(for: snapshotStatus) {
        case .notNeeded, .waitForCooldown:
            return
        case .exhausted:
            state?.recordFilterRecovery(SharedRuleBridge.snapshotRecoveryExhaustedRemediation)
        case .restartFilter:
            state?.recordFilterRecovery(
                String(localized: "The network extension refused the current rules. Restarting the extension's filter to recover; restarting the Mac is not required.")
            )
            restartFilterProvider()
        }
    }

    /// Stops and restarts the content filter, which is what ends the provider
    /// process and with it the policy it was holding. The configuration stays
    /// installed throughout, so no approval is needed again.
    private func restartFilterProvider() {
        guard !filterRestartInFlight else { return }
        filterRestartInFlight = true
        // Waits for any earlier preferences operation, so a turn-off asked for
        // before the restart is loaded below, and one asked for after it is
        // saved after the restart's own saves (#309).
        filterPreferences.run { [weak self] done in
            guard let self else { done(); return }
            self.runFilterRestart(done: done)
        }
    }

    private func runFilterRestart(done: @escaping () -> Void) {
        let mgr = NEFilterManager.shared()
        mgr.loadFromPreferences { [weak self] loadError in
            DispatchQueue.main.async {
                guard let self else { done(); return }
                if let loadError {
                    self.finishFilterRestart(failure: "read", error: loadError, done: done)
                    return
                }
                guard mgr.isEnabled else {
                    // The filter was turned off (or removed) while the restart
                    // waited. Restarting it would turn it back on.
                    self.filterRestartInFlight = false
                    done()
                    return
                }
                mgr.isEnabled = false
                mgr.saveToPreferences { stopError in
                    DispatchQueue.main.async {
                        if let stopError {
                            self.finishFilterRestart(failure: "stop", error: stopError, done: done)
                            return
                        }
                        mgr.localizedDescription = "FreeFirewall"
                        mgr.isEnabled = true
                        mgr.saveToPreferences { startError in
                            DispatchQueue.main.async {
                                if let startError {
                                    self.finishFilterRestart(failure: "start", error: startError, done: done)
                                    return
                                }
                                self.filterRestartInFlight = false
                                self.recordFilterDiagnostic(state: "installed-enabled",
                                                            detail: "The content filter was restarted to clear a rejected policy snapshot.")
                                done()
                                self.state?.extensionRulesLost()
                                // The restarted provider holds no policy and
                                // may be a new process that the old link no
                                // longer reaches (#212). Register again: once
                                // the extension takes it, the helper's
                                // snapshot is delivered through the ordinary
                                // authoritative path.
                                self.ipcReconnect.reset()
                                self.registerIPC()
                            }
                        }
                    }
                }
            }
        }
    }

    private func finishFilterRestart(failure operation: String, error: Error, done: () -> Void) {
        filterRestartInFlight = false
        // The saved diagnostic stays English for the command line tool; the
        // banner shows the same sentence in the app's language.
        let reason = "\(operation): \(error.localizedDescription)"
        let detail = "The network extension filter could not be restarted (\(reason)). "
            + SharedRuleBridge.snapshotRecoveryExhaustedRemediationEnglish
        recordFilterDiagnostic(state: "degraded", detail: detail)
        state?.recordFilterRecovery(String(localized: "The network extension filter could not be restarted (\(reason)). \(SharedRuleBridge.snapshotRecoveryExhaustedRemediation)"))
        PSLog.error(log, "The network extension filter could not be restarted (\(public: operation): \(error.localizedDescription)). \(public: SharedRuleBridge.snapshotRecoveryExhaustedRemediationEnglish)")
        done()
    }

    /// `delivered` is true for the extension's answer to rules the app just
    /// sent, false for the status it reports when the app registers.
    private func recordSnapshotStatus(_ snapshotStatus: SharedRuleBridge.SnapshotStatus, delivered: Bool) {
        // "Unavailable" is never the extension's answer to rules: the helper
        // gave none, or the call failed.
        defer { reportFiltering(answered: delivered && snapshotStatus.state != .unavailable) }
        self.snapshotStatus = snapshotStatus
        if snapshotStatus.isReady {
            // Only the answer to rules the app sent proves the live rules got
            // through. After a filter restart the new extension answers the
            // registration with "ready" from its saved boot rules; counting
            // that would hand back the restart limit (#70) and the reconnect
            // budget before the live rules were accepted (#212).
            if delivered {
                snapshotRecovery.noteHealthy()
                ipcReconnect.policyDelivered()
                state?.recordFilterRecovery(nil)
            }
        } else {
            recoverFromSnapshotRejection(snapshotStatus)
            // Rules sent while the reconnect attempts are used up (Send Rules
            // Again, or a rule change) start a new, equally bounded round of
            // attempts instead of failing on a link that is gone.
            if delivered, ipcReconnect.hasGivenUp, filterConfigurationActive,
               !IPCConnection.shared.isAppConnected {
                ipcReconnect.reset()
                registerIPC()
            }
        }
        if !snapshotStatus.isReady,
           persistenceCycle.abandonEnableIfIdle() {
            let reason = snapshotStatus.message ?? String(localized: "the helper returned no authoritative policy")
            let message = String(localized: "filter snapshot unavailable: \(reason)", comment: "Shown after \"The network extension failed:\"")
            // The wording stays readable in the system log; only the reason,
            // which is the helper's text, is private (#761).
            let logged: PSLogMessage = "filter snapshot unavailable: \(reason)"
            if turnOnFromSettings {
                reportAbandonedSettingsTurnOn(message, logged: logged)
            } else {
                failAbandonedTurnOn(message, logged: logged)
            }
            return
        }
        guard filterConfigurationActive else { return }
        // Without new rules the extension keeps enforcing the ones it holds.
        // The banner then says the last change is not applied yet, not that
        // nothing is filtered (#863).
        if snapshotStatus.isReady || state?.extensionRules.holdsRules == true {
            status = .active
            return
        }
        let detail = snapshotStatus.message ?? String(localized: "no snapshot has been received")
        status = .failed(String(localized: "filter snapshot unavailable: \(detail)", comment: "Shown after \"The network extension failed:\""))
    }

    /// The helper gave no rules for a turn-on that followed the filter being
    /// turned on in System Settings. Changes made there are not read while a
    /// turn-on is pending, so it may have been turned off or removed there
    /// again meanwhile: then the filter is off as the user set it, and the
    /// app says not filtering instead of a failed turn-on (#382). Read in its
    /// turn on the preferences line, so it sees every earlier save.
    private func reportAbandonedSettingsTurnOn(_ message: String, logged: PSLogMessage) {
        turnOnFromSettings = false
        filterPreferences.run { [weak self] done in
            NEFilterManager.shared().loadFromPreferences { error in
                DispatchQueue.main.async {
                    guard let self else { done(); return }
                    let mgr = NEFilterManager.shared()
                    let configured = mgr.providerConfiguration != nil
                    let enabled = mgr.isEnabled
                    done()
                    // A newer turn-on reports the state itself.
                    guard !self.persistenceCycle.enableRequested else { return }
                    if FilterOffState.abandonedTurnOnFailed(fromSettings: true, readFailed: error != nil,
                                                            configured: configured, enabled: enabled) {
                        self.failAbandonedTurnOn(message, logged: logged)
                        return
                    }
                    self.apply(self.filterOff.observed(configured: configured, enabled: enabled, fromOutside: true))
                    // Approval or an activation started meanwhile keep their state.
                    guard self.status != .needsApproval && self.status != .activating else { return }
                    self.showNotFiltering()
                    self.state?.appendLog(level: "info",
                                          message: String(localized: "Firewall not filtering: the helper sent no rules to turn it on with, and the filter was turned off or removed in System Settings meanwhile."))
                }
            }
        }
    }

    private func failAbandonedTurnOn(_ message: String, logged: PSLogMessage) {
        failTurnOn(message, logged: logged)
        abandonedTurnOnShown = true
        connectIfFilterIsOn()
    }

    /// The helper gave no rules for a turn-on, but the filter may already be on
    /// from before (FreeFirewall was reopened, or it was turned on in System
    /// Settings), with an extension that holds rules. Connect to it and let its
    /// answer decide what is shown; without rules it stays failed (#863). This
    /// changes nothing in the filter's configuration.
    private func connectIfFilterIsOn() {
        filterPreferences.run { [weak self] done in
            NEFilterManager.shared().loadFromPreferences { error in
                DispatchQueue.main.async {
                    guard let self else { done(); return }
                    let mgr = NEFilterManager.shared()
                    let filterIsOn = error == nil && mgr.providerConfiguration != nil && mgr.isEnabled
                    done()
                    // A newer turn-on, turn-off or activation reports the state itself.
                    guard filterIsOn, self.abandonedTurnOnShown, !self.persistenceCycle.enableRequested,
                          case .failed = self.status else { return }
                    self.filterConfigurationActive = true
                    self.ipcReconnect.reset()
                    self.registerIPC()
                }
            }
        }
    }

    /// Turning the filter on failed while the extension was running. Turning
    /// it on in System Settings afterwards tries again (#390).
    private func failTurnOn(_ message: String, logged: PSLogMessage? = nil) {
        fail(message, logged: logged)
        turnOnFailureShown = true
        filterOff.turnOnFailed()
    }

    /// `logged` is the system log's line; without it the shown message,
    /// which can hold an error's text, is logged as private (#617).
    private func fail(_ message: String, logged: PSLogMessage? = nil) {
        turnOnFailureShown = false
        status = .failed(message)
        state?.appendLog(level: "error", message: message)
        PSLog.error(log, logged ?? .private(message))
    }
}

/// The delegate of one system extension request. It passes each answer on
/// together with itself, which is how the manager tells which request an
/// answer belongs to (#395).
private final class SystemExtensionRequestAnswers: NSObject, OSSystemExtensionRequestDelegate {
    private weak var manager: SystemExtensionManager?

    init(manager: SystemExtensionManager) {
        self.manager = manager
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        manager?.answer(from: self, didFinishWithResult: result)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        manager?.answer(from: self, didFailWithError: error)
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        manager?.answer(from: self, foundProperties: properties)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        manager?.answerNeedsUserApproval(from: self)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        return .replace
    }
}

extension SystemExtensionManager {
    /// `request` is the delegate the answer came through, one per request.
    nonisolated fileprivate func answer(from request: SystemExtensionRequestAnswers,
                                        didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            // An answer to a request sent before the current one is stale.
            guard let kind = self.requests.kind(answering: request), kind != .properties else { return }
            guard kind == .activation else {
                if result == .completed {
                    self.filterConfigurationActive = false
                    self.state?.setExtensionFiltering(false)
                    self.status = .idle
                    // A completed deactivation is the system's answer, but the
                    // record can still be present and only drop at reboot. Ask
                    // before telling the user it is gone.
                    self.uninstallState = .deactivating
                    self.checkExtensionPresence()
                } else {
                    // macOS's own answer that the removal is accepted and
                    // completes at the next restart. The filter settings are
                    // already confirmed removed before the request went out,
                    // so nothing filters; taken as is rather than read back
                    // through flags macOS doesn't document for this state.
                    self.state?.appendLog(level: "info", message: String(localized: "Network extension deactivation finishes after reboot."))
                    self.uninstallState = .pendingReboot
                }
                return
            }
            guard result == .completed else {
                self.state?.appendLog(level: "info", message: String(localized: "Network extension activation finishes after reboot."))
                return
            }
            // The request remains pending while approval is outstanding. A
            // completed activation is the first point at which saving the
            // content-filter preferences is permitted.
            self.state?.appendLog(level: "info", message: String(localized: "Network extension approved and active; installing filter configuration."))
            self.enableFilter()
        }
    }

    nonisolated fileprivate func answer(from request: SystemExtensionRequestAnswers, didFailWithError error: Error) {
        Task { @MainActor in
            // A replaced request can fail late (macOS may cancel it): that is
            // not the current request's answer.
            guard let kind = self.requests.kind(answering: request) else { return }
            let missing = (error as? OSSystemExtensionError)?.code == .extensionNotFound
            switch kind {
            case .activation:
                if (error as? OSSystemExtensionError)?.code == .unsupportedParentBundleLocation {
                    // Said plainly: macOS's own text doesn't say which folder (#412).
                    self.fail(String(localized: "macOS only turns on the network filter when FreeFirewall runs from the main Applications folder (/Applications). Put FreeFirewall there and open it from there."),
                              logged: "macOS only turns on the network filter when FreeFirewall runs from the main Applications folder (/Applications). Put FreeFirewall there and open it from there.")
                } else {
                    self.fail(String(localized: "Extension activation failed: \(error.localizedDescription)"),
                              logged: "Extension activation failed: \(error: error)")
                }
            case .deactivation:
                if missing {
                    self.uninstallState = .notInstalled
                } else {
                    self.uninstallState = .failed(error.localizedDescription)
                }
                self.state?.appendLog(level: "info",
                                      message: String(localized: "Network extension deactivation returned: \(error.localizedDescription)"))
            case .properties:
                // No record left to describe is the only evidence that the
                // extension is gone. Any other failure means "cannot tell",
                // which counts as still there: the uninstall must not remove
                // the helper and the app on a guess.
                self.uninstallState = missing
                    ? .removed
                    : .failed(String(localized: "macOS could not say whether the network extension stopped: \(error.localizedDescription)"))
            }
        }
    }

    nonisolated fileprivate func answer(from request: SystemExtensionRequestAnswers,
                                        foundProperties properties: [OSSystemExtensionProperties]) {
        Task { @MainActor in
            guard self.requests.kind(answering: request) == .properties else { return }
            let records = properties.filter { $0.bundleIdentifier == self.extensionIdentifier }
            if records.isEmpty {
                self.uninstallState = .removed
            } else if records.allSatisfy({ $0.isUninstalling || !$0.isEnabled }) {
                // "terminated waiting to uninstall on reboot". Either sign
                // counts, since which flags macOS sets for that state is
                // not documented: a record that is neither being uninstalled
                // nor disabled is the only one still running. The filter
                // settings are already removed by now, so nothing filters.
                self.uninstallState = .pendingReboot
            } else {
                self.uninstallState = .failed(String(localized: "macOS still lists the network extension as installed."))
            }
        }
    }

    nonisolated fileprivate func answerNeedsUserApproval(from request: SystemExtensionRequestAnswers) {
        Task { @MainActor in
            guard let kind = self.requests.kind(answering: request), kind != .properties else { return }
            guard kind != .deactivation else {
                self.uninstallNeedsApproval = true
                // Waiting on the person now: give them a longer limit, but
                // never none, or the window-less brew run would wait forever.
                self.startDeactivationTimeout(after: Self.approvalTimeout)
                // Removal can need approval too. Do not repaint the firewall
                // status as "waiting to be switched on" while the user is
                // switching it off.
                self.state?.appendLog(level: "info",
                                      message: String(localized: "macOS is asking you to approve removing the FreeFirewall network extension. Approve it in System Settings > General > Login Items & Extensions > Network Extensions."))
                return
            }
            self.status = .needsApproval
            self.state?.appendLog(level: "info",
                                  message: String(localized: "Approve FreeFirewall in System Settings > General > Login Items & Extensions > Network Extensions, then it will start filtering."))
        }
    }
}

/// App-side XPC object the extension calls to ask the user about a paused flow.
/// Bridges into the existing connection-alert UI via AppState.
final class AppCommunicationBridge: NSObject, AppCommunication {
    private weak var state: AppState?
    init(state: AppState) { self.state = state }

    func promptUser(flowJSON: Data, responseHandler: @escaping (Bool, Bool) -> Void) {
        guard let conn = try? JSONDecoder().decode(Connection.self, from: flowJSON) else {
            responseHandler(true, false); return
        }
        Task { @MainActor in
            guard let state = self.state else { responseHandler(true, false); return }
            state.presentAlert(for: conn, reply: responseHandler)
        }
    }

    func recordObservationBatch(observationBatch: Data, responseHandler: @escaping (Bool) -> Void) {
        guard observationBatch.count <= InsightsLimits.maxBatchBytes else {
            responseHandler(false)
            return
        }
        guard let state else {
            responseHandler(false)
            return
        }
        Task { @MainActor in
            responseHandler(state.helper.ingestObservationBatch(state.relabelUnansweredAlerts(in: observationBatch)))
        }
    }
}
