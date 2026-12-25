import Foundation
import ServiceManagement
import AppKit

/// Where the privileged helper stands from the user's point of view. macOS
/// registers the daemon on first launch but leaves it *disabled* until the user
/// approves it in System Settings; until then every helper call no-ops and the
/// whole app reads zero. This enum is what the UI shows instead of pretending
/// nothing is wrong.
enum HelperInstallState: Equatable {
    /// Not asked yet.
    case unknown
    /// Registered with launchd but waiting for the user to switch it on in
    /// System Settings under General > Login Items & Extensions.
    case requiresApproval
    /// Approved and running; XPC should be reachable.
    case enabled
    /// Registration was never attempted or was removed.
    case notRegistered
    /// SMAppService cannot find the registration record or declaration. The
    /// bundle files are checked separately before registration is attempted.
    case notFound
    /// The app is running from the disk image, Downloads, or anywhere else that
    /// isn't an Applications folder. macOS refuses to install background
    /// helpers from there, so registration is not even attempted.
    case wrongLocation
    /// register() itself failed; carries the message from macOS.
    case failed(String)

    var isHealthy: Bool { self == .enabled }
}

enum HelperVersionState: Equatable {
    case unknown
    case matching(String)
    /// `helper` is the build the helper process is running; `app` is the build
    /// installed on disk. They differ after an in-place update that left the
    /// root daemon running the previous binary.
    case mismatch(helper: String, app: String)
}

enum HelperRecovery {
    static let kickstartCommand = AppConstants.helperKickstartCommand

    static func staleHelperMessage(helper: String, app: String) -> String {
        String(localized: "The helper process is running v\(helper) while the installed app is v\(app). Automatic replacement is disabled because unregistering an enabled helper can remove the service. Run “\(kickstartCommand)” in Terminal. This works while launchd still has the helper service registered.")
    }

    /// Shown while the installed app asks the running helper to restart itself.
    static func restartingMessage(helper: String, app: String) -> String {
        String(localized: "The helper process is running v\(helper) while the installed app is v\(app). FreeFirewall asked it to restart with “\(kickstartCommand)”; the registration is left untouched. If this message stays, run that command in Terminal.")
    }

    static func registrationErrorDetails(_ error: Error) -> String {
        let ns = error as NSError
        return "domain=\(ns.domain), code=\(ns.code), description=\(ns.localizedDescription)"
    }
}

enum HelperLifecycleStatus: Equatable {
    case enabled
    case notRegistered
    case requiresApproval
    case notFound
    case unknown
}

enum HelperLifecycleAction: Equatable {
    case alreadyEnabled
    case register
    case manualKickstart
    case guideApproval
    case unavailable
    case noRegistration
}

enum HelperLifecyclePolicy {
    /// Pure lifecycle policy seam. Registration is only allowed when there is
    /// no existing service to destroy, and repair never unregisters an enabled
    /// service.
    static func action(for status: HelperLifecycleStatus, repairing: Bool = false) -> HelperLifecycleAction {
        switch status {
        case .enabled: return repairing ? .manualKickstart : .alreadyEnabled
        case .notRegistered: return .register
        case .requiresApproval: return .guideApproval
        // A lost SMAppService record is recoverable when the signed bundle
        // still contains the declaration and executable.
        case .notFound: return .register
        case .unknown: return .noRegistration
        }
    }
}

@MainActor
final class HelperClient: NSObject, ObservableObject {
    @Published var connected: Bool = false
    @Published var status: HelperStatus?
    /// Identifies the enforcement request currently in flight, so a late reply,
    /// a transport error and the timeout cannot each roll the toggle back once.
    private var enforcementRequestID = UUID()
    @Published var installState: HelperInstallState = .unknown {
        didSet { state?.helperInstallState = installState }
    }

    private var connection: NSXPCConnection?
    /// The connection whose own status reply said its helper answers
    /// `refreshBlocklistsOutcome` (#505). Tied to that connection, so a
    /// helper replaced by an older one is never asked on the strength of the
    /// previous one's answer: a reconnect starts without it until the new
    /// helper's status says so.
    private var refreshOutcomeConnection: NSXPCConnection?
    /// The connection whose own status reply said its helper answers
    /// `rememberRule`, tied to it the same way.
    private var rememberRuleConnection: NSXPCConnection?
    private var pollTimer: Timer?
    private var repairGate = HelperRepairGate() {
        didSet {
            state?.helperRepairRunning = repairGate.isHeld
            state?.helperUpdateRestartRunning = repairGate.isAutomaticRestartRunning
        }
    }
    private var repairConfirmationID = UUID()
    private var enabledButSilentSince: Date?
    /// One automatic restart attempt per app launch. A helper that comes back
    /// still stale gets the manual command instead of an endless bounce loop.
    private var didRequestUpdateRestart = false
    /// Approved but unreachable for long enough that non-destructive recovery
    /// is worth offering. Never acted on automatically; see startPolling().
    /// Version string reported by the running daemon, when it answers at all.
    @Published var helperVersion: String?
    @Published var versionState: HelperVersionState = .unknown {
        didSet { state?.helperVersionState = versionState }
    }
    @Published var repairState: HelperRepairState = .idle {
        didSet { state?.helperRepairState = repairState }
    }
    @Published var needsRepair = false {
        didSet { state?.helperNeedsRepair = needsRepair }
    }
    weak var state: AppState?

    private var service: SMAppService? {
        guard #available(macOS 13.0, *) else { return nil }
        return SMAppService.daemon(plistName: "io.isaaclins.freesnitch.helper.plist")
    }

    private var hasVersionMismatch: Bool {
        if case .mismatch = versionState { return true }
        return false
    }

    /// True when the bundle lives somewhere macOS will accept a background
    /// helper from. Launching straight off the mounted DMG is the single most
    /// common way this app ends up looking dead.
    /// The rule lives in InstallLocation.isInApplications, so the move
    /// question and registration always agree (#401).
    static var isInApplicationsFolder: Bool {
        InstallLocation.isInApplications(Bundle.main.bundleURL)
    }

    static var hasBundledHelper: Bool {
        let contents = Bundle.main.bundleURL.appendingPathComponent("Contents")
        let declaration = contents
            .appendingPathComponent("Library/LaunchDaemons/io.isaaclins.freesnitch.helper.plist")
        let executable = contents.appendingPathComponent("MacOS/FreeSnitchHelper")
        return FileManager.default.fileExists(atPath: declaration.path)
            && FileManager.default.fileExists(atPath: executable.path)
    }

    /// Removes the helper's launchd registration, for uninstall only.
    ///
    /// Everywhere else in this class, unregistering an enabled service is
    /// forbidden, because #24 showed that path can destroy a service the user
    /// still wants. During an uninstall that is precisely the goal, and it is
    /// what let the app stop telling people to go turn it off by hand in
    /// System Settings.
    @discardableResult
    func unregisterDaemonForUninstall() -> String? {
        // A demo never removes the real helper (#389).
        guard !DemoMode.isOn else { return nil }
        guard let service else { return String(localized: "SMAppService cannot manage the helper on this macOS version.") }
        do {
            try service.unregister()
            return nil
        } catch {
            let details = HelperRecovery.registrationErrorDetails(error)
            let statusAfter = Self.lifecycleStatus(for: service.status)
            let left = UninstallEnding.helperLeftBehind(
                unregisterError: details,
                stillListed: statusAfter != .notRegistered && statusAfter != .notFound)
            if left == nil {
                // Kept in the log, so the error doesn't vanish without a trace.
                state?.appendLog(level: "info", message: String(localized: "Unregistering the helper reported an error, but macOS no longer lists it: \(details)"))
            }
            return left
        }
    }

    /// Registers the privileged helper as a launchd daemon via SMAppService.
    /// Without this the XPC mach service never exists, so every helper call
    /// silently no-ops (the root cause of "no rules / no traffic"). Requires a
    /// signed build; the user approves it in System Settings under Login Items.
    func registerDaemon() {
        guard !DemoMode.isOn else { return }
        guard Self.isInApplicationsFolder else { installState = .wrongLocation; return }
        guard let service else { installState = .notRegistered; return }
        // Read and cleared on every launch from Applications, so it can't
        // linger there (#418).
        let reregister = InstallLocation.takeReregisterRequest()
        switch HelperLifecyclePolicy.action(for: Self.lifecycleStatus(for: service.status)) {
        case .alreadyEnabled:
            installState = .enabled
            if reregister {
                reregisterAfterCopy(service)
            } else if InstallLocation.needsRenameHandover() {
                // The first launch as FreeFirewall.app (#812). Done only once
                // the helper registered again, so a failure is retried.
                // Both go first: `&&` would skip the login item when the
                // helper failed, and it is tried again next launch anyway.
                let helperMoved = reregisterAfterCopy(service)
                let loginItemMoved = reregisterLoginItem()
                if helperMoved && loginItemMoved {
                    InstallLocation.markRenameHandoverDone()
                }
            }
        case .register:
            guard Self.hasBundledHelper else {
                installState = .notFound
                return
            }
            do {
                try service.register()
                refreshInstallState()
            } catch {
                let details = HelperRecovery.registrationErrorDetails(error)
                installState = .failed(HelperRegistrationFailure.message(
                    for: error, inApplications: Self.isInApplicationsFolder))
                state?.appendLog(level: "error", message: String(localized: "Helper registration failed: \(details)"))
            }
        case .guideApproval:
            installState = .requiresApproval
        case .unavailable:
            installState = .notFound
        case .manualKickstart, .noRegistration:
            installState = .unknown
        }
    }

    /// This copy was just made from one in ~/Applications, or renamed from
    /// FreeSnitch.app (#812), and launchd may still run the helper from the
    /// old path. Registering again from here
    /// points it at this copy. It never unregisters (#24): if it fails, the
    /// old registration and the old copy are both still there (#418).
    @discardableResult
    private func reregisterAfterCopy(_ service: SMAppService) -> Bool {
        let path = Bundle.main.bundleURL.path
        var registered = false
        do {
            try service.register()
            registered = true
            state?.appendLog(level: "info", message: String(localized: "Registered the helper again from \(path), where FreeFirewall is now."))
        } catch {
            state?.appendLog(level: "error", message: String(localized: "Could not register the helper again from \(path); it keeps running from where FreeFirewall was before: \(HelperRecovery.registrationErrorDetails(error))"))
        }
        refreshInstallState()
        return registered
    }

    /// Registers the login item again from this copy when it is on, so macOS
    /// opens FreeFirewall.app at login and not the FreeSnitch.app it was
    /// registered from (#812). Never turns it off. True when it is off or
    /// registered again, false when registering failed, so the handover is
    /// tried again on the next launch.
    private func reregisterLoginItem() -> Bool {
        guard SMAppService.mainApp.status == .enabled else { return true }
        do {
            try SMAppService.mainApp.register()
            return true
        } catch {
            state?.appendLog(level: "error", message: String(localized: "Could not turn Launch FreeFirewall at login on again after the rename from FreeSnitch: \(error.localizedDescription)"))
            return false
        }
    }

    /// Re-reads the launchd registration so the UI can drop the banner as soon
    /// as the user flips the switch in System Settings.
    func refreshInstallState() {
        guard Self.isInApplicationsFolder else { installState = .wrongLocation; return }
        guard let service else { installState = .notRegistered; return }
        switch service.status {
        case .enabled: installState = .enabled
        case .requiresApproval: installState = .requiresApproval
        case .notRegistered: installState = .notRegistered
        case .notFound: installState = .notFound
        @unknown default: installState = .unknown
        }
    }

    /// The build installed on disk right now. Read at call time, because an
    /// in-place update replaces it under a running app as well as under the
    /// helper.
    static var installedIdentity: String {
        AppBundleIdentity.installed ?? AppConstants.buildIdentity
    }

    /// Finishes the update for the user: the installed, signed GUI asks the
    /// running root helper to restart itself with `launchctl kickstart -k`.
    ///
    /// Nothing here unregisters, boots out, or removes the service; #24 showed
    /// that path can delete the helper entirely. A helper from before this
    /// existed has no restart selector, and then the exact privileged command
    /// is shown instead.
    private func requestUpdateRestart(helper: String, installed: String) {
        guard !didRequestUpdateRestart else { return }
        // A Repair Helper attempt is restarting the helper already; a second
        // kickstart on top would overlap it and both would report into the
        // banner (#547). Skipping doesn't use up the one automatic attempt.
        guard let restart = repairGate.beginAutomaticRestart(state: repairState) else { return }
        didRequestUpdateRestart = true
        guard let proxy = remote, proxy.restartForUpdate != nil else {
            _ = repairGate.endAutomaticRestart(restart)
            repairState = .manualRequired(HelperRecovery.staleHelperMessage(helper: helper, app: installed))
            return
        }
        repairState = .manualRequired(HelperRecovery.restartingMessage(helper: helper, app: installed))
        state?.appendLog(level: "info", message: String(localized: "Helper is running v\(helper) but v\(installed) is installed; asking it to restart with launchctl kickstart -k."))
        // A reply that never arrives (the connection dropped) must not keep
        // Repair Helper waiting for good. The reply cancels this, so it never
        // cuts into the re-check that follows a reply.
        let replyTimeout = DispatchWorkItem { [weak self] in
            Task { @MainActor in
                guard let self, self.repairGate.endAutomaticRestart(restart) else { return }
                self.state?.appendLog(level: "error", message: String(localized: "The helper did not answer the update restart within 15 seconds; Repair Helper is available again."))
                if self.hasVersionMismatch {
                    self.repairState = .manualRequired(HelperRecovery.staleHelperMessage(helper: helper, app: installed))
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 15, execute: replyTimeout)
        proxy.restartForUpdate? { [weak self] ok, message in
            Task { @MainActor in
                guard let self, self.repairGate.ownsAutomaticRestart(restart) else { return }
                replyTimeout.cancel()
                guard ok else {
                    _ = self.repairGate.endAutomaticRestart(restart)
                    self.repairState = .manualRequired(HelperRecovery.staleHelperMessage(helper: helper, app: installed))
                    self.state?.appendLog(level: "error", message: String(localized: "The helper refused the update restart: \(message ?? String(localized: "no reason given"))."))
                    return
                }
                // Give launchd time to bring the installed binary back, then
                // re-check.
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
                    Task { @MainActor in
                        guard self.repairGate.ownsAutomaticRestart(restart) else { return }
                        self.recheckAfterUpdateRestart(restart, helper: helper, installed: installed)
                    }
                }
            }
        }
    }

    /// Asks the restarted helper for its version and decides from that answer
    /// alone (#727). The version state read right after sending the ping is
    /// still the one from before the restart, so it can't tell whether the
    /// restart worked. The installed build answering ends the restart in
    /// `ping()` and clears the banner; any other answer, or none within a few
    /// seconds, means the manual command is required.
    private func recheckAfterUpdateRestart(_ restart: UUID, helper: String, installed: String) {
        let conclude: @MainActor () -> Void = { [weak self] in
            guard let self, self.repairGate.endAutomaticRestart(restart) else { return }
            self.repairState = .manualRequired(HelperRecovery.staleHelperMessage(helper: helper, app: installed))
        }
        reconnectAndPing(force: true) { _ in conclude() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            Task { @MainActor in conclude() }
        }
    }

    /// Opens the exact System Settings pane where the daemon is approved.
    func openLoginItemsSettings() {
        if #available(macOS 13.0, *) {
            SMAppService.openSystemSettingsLoginItems()
        } else {
            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!)
        }
    }

    /// Repair never unregisters an enabled helper. A running stale daemon must
    /// be restarted with the privileged launchctl command instead.
    func repairHelper() {
        repairHelperInternal()
    }

    private func repairHelperInternal() {
        // One attempt at a time: a second click while the first is still
        // registering, prompting or waiting for the helper would start a
        // second registration or kickstart (#216).
        guard !DemoMode.isOn, repairGate.begin(state: repairState) else { return }
        // A confirmation timer left by an earlier registration must not
        // report on this attempt.
        repairConfirmationID = UUID()
        repairState = .inProgress
        guard Self.isInApplicationsFolder else {
            installState = .wrongLocation
            finishRepairFailure(InstallLocation.wrongLocationRepairAdvice)
            return
        }
        guard let service else {
            finishRepairFailure(String(localized: "SMAppService cannot manage the helper on this macOS version."))
            return
        }

        switch HelperLifecyclePolicy.action(for: Self.lifecycleStatus(for: service.status), repairing: true) {
        case .manualKickstart:
            refreshInstallState()
            // Actually perform the repair, behind the standard authorization
            // prompt, instead of printing a sudo command and calling that a
            // fix (#69). Falling back to the written command only happens if
            // the privileged restart genuinely could not be carried out.
            performPrivilegedKickstart()
        case .register:
            guard Self.hasBundledHelper else {
                refreshInstallState()
                finishRepairFailure(String(localized: "This app copy does not contain both the helper declaration and executable, so registration cannot be attempted."))
                return
            }
            registerAbsentService(service: service)
        case .guideApproval:
            refreshInstallState()
            finishRepairFailure(String(localized: "Approve FreeFirewall in System Settings under General > Login Items & Extensions before starting the helper. Registration exists, but launchd cannot start it until approval."))
        case .unavailable:
            refreshInstallState()
            finishRepairFailure(String(localized: "macOS cannot manage the helper registration on this system."))
        case .alreadyEnabled, .noRegistration:
            refreshInstallState()
            finishRepairFailure(String(localized: "macOS reported an unsupported helper registration state."))
        }
    }

    /// Registration is safe here because SMAppService reports no active
    /// service. It is deliberately separate from stale-helper repair.
    private func registerAbsentService(service: SMAppService) {
        do {
            try service.register()
            refreshInstallState()
            if installState == .requiresApproval {
                finishRepairFailure(String(localized: "macOS registered the helper, but it still needs approval in System Settings under General > Login Items & Extensions. Registration must happen before the kickstart command can work."))
                return
            }
            repairGate.release()
            scheduleRepairConfirmation()
            reconnectAndPing(force: true)
        } catch {
            let details = HelperRecovery.registrationErrorDetails(error)
            state?.appendLog(level: "error", message: String(localized: "Helper registration failed: \(details)"))
            let reason = HelperRegistrationFailure.message(
                for: error, inApplications: Self.isInApplicationsFolder)
            finishRepairFailure(String(localized: "FreeFirewall could not register the missing helper. \(reason)"))
        }
    }

    private func scheduleRepairConfirmation() {
        let confirmationID = UUID()
        repairConfirmationID = confirmationID
        DispatchQueue.main.asyncAfter(deadline: .now() + 8) { [weak self] in
            Task { @MainActor in
                guard let self, self.repairConfirmationID == confirmationID else { return }
                guard case .inProgress = self.repairState else { return }
                if self.hasVersionMismatch {
                    self.repairState = .manualRequired(String(localized: "The registered helper did not reconnect with the expected build. Run “\(HelperRecovery.kickstartCommand)” while launchd still has the service registered."))
                    return
                }
                switch self.installState {
                case .enabled:
                    self.repairState = .manualRequired(String(localized: "SMAppService registered the helper, but it did not reconnect. Registration exists, so run “\(HelperRecovery.kickstartCommand)” in Terminal."))
                case .requiresApproval:
                    self.repairState = .manualRequired(String(localized: "The helper is registered but still requires approval in System Settings under General > Login Items & Extensions. Registration must happen before the kickstart command can work."))
                case .notRegistered, .notFound:
                    self.repairState = .manualRequired(String(localized: "SMAppService did not leave a usable registration record. Do not run the kickstart command yet; run the helper recheck again and report the registration state."))
                case .wrongLocation:
                    self.repairState = .manualRequired(InstallLocation.wrongLocationRepairAdvice)
                case .failed(let message):
                    self.repairState = .manualRequired(String(localized: "Helper registration failed: \(message)"))
                case .unknown:
                    self.repairState = .manualRequired(String(localized: "SMAppService registration did not produce a reachable helper. Recheck the registration state before using the kickstart command."))
                }
                self.needsRepair = true
            }
        }
    }

    /// Restart the helper as root, prompting for authorization.
    ///
    /// The prompt blocks, so it runs off the main thread; every state change
    /// afterwards hops back. Cancelling is not treated as a failure to shout
    /// about, because the user declining must be a normal outcome.
    private func performPrivilegedKickstart() {
        guard !DemoMode.isOn else { return }
        let previous = versionState
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = PrivilegedRepair.kickstartHelper()
            Task { @MainActor in
                switch outcome {
                case .success:
                    // launchd needs a moment to bring the replacement up before
                    // asking it for its version is meaningful.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                        guard let self else { return }
                        self.repairGate.release()
                        self.repairState = .idle
                        self.needsRepair = false
                        self.refreshInstallState()
                        self.connect()
                    }
                case .failure(.cancelled):
                    self.repairGate.release()
                    self.repairState = .idle
                    self.needsRepair = true
                case .failure(.failed(let reason)):
                    let fallback: String
                    if case .mismatch(let helper, let app) = previous {
                        fallback = HelperRecovery.staleHelperMessage(helper: helper, app: app)
                    } else {
                        fallback = String(localized: "The helper is enabled but not responding. Automatic replacement is disabled because unregistering an enabled helper can remove the service, so FreeFirewall only restarts it. Run “\(HelperRecovery.kickstartCommand)” in Terminal if this keeps happening.")
                    }
                    self.finishRepairFailure(String(localized: "The privileged restart did not complete: \(reason) \(fallback)"))
                }
            }
        }
    }

    private func finishRepairFailure(_ message: String) {
        repairConfirmationID = UUID()
        repairGate.release()
        repairState = .manualRequired(message)
        needsRepair = true
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: AppConstants.xpcMachServiceName, options: [.privileged])
        conn.remoteObjectInterface = HelperBridge.remoteInterface()
        conn.exportedInterface = HelperBridge.exportedInterface()
        conn.exportedObject = HelperEventReceiver(state: state)
        let markDisconnected: () -> Void = { [weak self, weak conn] in
            Task { @MainActor in
                guard let self, self.connection === conn else { return }
                self.connection = nil
                self.refreshOutcomeConnection = nil
                self.rememberRuleConnection = nil
                self.setConnected(false)
            }
        }
        conn.invalidationHandler = markDisconnected
        conn.interruptionHandler = markDisconnected
        return conn
    }

    func connect() {
        let conn = makeConnection()
        self.connection = conn
        conn.resume()
        // Profile state is helper-owned. Hand the view model a transport rather
        // than an XPC connection, so it never owns one of its own.
        // The transport is @Sendable and may be called from any queue, while
        // this client is main-actor isolated, so hop before touching it.
        ProfileClient.shared.setTransport { [weak self] request, completion in
            Task { @MainActor in
                guard let self else {
                    completion(Data(), String(localized: "The privileged helper is unavailable."))
                    return
                }
                self.sendProfileCommand(request, completion: completion)
            }
        }
        // The download itself is not a profile command, but its result belongs
        // in the same view model, so both pages read one state (#135).
        ProfileClient.shared.setBlocklistRefreshTransport { [weak self] completion in
            guard let self else {
                completion(false, String(localized: "The privileged helper is unavailable."))
                return
            }
            self.refreshBlocklists(completion: completion)
        }
        ping()
        startPolling()
    }

    /// One bounded profile command in, one encoded snapshot out. A helper that
    /// predates profiles simply does not implement the selector, and the view
    /// model reports that rather than pretending profiles failed.
    private func sendProfileCommand(_ request: Data,
                                    completion: @escaping (Data, String?) -> Void) {
        guard request.count <= ProfileTransportBoundary.maximumRequestBytes else {
            completion(Data(), String(localized: "The profile request exceeds the transport limit."))
            return
        }
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            completion(Data(), String(localized: "Could not reach the privileged helper: \(error.sentence)"))
        }) as? HelperProtocol else {
            completion(Data(), String(localized: "The privileged helper is unavailable."))
            return
        }
        guard proxy.handleProfileCommand != nil else {
            completion(Data(), String(localized: "The running helper is too old to manage profiles. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        proxy.handleProfileCommand?(request: request, reply: completion)
    }

    /// Keeps checking registration + reachability. Approval happens outside the
    /// app (System Settings), so without polling the user has to relaunch to
    /// see anything change, which reads as "the app does nothing".
    private func startPolling() {
        pollTimer?.invalidate()
        let timer = Timer(timeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, !self.repairGate.isHeld else { return }
                self.refreshInstallState()
                guard !self.connected else {
                    self.enabledButSilentSince = nil
                    self.needsRepair = false
                    return
                }
                if self.hasVersionMismatch {
                    if self.connection == nil { self.reconnectAndPing() }
                    else { self.ping() }
                    return
                }
                self.reconnectAndPing()

                // Approved but silent (typically after an in-place app update,
                // where the Background Item stays approved but launchd has no
                // job). Surface it after a grace period and keep recovery
                // non-destructive. An enabled service is restarted with the
                // privileged kickstart command, never unregister/register.
                guard self.installState == .enabled else {
                    self.enabledButSilentSince = nil
                    self.needsRepair = false
                    return
                }
                let since = self.enabledButSilentSince ?? Date()
                self.enabledButSilentSince = since
                self.needsRepair = Date().timeIntervalSince(since) > 20
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        pollTimer = timer
    }

    private func reconnectAndPing(force: Bool = false,
                                  answered: (@MainActor (String) -> Void)? = nil) {
        // A connection made before the daemon existed stays invalid forever, so
        // rebuild it rather than pinging a dead proxy.
        if force || connection == nil || installState == .enabled {
            connection?.invalidate()
            let conn = makeConnection()
            connection = conn
            conn.resume()
        }
        ping(answered: answered)
    }

    var remote: HelperProtocol? {
        connection?.remoteObjectProxyWithErrorHandler { _ in } as? HelperProtocol
    }

    private func setConnected(_ value: Bool) {
        let wasConnected = connected
        connected = value
        state?.helperConnected = value
        // Profile controls follow reachability, not the mere existence of a
        // transport, so they are disabled while nothing can answer them (#98).
        ProfileClient.shared.setHelperReachable(value)
        guard value, !wasConnected else { return }
        // Every fresh connection re-runs the bootstrap. A helper that just
        // restarted (crash, repair, reboot) has no monitor running and no
        // enforcement applied, so only refreshing rules here left the app
        // showing a live-looking UI backed by nothing. NetMonitor.start() and
        // the enforcement call are both idempotent.
        state?.bootstrap()
    }

    private static func lifecycleStatus(for status: SMAppService.Status) -> HelperLifecycleStatus {
        switch status {
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        case .notRegistered: return .notRegistered
        case .notFound: return .notFound
        @unknown default: return .unknown
        }
    }

    /// `answered` runs after this client has acted on a non-empty version
    /// reply, with that version. It never runs when nothing answers.
    func ping(answered: (@MainActor (String) -> Void)? = nil) {
        remote?.getVersion { [weak self] version in
            Task { @MainActor in
                guard let self else { return }
                guard !version.isEmpty else { self.setConnected(false); return }
                defer { answered?(version) }
                self.helperVersion = version
                // The helper reports the build its process is running; compare
                // it against the build installed on disk, which is what an
                // in-place update just changed.
                let installed = Self.installedIdentity
                guard AppConstants.identityMatches(reported: version, expected: installed) else {
                    // A helper left over from an older install answers happily,
                    // so keep that fact separate from ordinary reachability.
                    // It is still running, so do not unregister it. The exact
                    // privileged recovery command is surfaced immediately.
                    self.versionState = .mismatch(helper: version, app: installed)
                    self.needsRepair = true
                    self.requestUpdateRestart(helper: version, installed: installed)
                    self.setConnected(false)
                    return
                }
                self.versionState = .matching(version)
                // The installed build answered, so an automatic restart still
                // waiting to re-check is over and has nothing left to report.
                self.repairGate.endAnyAutomaticRestart()
                self.repairConfirmationID = UUID()
                self.repairState = .idle
                self.needsRepair = false
                self.didRequestUpdateRestart = false
                self.setConnected(true)
            }
        }
        refreshStatus()
    }

    /// One status round trip. Called on every ping and after an enforcement
    /// change, because the enforcement toggle shows what the helper reports,
    /// not what the GUI last asked for (#80). Safe to call at any time, also
    /// on a timer (the DNS tab, #732): every adoption below either ignores
    /// answers that arrive during a change or only moves toward what the
    /// helper reports.
    func refreshStatus() {
        let asked = connection
        remote?.getStatus { [weak self] data in
            let status = try? FreeSnitchWireCodec.decode(HelperStatus.self, from: data)
            Task { @MainActor in
                // Only a reply on the connection still in use speaks for the
                // helper behind it.
                if let self, let asked, self.connection === asked {
                    self.refreshOutcomeConnection = status?.answersRefreshOutcome == true ? asked : nil
                    self.rememberRuleConnection = status?.answersRememberRule == true ? asked : nil
                }
                self?.status = status
                if let status {
                    self?.state?.helperOtherCopyPath = AppBundleIdentity.otherCopy(
                        helperAppPath: status.appPath,
                        thisAppPath: InstallLocation.runningOriginal.path)
                }
                // Show the mode the helper enforces, and fetch its snapshot
                // again until the app holds the current one (#452).
                if let status { self?.state?.adoptHelperStatus(mode: status.mode, generation: status.policyGeneration) }
                self?.state?.adoptHelperEnforcement(status)
            }
        }
    }

    func getDoHUpstream(reply: @escaping (String?, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        var timeoutWork: DispatchWorkItem?
        let finish: (String?, String?) -> Void = { value, error in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            timeoutWork?.cancel()
            reply(value, error)
        }
        let work = DispatchWorkItem {
            finish(nil, String(localized: "Reading the effective DoH upstream timed out. Restart the helper to finish the update."))
        }
        timeoutWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: work)

        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(nil, String(localized: "Could not read the effective DoH upstream: \(error.localizedDescription)"))
        }) as? HelperProtocol else {
            finish(nil, String(localized: "The privileged helper is unavailable."))
            return
        }
        guard proxy.getDoHUpstream != nil else {
            finish(nil, String(localized: "The running helper is too old to report the effective DoH upstream. Restart the helper to finish the update."))
            return
        }
        proxy.getDoHUpstream?(reply: { finish($0, nil) })
    }

    nonisolated static var snapshotTimeoutMessage: String {
        String(localized: "The helper did not return an authoritative rule snapshot within 5 seconds. Run “\(AppConstants.helperKickstartCommand)”, then retry.")
    }

    func authoritativeSnapshot(completion: @MainActor @escaping (SharedRuleBridge.Snapshot?, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        var timeoutWork: DispatchWorkItem?
        let finish: (SharedRuleBridge.Snapshot?, String?) -> Void = { snapshot, error in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            timeoutWork?.cancel()
            Task { @MainActor in completion(snapshot, error) }
        }
        let work = DispatchWorkItem {
            finish(nil, Self.snapshotTimeoutMessage)
        }
        timeoutWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: work)

        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(nil, String(localized: "Could not read the authoritative rule snapshot: \(error.sentence) Run “\(AppConstants.helperKickstartCommand)”, then retry."))
        }) as? HelperProtocol else {
            finish(nil, String(localized: "The privileged helper is unavailable. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        guard proxy.getAuthoritativeSnapshot != nil else {
            finish(nil, String(localized: "The running helper does not support authoritative rule snapshots. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        proxy.getAuthoritativeSnapshot?(reply: { data in
            guard !data.isEmpty else {
                finish(nil, String(localized: "The helper returned an empty authoritative rule snapshot. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
                return
            }
            do {
                try RuleTransportBoundary.validateSnapshotBytes(data)
                finish(try SharedRuleBridge.decode(data), nil)
            } catch {
                finish(nil, String(localized: "The helper returned an invalid authoritative rule snapshot: \(error.sentence) Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            }
        })
    }

    func setMode(_ m: AppMode) {
        setMode(m) { _, _ in }
    }

    func setMode(_ m: AppMode, completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let proxy = remote else {
            completion(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        proxy.setMode(rawValue: m.rawValue) { ok, message in
            Task { @MainActor in completion(ok, message) }
        }
    }

    @discardableResult
    func ingestObservationBatch(_ data: Data) -> Bool {
        guard data.count <= InsightsLimits.maxBatchBytes else {
            state?.appendLog(level: "error", message: String(localized: "Insights batch exceeded the transport limit and was dropped by the GUI."))
            return false
        }
        let proxy = connection?.remoteObjectProxyWithErrorHandler { [weak self] error in
            Task { @MainActor in
                self?.state?.appendLog(level: "error",
                                       message: String(localized: "Insights batch transport failed: \(error.sentence)"))
            }
        } as? HelperProtocol
        guard let proxy else {
            state?.appendLog(level: "error", message: String(localized: "Insights batch dropped because the privileged helper is unavailable."))
            return false
        }
        proxy.ingestObservationBatch(observationBatch: data) { [weak self] ok, message in
            guard !ok else { return }
            Task { @MainActor in
                self?.state?.appendLog(level: "error",
                                       message: String(localized: "The helper rejected an insights batch: \(message ?? String(localized: "unknown error"))."))
            }
        }
        return true
    }

    /// Fetches the helper-prepared contact set. This is deliberately a
    /// snapshot read, not a per-flow database query. A missing or stale set is
    /// returned as nil so Alert mode retains its existing ask behavior.
    func insightsContactSnapshot(completion: @MainActor @escaping (InsightsContactSnapshot?) -> Void) {
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ _ in
            Task { @MainActor in completion(nil) }
        }) as? HelperProtocol else {
            completion(nil)
            return
        }
        guard proxy.getInsightsContactSnapshot != nil else {
            completion(nil)
            return
        }
        proxy.getInsightsContactSnapshot? { data, message in
            guard message == nil, !data.isEmpty,
                  let snapshot = try? FreeSnitchWireCodec.decode(InsightsContactSnapshot.self, from: data),
                  (try? snapshot.validate()) != nil else {
                Task { @MainActor in completion(nil) }
                return
            }
            Task { @MainActor in completion(snapshot) }
        }
    }

    /// Always answers exactly once. `remote` swallows transport errors, so a
    /// helper that went away mid-call used to leave this completion uncalled
    /// and the switch showing a value nobody confirmed (#285). A dropped
    /// connection or a helper silent for 10 seconds now ends it as unconfirmed.
    func setInsightsRecordingEnabled(_ enabled: Bool,
                                     completion: @MainActor @escaping (InsightsRecordingChangeResult) -> Void) {
        let connection = self.connection
        InsightsRecordingRequest.run(send: { transportFailed, reply in
            guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
                transportFailed(error.sentence)
            }) as? HelperProtocol else { return false }
            proxy.setInsightsRecordingEnabled(enabled, reply: reply)
            return true
        }, schedule: { seconds, fire in
            let work = DispatchWorkItem(block: fire)
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: work)
            return { work.cancel() }
        }, completion: { result in
            Task { @MainActor in completion(result) }
        })
    }

    /// Bounded Insights read. The request is encoded through the shared wire
    /// codec and byte-capped on both sides; the reply is bounds-checked before
    /// it is decoded and never re-judged for content.
    func insightsReport(_ query: InsightsQuery,
                        completion: @MainActor @escaping (InsightsReport?, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        var timeoutWork: DispatchWorkItem?
        let finish: (InsightsReport?, String?) -> Void = { report, error in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            timeoutWork?.cancel()
            Task { @MainActor in completion(report, error) }
        }
        let work = DispatchWorkItem {
            finish(nil, String(localized: "The helper did not answer the Insights query within 10 seconds."))
        }
        timeoutWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: work)

        guard let data = try? FreeSnitchWireCodec.encode(query), data.count <= InsightsLimits.maxQueryRequestBytes else {
            finish(nil, String(localized: "Could not encode the Insights query within the transport limit."))
            return
        }
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(nil, String(localized: "Could not read Insights: \(error.sentence)"))
        }) as? HelperProtocol else {
            finish(nil, String(localized: "The privileged helper is unavailable."))
            return
        }
        guard proxy.queryInsights != nil else {
            finish(nil, String(localized: "The running helper is too old to answer Insights queries. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        proxy.queryInsights?(request: data, reply: { payload, message in
            if let message, !message.isEmpty {
                finish(nil, message)
                return
            }
            guard !payload.isEmpty else {
                finish(nil, String(localized: "The helper returned an empty Insights report."))
                return
            }
            guard payload.count <= InsightsLimits.maxReportBytes else {
                finish(nil, String(localized: "The helper returned an oversized Insights report: \(payload.count) bytes."))
                return
            }
            do {
                let report = try FreeSnitchWireCodec.decode(InsightsReport.self, from: payload)
                try report.validateBounds(payloadBytes: payload.count)
                finish(report, nil)
            } catch {
                finish(nil, String(localized: "The helper returned an unreadable Insights report: \(error.sentence)"))
            }
        })
    }

    func purgeInsights(completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let proxy = remote else {
            completion(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        proxy.purgeInsights { ok, message in
            Task { @MainActor in completion(ok, message) }
        }
    }

    func addRule(_ rule: Rule) {
        addRule(rule) { _, _ in }
    }

    func addRule(_ rule: Rule, completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let data = try? RuleTransportBoundary.encodeSingleRule(rule) else {
            completion(false, String(localized: "Could not encode the rule within the single-rule transport limits."))
            return
        }
        // `remote` swallows transport errors, so a helper that went away
        // mid-call left this completion uncalled and a remembered alert answer
        // looked saved (#246). The error is reported instead, exactly once.
        RuleSaveRequest.addRule(data, over: connection, describe: { error in
            String(localized: "Could not reach the FreeFirewall helper: \(error.sentence)")
        }, completion: { ok, message in
            Task { @MainActor in completion(ok, message) }
        })
    }

    /// Stores a remembered alert answer. A helper that answers `rememberRule`
    /// adds a hit to a stored rule that decides the same thing instead of
    /// storing a copy; an older one gets `addRule` and stores it as it is.
    func rememberRule(_ rule: Rule, completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let current = connection, current === rememberRuleConnection else {
            addRule(rule, completion: completion)
            return
        }
        guard let data = try? RuleTransportBoundary.encodeSingleRule(rule) else {
            completion(false, String(localized: "Could not encode the rule within the single-rule transport limits."))
            return
        }
        RuleSaveRequest.rememberRule(data, over: connection, describe: { error in
            String(localized: "Could not reach the FreeFirewall helper: \(error.sentence)")
        }, completion: { ok, message in
            Task { @MainActor in completion(ok, message) }
        })
    }

    func reloadRules(_ rules: [Rule], completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let data = try? RuleTransportBoundary.encodeRuleBatch(rules) else {
            completion(false, String(localized: "Could not encode the rule batch within the transport limits."))
            return
        }
        guard let proxy = remote else {
            completion(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        proxy.reloadRules(rulesJSON: data) { ok, message in
            Task { @MainActor in completion(ok, message) }
        }
    }

    func removeRule(id: UUID) {
        removeRule(id: id) { _, _ in }
    }

    func removeRule(id: UUID, completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let proxy = remote else {
            completion(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        proxy.removeRule(idString: id.uuidString) { ok, message in
            Task { @MainActor in completion(ok, message) }
        }
    }

    /// Replaces the helper's stored rules in one transaction. There is no
    /// fallback to cached GUI rules or to a sequence of removals.
    func replaceRules(_ rules: [Rule],
                      expectedRemovedIDs: [UUID],
                      completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let data = try? RuleTransportBoundary.encodeRuleBatch(rules),
              let removedData = try? JSONEncoder().encode(expectedRemovedIDs) else {
            completion(false, String(localized: "Could not encode the rule batch within the transport limits."))
            return
        }
        let lock = NSLock()
        var finished = false
        var timeoutWork: DispatchWorkItem?
        let finish: (Bool, String?) -> Void = { ok, message in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            timeoutWork?.cancel()
            Task { @MainActor in completion(ok, message) }
        }
        // A helper from an older build does not know this request and drops
        // it without answering, so the import must not wait forever (#247).
        let work = DispatchWorkItem {
            finish(false, String(localized: "The helper did not answer the import within 30 seconds. The import may still have finished, so check the rule list before importing again. If nothing changed, the helper may be an older version. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
        }
        timeoutWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 30, execute: work)
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(false, String(localized: "Could not import the rules: \(error.sentence) Run “\(AppConstants.helperKickstartCommand)”, then retry."))
        }) as? HelperProtocol else {
            finish(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        guard proxy.replaceRules != nil else {
            finish(false, String(localized: "The running helper does not support atomic rule replacement. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        proxy.replaceRules?(rulesJSON: data, expectedRemovedIDsJSON: removedData) { ok, message in
            finish(ok, message)
        }
    }

    /// Every stored rule in every profile, for a backup or to show what an
    /// import changes. `state.rules` holds only the active profile's layers,
    /// so a backup made from it left the other profiles out (#247). Unlike
    /// `listRules`, a failure is reported instead of arriving as an empty
    /// list, which would export an empty file or understate an import.
    func allRulesInEveryProfile(completion: @MainActor @escaping ([Rule]?, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        var timeoutWork: DispatchWorkItem?
        let finish: ([Rule]?, String?) -> Void = { rules, error in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            timeoutWork?.cancel()
            Task { @MainActor in completion(rules, error) }
        }
        let retry = String(localized: "Run “\(AppConstants.helperKickstartCommand)”, then retry.")
        let work = DispatchWorkItem {
            finish(nil, String(localized: "The helper did not return the rules within 5 seconds. \(retry)"))
        }
        timeoutWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: work)

        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(nil, String(localized: "Could not read the rules: \(error.sentence) \(retry)"))
        }) as? HelperProtocol else {
            finish(nil, String(localized: "The FreeFirewall helper is not connected. \(retry)"))
            return
        }
        // An empty profile name asks for every profile.
        proxy.listRules(profile: "") { data in
            do {
                try RuleTransportBoundary.validateRuleBatchBytes(data)
                finish(try FreeSnitchWireCodec.decode([Rule].self, from: data), nil)
            } catch {
                finish(nil, String(localized: "The helper returned rules that could not be read: \(error.sentence) \(retry)"))
            }
        }
    }

    func listRules(profile: String = "", completion: @MainActor @escaping ([Rule]) -> Void) {
        remote?.listRules(profile: profile) { data in
            let rules = (try? FreeSnitchWireCodec.decode([Rule].self, from: data)) ?? []
            Task { @MainActor in completion(rules) }
        }
    }

    /// A source that could not start comes back in the reply; the status
    /// carries it from then on, so fetch that now instead of at the next ping
    /// (#254).
    func startMonitoring() {
        remote?.startMonitoring { [weak self] ok, message in
            if !ok {
                PSLog.error(PSLog.app, "monitoring started without \(public: message ?? "a data source")")
            }
            Task { @MainActor in self?.refreshStatus() }
        }
    }

    /// The helper downloads every enabled list and answers when it is done, so
    /// this is the call that can say a refresh finished, and why it did not
    /// (#135). Whether a list is enabled stays a profile command: the helper
    /// derives that flag from the active profile's selection, so a second
    /// writer here would only be overwritten.
    func refreshBlocklists(completion: @MainActor @escaping (Bool, String?) -> Void) {
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            Task { @MainActor in
                completion(false, String(localized: "Could not reach the privileged helper: \(error.sentence)"))
            }
        }) as? HelperProtocol else {
            completion(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        // A helper that has the outcome call says which lists failed, so the
        // message is built here in the app's language (#505). Any other
        // helper gets the call every version has and answers in English: an
        // NSXPC proxy claims every optional method of the local interface,
        // and a helper without this one drops the request without ever
        // answering, which would leave Refresh Lists running for good.
        if Self.helperAnswersRefreshOutcome(current: connection, confirmed: refreshOutcomeConnection), let outcome = proxy.refreshBlocklistsOutcome {
            outcome { data, message in
                Task { @MainActor in
                    guard let result = try? FreeSnitchWireCodec.decode(BlocklistRefreshOutcome.self, from: data) else {
                        completion(false, message ?? String(localized: "The helper did not say why the download failed."))
                        return
                    }
                    completion(result.isComplete, result.localizedFailureMessage)
                }
            }
            return
        }
        proxy.refreshBlocklists { ok, message in
            Task { @MainActor in completion(ok, message) }
        }
    }

    /// Only a helper whose status, on this very connection, said it has
    /// `refreshBlocklistsOutcome` is asked for it. The version label is no
    /// proof: two builds can carry the same one, and a helper without the
    /// call would leave the app waiting.
    nonisolated static func helperAnswersRefreshOutcome(current: AnyObject?, confirmed: AnyObject?) -> Bool {
        guard let current else { return false }
        return current === confirmed
    }

    /// The IP and CIDR feeds and what they block now (#209). A helper too old
    /// to answer says so rather than showing an empty list.
    func listIPFeeds(completion: @MainActor @escaping (IPFeedsReport?, String?) -> Void) {
        ipFeedsCall(timeout: 15, completion: completion) { proxy, reply in
            guard proxy.listIPFeeds != nil else { return false }
            proxy.listIPFeeds?(reply: reply)
            return true
        }
    }

    /// Turns one feed on or off. The helper downloads the enabled feeds and
    /// hands the new set to pf before it answers.
    func setIPFeedEnabled(_ id: UUID, enabled: Bool,
                          completion: @MainActor @escaping (IPFeedsReport?, String?) -> Void) {
        // The helper downloads every enabled feed before it answers, and one
        // feed may take up to its 30-second request timeout.
        ipFeedsCall(timeout: 120, completion: completion) { proxy, reply in
            guard proxy.setIPFeedEnabled != nil else { return false }
            proxy.setIPFeedEnabled?(idString: id.uuidString, enabled: enabled, reply: reply)
            return true
        }
    }

    /// A helper that takes the request and never answers must not leave the
    /// switch disabled on "Downloading…": the first of the answer, the
    /// transport error and the timeout wins, and the others are dropped.
    private func ipFeedsCall(timeout: TimeInterval,
                             completion done: @MainActor @escaping (IPFeedsReport?, String?) -> Void,
                             _ invoke: (HelperProtocol, @escaping (Data, String?) -> Void) -> Bool) {
        var finished = false
        let completion: @MainActor (IPFeedsReport?, String?) -> Void = { report, error in
            guard !finished else { return }
            finished = true
            done(report, error)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
            MainActor.assumeIsolated {
                completion(nil, String(localized: "The helper did not answer within \(Int(timeout)) seconds."))
            }
        }
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            Task { @MainActor in
                completion(nil, String(localized: "Could not reach the privileged helper: \(error.sentence)"))
            }
        }) as? HelperProtocol else {
            completion(nil, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        let sent = invoke(proxy) { data, error in
            Task { @MainActor in
                if let error {
                    completion(nil, error)
                    return
                }
                guard let report = try? FreeSnitchWireCodec.decode(IPFeedsReport.self, from: data) else {
                    completion(nil, String(localized: "The helper's answer could not be read."))
                    return
                }
                completion(report, nil)
            }
        }
        if !sent {
            completion(nil, String(localized: "The running helper is too old to manage IP feeds. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
        }
    }

    /// Enforcement only counts once the helper says it took. The UI stays in a
    /// pending state until then, and a refusal, a transport failure or a helper
    /// that never answers puts the toggle back where reality is, with the
    /// reason attached (#80).
    /// One bounded page of a blocklist's entries. The GUI never asks for a
    /// whole list, and a helper too old to answer says so rather than hanging
    /// (#79).
    func queryBlocklistEntries(_ query: BlocklistEntryQuery,
                               completion: @MainActor @escaping (BlocklistEntryPage?, String?) -> Void) {
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            Task { @MainActor in
                completion(nil, String(localized: "Could not reach the privileged helper: \(error.sentence)"))
            }
        }) as? HelperProtocol else {
            completion(nil, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        guard proxy.queryBlocklistEntries != nil else {
            completion(nil, String(localized: "The running helper is too old to list blocklist entries. Run “\(AppConstants.helperKickstartCommand)”, then retry."))
            return
        }
        guard let payload = try? FreeSnitchWireCodec.encode(query.bounded()) else {
            completion(nil, String(localized: "The blocklist query could not be encoded."))
            return
        }
        proxy.queryBlocklistEntries?(request: payload) { data, error in
            Task { @MainActor in
                if let error {
                    completion(nil, error)
                    return
                }
                guard let page = try? FreeSnitchWireCodec.decode(BlocklistEntryPage.self, from: data) else {
                    completion(nil, String(localized: "The helper's answer could not be read."))
                    return
                }
                completion(page, nil)
            }
        }
    }

    func setEnforcementEnabled(_ enabled: Bool) {
        let request = UUID()
        enforcementRequestID = request
        state?.enforcementChangePending = true
        state?.enforcementFailure = nil
        // A privileged pf install plus a DNS proxy start is not instant, but it
        // is not minutes either. Without this, a helper that dies mid-request
        // leaves the toggle disabled and pending forever.
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.enforcementTimeout) { [weak self] in
            guard let self, self.enforcementRequestID == request else { return }
            self.failEnforcement(request: request,
                                 enabled: enabled,
                                 message: String(localized: "The helper did not answer within \(Int(Self.enforcementTimeout)) seconds."))
        }
        // A transport failure has to roll the UI back too, otherwise the toggle
        // claims enforcement that no daemon ever heard about.
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ [weak self] error in
            Task { @MainActor in
                self?.failEnforcement(request: request,
                                      enabled: enabled,
                                      message: String(localized: "The change never reached the helper: \(error.localizedDescription)"))
            }
        }) as? HelperProtocol else {
            failEnforcement(request: request,
                            enabled: enabled,
                            message: String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        proxy.setEnforcementEnabled(enabled) { [weak self] ok, message in
            Task { @MainActor in
                guard let self, self.enforcementRequestID == request else { return }
                guard ok else {
                    self.failEnforcement(request: request,
                                         enabled: enabled,
                                         message: message ?? String(localized: "The helper refused the change."))
                    return
                }
                self.enforcementRequestID = UUID()
                self.state?.enforcementChangeSucceeded()
                // Ask what actually happened rather than trusting the reply.
                self.refreshStatus()
            }
        }
    }

    private static let enforcementTimeout: TimeInterval = 12

    /// Flips "Use FreeFirewall for this Mac's DNS" (#160). It waits as long as
    /// an enforcement change, since pointing the Mac at the proxy first waits
    /// for the proxy to answer a test lookup.
    func setSystemDNSEnabled(_ enabled: Bool, completion: @MainActor @escaping (Bool, String?) -> Void) {
        changeSetting(to: enabled, call: { $0.setSystemDNSEnabled }, completion: completion)
    }

    /// Flips DNS rebind protection (#852).
    func setRebindProtectionEnabled(_ enabled: Bool, completion: @MainActor @escaping (Bool, String?) -> Void) {
        changeSetting(to: enabled, call: { $0.setRebindProtectionEnabled }, completion: completion)
    }

    /// Sets the backup DNS over HTTPS server, or removes it with an empty URL
    /// (#899).
    func setDoHBackup(url: String, completion: @MainActor @escaping (Bool, String?) -> Void) {
        changeSetting(to: url, call: { $0.setDoHBackup }, completion: completion)
    }

    /// How often the blocklists are downloaded again (#869).
    func setBlocklistRefreshInterval(hours: Int, completion: @MainActor @escaping (Bool, String?) -> Void) {
        changeSetting(to: hours, call: { $0.setBlocklistRefreshInterval }, completion: completion)
    }

    private typealias SettingCall<Value> = (Value, @escaping (Bool, String?) -> Void) -> Void

    /// Sends one setting to the helper. Answers exactly once: with the
    /// helper's reply, a transport failure, or after the wait above.
    private func changeSetting<Value>(to value: Value, call: (HelperProtocol) -> SettingCall<Value>?,
                                      completion: @MainActor @escaping (Bool, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        let finish: (Bool, String?) -> Void = { ok, message in
            lock.lock()
            if finished { lock.unlock(); return }
            finished = true
            lock.unlock()
            Task { @MainActor in completion(ok, message) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + Self.enforcementTimeout) {
            finish(false, String(localized: "The helper did not answer within \(Int(Self.enforcementTimeout)) seconds."))
        }
        guard let proxy = connection?.remoteObjectProxyWithErrorHandler({ error in
            finish(false, String(localized: "The change never reached the helper: \(error.localizedDescription)"))
        }) as? HelperProtocol, let set = call(proxy) else {
            finish(false, String(localized: "The FreeFirewall helper is not connected."))
            return
        }
        set(value, finish)
    }

    /// The helper rolled back, so the UI must not keep claiming enforcement.
    private func failEnforcement(request: UUID, enabled: Bool, message: String) {
        guard enforcementRequestID == request else { return }
        enforcementRequestID = UUID()
        state?.appendLog(level: "error", message: String(localized: "Enforcement change failed: \(message)"))
        state?.enforcementChangeFailed(revertingTo: !enabled, message: message)
    }

    /// Tells the helper which denies the network extension enforces (#181). A
    /// pf failure shows in the helper's status, so the answer is not needed.
    func setExtensionDenies(_ denies: Set<ExtensionHeldDeny>) {
        guard let data = try? FreeSnitchWireCodec.encode(denies) else { return }
        remote?.setExtensionDenies?(data) { _, _ in }
    }

    func installPF() {
        remote?.installPF { _, _ in }
    }

    func uninstallPF() {
        remote?.uninstallPF { _, _ in }
    }
}

final class HelperEventReceiver: NSObject, HelperClientProtocol {
    weak var state: AppState?
    init(state: AppState?) { self.state = state }

    func notifyConnection(connectionJSON: Data) {
        guard let conns = try? FreeSnitchWireCodec.decode([Connection].self, from: connectionJSON) else { return }
        Task { @MainActor in self.state?.updateConnections(conns) }
    }

    func notifyTraffic(sampleJSON: Data) {
        guard let sample = try? FreeSnitchWireCodec.decode(TrafficSample.self, from: sampleJSON) else { return }
        Task { @MainActor in self.state?.appendSample(sample) }
    }

    func notifyProcessUsage(usageJSON: Data) {
        guard let usages = try? FreeSnitchWireCodec.decode([ProcessUsage].self, from: usageJSON) else { return }
        Task { @MainActor in self.state?.updateProcessUsages(usages) }
    }

    func notifyAlert(connectionJSON: Data, reply: @escaping (Bool, Bool) -> Void) {
        guard let conn = try? FreeSnitchWireCodec.decode(Connection.self, from: connectionJSON) else { reply(true, false); return }
        Task { @MainActor in self.state?.presentAlert(for: conn, reply: reply) }
    }

    func notifyLog(level: String, message: String) {
        Task { @MainActor in
            // A round of list downloads finished (#513). It comes after every
            // round, so it is not an activity log line.
            if message == AppConstants.blocklistsDownloadedLogMessage {
                // The next download moved with it (#869).
                self.state?.helper.refreshStatus()
            }
            if ProfileClient.shared.takeBlocklistDownloadSignal(message) { return }
            self.state?.appendLog(level: level, message: message,
                                  namesHistory: RecentActivityHistoryDelete.namesHistory(helperLevel: level))
            // A profile switch changes which rules are enforced. Refresh from
            // the helper-owned snapshot instead of assuming the cached set is
            // still correct, and refresh the profile view model with it.
            if message == AppConstants.profilePolicyChangedLogMessage {
                self.state?.syncSharedRules()
                ProfileClient.shared.refresh()
            }
            // An automatic switch failed or recovered (#269): only the
            // profile view needs to catch up, no rule changed.
            if message == AppConstants.profileNetworkSwitchStateChangedLogMessage {
                ProfileClient.shared.refresh()
            }
            // Rules learned their app's signing team (#364): the extension
            // needs the policy that carries it.
            if message == AppConstants.ruleSigningTeamsLearnedLogMessage {
                self.state?.syncSharedRules()
            }
        }
    }
}
