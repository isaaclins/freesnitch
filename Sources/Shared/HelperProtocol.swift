import Foundation

@objc public protocol HelperProtocol {
    /// The build of the running helper process, not the build on disk.
    func getVersion(reply: @escaping (String) -> Void)
    /// Restarts the helper with `launchctl kickstart -k` when the running
    /// process is older than the installed bundle, so an in-place update stops
    /// leaving a stale root daemon behind. Optional because a helper from
    /// before #36 does not have it; callers must fall back to telling the user
    /// the privileged command instead of unregistering anything.
    @objc optional func restartForUpdate(reply: @escaping (Bool, String?) -> Void)
    func getStatus(reply: @escaping (Data) -> Void)
    func setMode(rawValue: String, reply: @escaping (Bool, String?) -> Void)

    func reloadRules(rulesJSON: Data, reply: @escaping (Bool, String?) -> Void)
    func addRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void)
    func removeRule(idString: String, reply: @escaping (Bool, String?) -> Void)
    /// Stores a remembered alert answer from the app's alert window. Like
    /// `addRule`, except that a rule already stored that decides the same
    /// thing counts one more hit instead of a copy being stored, decided
    /// inside the helper's own transaction so a stale copy held by the app
    /// never overwrites a newer rule. Optional because a helper from before
    /// it drops the request unanswered, so the app asks only a helper whose
    /// status sets `answersRememberRule`.
    @objc optional func rememberRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void)
    /// Optional so an already-running older helper can answer other requests;
    /// clients must refuse policy sync when this getter is absent.
    @objc optional func getAuthoritativeSnapshot(reply: @escaping (Data) -> Void)
    /// Atomic replacement for the GUI import path. Older helpers do not have a
    /// safe replacement operation, so the GUI reports that rather than doing a
    /// sequence of stale-prone removals. `expectedRemovedIDsJSON` is a JSON
    /// array of the rule IDs the user was told the import deletes or moves
    /// (`RuleImportPlan.confirmedIDs`); the helper refuses the import when its
    /// own plan would take away anything else (#247).
    @objc optional func replaceRules(rulesJSON: Data, expectedRemovedIDsJSON: Data, reply: @escaping (Bool, String?) -> Void)
    /// The import request apps sent before #300 added the confirmed IDs. The
    /// helper keeps answering it so an app that is still running from before an
    /// update gets a refusal it shows the user, instead of a request the helper
    /// silently drops while that app waits with no timeout (#344). It never
    /// imports anything: that request cannot say what the user agreed to delete.
    /// The Swift name differs so it cannot be called by mistake.
    @objc(replaceRulesWithRulesJSON:reply:)
    optional func legacyReplaceRules(rulesJSON: Data, reply: @escaping (Bool, String?) -> Void)
    func listRules(profile: String, reply: @escaping (Data) -> Void)

    func startMonitoring(reply: @escaping (Bool, String?) -> Void)
    /// Turns the enforcing parts on/off: the pf anchor and the DNS proxy.
    /// Off by default. FreeFirewall observes until the user opts in.
    func setEnforcementEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void)
    func stopMonitoring(reply: @escaping (Bool, String?) -> Void)
    func currentConnections(reply: @escaping (Data) -> Void)
    func currentTrafficSample(reply: @escaping (Data) -> Void)
    func currentProcessUsage(reply: @escaping (Data) -> Void)

    func enableBlocklist(idString: String, enabled: Bool, reply: @escaping (Bool, String?) -> Void)
    func listBlocklists(reply: @escaping (Data) -> Void)
    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void)
    /// The same refresh, answered with an encoded `BlocklistRefreshOutcome`
    /// so the app can say what failed in its own language (#505). A helper
    /// without it drops the call unanswered, so the app asks only a helper
    /// whose status sets `answersRefreshOutcome`, and any other one gets
    /// `refreshBlocklists` and its English text.
    @objc optional func refreshBlocklistsOutcome(reply: @escaping (Data, String?) -> Void)
    /// One bounded page of a blocklist's entries, searched in the helper.
    /// Optional so an older helper simply does not answer it rather than
    /// breaking the connection (#79).
    @objc optional func queryBlocklistEntries(request: Data, reply: @escaping (Data, String?) -> Void)
    /// The IP and CIDR feeds and what they block right now, as an encoded
    /// `IPFeedsReport`. Optional because a helper from before #209 does not
    /// have it; callers say so instead of showing an empty list.
    @objc optional func listIPFeeds(reply: @escaping (Data, String?) -> Void)
    /// Turns one IP or CIDR feed on or off, downloads the enabled feeds again
    /// and answers with the resulting `IPFeedsReport` once the new set has been
    /// handed to pf (#209).
    @objc optional func setIPFeedEnabled(idString: String, enabled: Bool, reply: @escaping (Data, String?) -> Void)
    @objc optional func getDoHUpstream(reply: @escaping (String) -> Void)
    func setDoHUpstream(url: String, reply: @escaping (Bool, String?) -> Void)

    /// The denies for every app the network extension is filtering with, as an
    /// encoded `[ExtensionHeldDeny]`; empty when it is not filtering (#181).
    /// pf then leaves it the ones it would apply too widely. Optional because
    /// older helpers do not have it; one that does not drops the call and
    /// keeps every deny in pf.
    @objc optional func setExtensionDenies(_ deniesJSON: Data, reply: @escaping (Bool, String?) -> Void)

    func installPF(reply: @escaping (Bool, String?) -> Void)
    func uninstallPF(reply: @escaping (Bool, String?) -> Void)
    func flushAll(reply: @escaping (Bool, String?) -> Void)

    func recentBlocked(limit: Int, reply: @escaping (Data) -> Void)
    func recentDenied(limit: Int, reply: @escaping (Data) -> Void)

    func ingestObservationBatch(observationBatch: Data, reply: @escaping (Bool, String?) -> Void)
    /// Bounded, paginated Insights read. Optional because a helper from before
    /// this feature does not have it; the GUI reports that rather than
    /// pretending it has no data. The reply carries an encoded `InsightsReport`
    /// and an error string, never both.
    @objc optional func queryInsights(request: Data, reply: @escaping (Data, String?) -> Void)
    /// One bounded profile command in, one whole profile snapshot out. Profile
    /// state is helper-owned, so the GUI never merges cached fragments.
    /// Optional because a helper predating profiles does not answer it, and the
    /// GUI must degrade rather than claim profiles are broken.
    @objc optional func handleProfileCommand(request: Data, reply: @escaping (Data, String?) -> Void)
    /// A bounded, in-memory prepared set for first-contact classification.
    /// The helper refreshes it off the verdict path; unavailable or stale data
    /// is an error so Alert mode keeps asking.
    @objc optional func getInsightsContactSnapshot(reply: @escaping (Data, String?) -> Void)
    /// Registers a connection alert the calling app is already presenting, so
    /// a process that does not own the extension's callback connection can see
    /// and answer it. The reply is deliberately long-lived: it carries the
    /// resolution and arrives when the alert is answered, withdrawn, or
    /// expires. The registry clamps that to less than the flow's own ask
    /// timeout, so this can never hold a flow longer than it already waits.
    /// Only the app may call it; the CLI is refused, exactly as it is refused
    /// notification-client status.
    @objc optional func registerPendingAlert(descriptor: Data, reply: @escaping (Data, String?) -> Void)
    /// The registering app answered the alert itself. This claims the entry so
    /// a later CLI answer is told the app already answered it.
    @objc optional func withdrawPendingAlert(idString: String, reply: @escaping (Bool, String?) -> Void)
    /// The pending alerts that can be answered right now, plus whether an app
    /// is attached at all. An empty list is never returned without a reason.
    @objc optional func listPendingAlerts(reply: @escaping (Data, String?) -> Void)
    /// Answers one pending alert exactly once and, when asked to remember,
    /// stores the rule through the same validated policy path as every other
    /// rule. An id that expired, was already answered, or never existed comes
    /// back with its specific state, not a generic failure.
    @objc optional func answerPendingAlert(request: Data, reply: @escaping (Data, String?) -> Void)

    /// "Use FreeFirewall for this Mac's DNS" (#160). Saved in the helper; while
    /// it and enforcement are on, the Mac's network DNS points at the proxy.
    /// Optional because older helpers do not have it; the status says whether
    /// one does (`HelperStatus.systemDNS`).
    @objc optional func setSystemDNSEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void)

    /// DNS rebind protection (#852). Optional because older helpers do not
    /// have it; the status says whether one does (`rebindProtection`).
    @objc optional func setRebindProtectionEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void)

    /// Sets the backup DNS over HTTPS server (#899); an empty URL removes it.
    /// Optional because older helpers do not have it; the status says whether
    /// one does, and which server is set (`HelperStatus.dohBackup`).
    @objc optional func setDoHBackup(url: String, reply: @escaping (Bool, String?) -> Void)

    /// How often the domain lists and address feeds are downloaded again
    /// (#869), one of `BlocklistSchedule.choices`. Optional because older
    /// helpers do not have it; the status says whether one does
    /// (`HelperStatus.blocklistSchedule`).
    @objc optional func setBlocklistRefreshInterval(hours: Int, reply: @escaping (Bool, String?) -> Void)

    func getInsightsRecordingEnabled(reply: @escaping (Bool) -> Void)
    func setInsightsRecordingEnabled(_ enabled: Bool, reply: @escaping (Bool, String?) -> Void)
    func purgeInsights(reply: @escaping (Bool, String?) -> Void)
}

@objc public protocol HelperClientProtocol {
    func notifyConnection(connectionJSON: Data)
    func notifyTraffic(sampleJSON: Data)
    func notifyProcessUsage(usageJSON: Data)
    func notifyAlert(connectionJSON: Data, reply: @escaping (Bool, Bool) -> Void)
    func notifyLog(level: String, message: String)
}

public enum HelperBridge {
    public static let machServiceName = AppConstants.xpcMachServiceName
    /// What an app from before #300 is told when it sends the old import
    /// request to a newer helper. The older app shows this text as is (#344).
    public static let legacyImportRefusal = "FreeFirewall was updated. Quit and reopen FreeFirewall, then import the rules again. Nothing was imported."

    public static func remoteInterface() -> NSXPCInterface {
        let iface = NSXPCInterface(with: HelperProtocol.self)
        return iface
    }
    public static func exportedInterface() -> NSXPCInterface {
        let iface = NSXPCInterface(with: HelperClientProtocol.self)
        return iface
    }
}
