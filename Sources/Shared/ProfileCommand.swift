import Foundation

/// One bounded request/response pair for everything the GUI needs to do with
/// profiles. A single XPC entry point keeps the privileged surface small and
/// keeps the helper's protocol change to one optional method.
public enum ProfileCommand: Codable, Sendable {
    case snapshot
    case createProfile(name: String, mode: AppMode, icon: String)
    case updateProfile(Profile)
    case deleteProfile(name: String)
    case setActiveProfile(name: String)
    case undoSwitch
    /// With `onlyIfActive`, `profileName` is the profile the app showed as
    /// active: the helper writes only if it still is, and refuses with a
    /// message otherwise (#552). Optional so an older app's request, which
    /// lacks it, still decodes and means the named profile.
    case setBlocklistEnabled(blocklistID: UUID, profileName: String, enabled: Bool, onlyIfActive: Bool? = nil)
    case addCustomBlocklist(name: String, url: String, profileName: String?)
    case updateBlocklistURL(blocklistID: UUID, url: String)
    case removeBlocklist(blocklistID: UUID)
    /// A list with no source, whose entries are typed rather than downloaded.
    case addLocalBlocklist(name: String, domains: [String], profileName: String?)
    case renameBlocklist(blocklistID: UUID, name: String)
    /// Hand edits, which survive a refresh of the list's source (#97).
    case addBlocklistEntries(blocklistID: UUID, domains: [String])
    case removeBlocklistEntries(blocklistID: UUID, domains: [String])
    case resetBlocklistEntries(blocklistID: UUID)
    case refreshBlocklists
    case bindCurrentNetwork(profileName: String)
    case unbindNetwork(gatewayMAC: String)
}

/// A complete view of profile state. Every command answers with the same
/// shape, so the GUI never has to reconcile partial updates.
public struct ProfileSnapshot: Codable, Sendable {
    public var profiles: [Profile]
    public var activeProfile: String
    public var alwaysRuleCount: Int
    public var activeProfileRuleCount: Int
    public var blocklists: [BlocklistInfo]
    public var selectedBlocklistIDs: Set<UUID>
    public var bindings: [ProfileNetworkBinding]
    public var currentGatewayMAC: String?
    public var notice: ProfileSwitchNotice?
    public var canUndo: Bool
    /// An automatic switch for this network that failed and is being retried.
    public var pendingNetworkSwitch: PendingNetworkSwitch?
    /// Why no gateway MAC is visible, when reading it failed.
    public var gatewayReadProblem: ProfileProblem?

    public init(profiles: [Profile],
                activeProfile: String,
                alwaysRuleCount: Int,
                activeProfileRuleCount: Int,
                blocklists: [BlocklistInfo],
                selectedBlocklistIDs: Set<UUID>,
                bindings: [ProfileNetworkBinding],
                currentGatewayMAC: String?,
                notice: ProfileSwitchNotice?,
                canUndo: Bool,
                pendingNetworkSwitch: PendingNetworkSwitch? = nil,
                gatewayReadProblem: ProfileProblem? = nil) {
        self.profiles = profiles
        self.activeProfile = activeProfile
        self.alwaysRuleCount = alwaysRuleCount
        self.activeProfileRuleCount = activeProfileRuleCount
        self.blocklists = blocklists
        self.selectedBlocklistIDs = selectedBlocklistIDs
        self.bindings = bindings
        self.currentGatewayMAC = currentGatewayMAC
        self.notice = notice
        self.canUndo = canUndo
        self.pendingNetworkSwitch = pendingNetworkSwitch
        self.gatewayReadProblem = gatewayReadProblem
    }

    /// True when the current network is already bound to the active profile,
    /// which is what the "use this here" control reflects.
    public var currentNetworkIsBoundToActiveProfile: Bool {
        guard let mac = currentGatewayMAC else { return false }
        return bindings.contains { $0.gatewayMAC == mac && $0.profileName == activeProfile }
    }
}

public enum ProfileTransportBoundary {
    public static let maximumRequestBytes = 64 * 1024
    public static let maximumResponseBytes = 1024 * 1024

    public enum BoundsError: Error, LocalizedError, Equatable, Sendable {
        case requestTooLarge(bytes: Int, maximum: Int)
        case responseTooLarge(bytes: Int, maximum: Int)

        public var errorDescription: String? {
            switch self {
            case .requestTooLarge(let bytes, let maximum):
                return String(localized: "The profile request is \(bytes) bytes, above the \(maximum)-byte limit.")
            case .responseTooLarge(let bytes, let maximum):
                return String(localized: "The profile response is \(bytes) bytes, above the \(maximum)-byte limit.")
            }
        }
    }

    public static func validateRequestBytes(_ data: Data) throws {
        guard data.count <= maximumRequestBytes else {
            throw BoundsError.requestTooLarge(bytes: data.count, maximum: maximumRequestBytes)
        }
    }

    public static func validateResponseBytes(_ data: Data) throws {
        guard data.count <= maximumResponseBytes else {
            throw BoundsError.responseTooLarge(bytes: data.count, maximum: maximumResponseBytes)
        }
    }

    public static func encodeRequest(_ command: ProfileCommand) throws -> Data {
        let data = try FreeSnitchWireCodec.encode(command)
        try validateRequestBytes(data)
        return data
    }

    public static func decodeRequest(_ data: Data) throws -> ProfileCommand {
        try validateRequestBytes(data)
        return try FreeSnitchWireCodec.decode(ProfileCommand.self, from: data)
    }

    public static func encodeResponse(_ snapshot: ProfileSnapshot) throws -> Data {
        let data = try FreeSnitchWireCodec.encode(snapshot)
        try validateResponseBytes(data)
        return data
    }

    public static func decodeResponse(_ data: Data) throws -> ProfileSnapshot {
        try validateResponseBytes(data)
        return try FreeSnitchWireCodec.decode(ProfileSnapshot.self, from: data)
    }
}

/// Executes profile commands against the store. The helper owns one instance;
/// the test harness builds one directly, so the shipping logic is what is
/// tested rather than a copy.
public final class ProfileCommandService: @unchecked Sendable {
    private let store: RuleStore
    private let coordinator: ProfileCoordinator
    private let lock = NSLock()
    private var lastNotice: ProfileSwitchNotice?

    /// Called after a change that alters which deny lists apply. The helper
    /// wires this to its existing blocklist refresh.
    public var onBlocklistsChanged: (() -> Void)?
    /// Called after a hand edit to a list's entries. Separate from
    /// `onBlocklistsChanged` because it must not trigger a download: the stored
    /// entries are already correct, and what needs rebuilding is the set the
    /// DNS proxy matches against (#97).
    public var onBlocklistEntriesChanged: (() -> Void)?
    /// Called after the active policy changed, so the helper can republish the
    /// authoritative snapshot. It affects new flows only; nothing here touches
    /// an established connection.
    public var onPolicyChanged: ((ProfilePolicy) -> Void)?

    public init(store: RuleStore, coordinator: ProfileCoordinator) {
        self.store = store
        self.coordinator = coordinator
        coordinator.onSwitch = { [weak self] result in
            guard let self else { return }
            self.lock.lock()
            self.lastNotice = result.notice
            self.lock.unlock()
            if result.policy.appliedBlocklistsChanged { self.onBlocklistsChanged?() }
            self.onPolicyChanged?(result.policy)
        }
    }

    public func handle(requestData: Data) -> (Data, String?) {
        do {
            let command = try ProfileTransportBoundary.decodeRequest(requestData)
            let snapshot = try execute(command)
            return (try ProfileTransportBoundary.encodeResponse(snapshot), nil)
        } catch {
            return (Data(), error.localizedDescription)
        }
    }

    @discardableResult
    public func execute(_ command: ProfileCommand) throws -> ProfileSnapshot {
        switch command {
        case .snapshot:
            break
        case .createProfile(let name, let mode, let icon):
            // A new profile inherits every Always rule immediately because
            // layering is computed, not copied. Nothing is duplicated here.
            _ = try store.createProfile(name: name, mode: mode, icon: icon)
        case .updateProfile(let profile):
            publish(try store.updateProfileAndReadActivePolicy(profile).activePolicy)
        case .deleteProfile(let name):
            publish(try store.deleteProfileAndReadActivePolicy(name: name).activePolicy)
        case .setActiveProfile(let name):
            _ = try coordinator.activate(profileName: name, reason: .user)
        case .undoSwitch:
            _ = try coordinator.undoLastSwitch()
        case .setBlocklistEnabled(let id, let profileName, let enabled, let onlyIfActive):
            if onlyIfActive == true {
                try store.setBlocklistEnabledForActiveProfile(id: id, enabled: enabled,
                                                              expectedProfileName: profileName)
            } else {
                try store.setBlocklistEnabled(id: id, profileName: profileName, enabled: enabled)
            }
            onBlocklistsChanged?()
        case .addCustomBlocklist(let name, let url, let profileName):
            _ = try store.addCustomBlocklist(name: name, url: url, profileName: profileName)
            onBlocklistsChanged?()
        case .updateBlocklistURL(let id, let url):
            _ = try store.updateBlocklistURL(id: id, url: url)
            onBlocklistsChanged?()
        case .removeBlocklist(let id):
            try store.deleteBlocklist(id: id)
            onBlocklistsChanged?()
        case .addLocalBlocklist(let name, let domains, let profileName):
            _ = try store.addLocalBlocklist(name: name, domains: domains, profileName: profileName)
            onBlocklistsChanged?()
        case .renameBlocklist(let id, let name):
            _ = try store.renameBlocklist(id: id, name: name)
        case .addBlocklistEntries(let id, let domains):
            _ = try store.addBlocklistEntries(id: id, domains: domains)
            onBlocklistEntriesChanged?()
        case .removeBlocklistEntries(let id, let domains):
            _ = try store.removeBlocklistEntries(id: id, domains: domains)
            onBlocklistEntriesChanged?()
        case .resetBlocklistEntries(let id):
            try store.clearBlocklistEdits(id: id)
            onBlocklistsChanged?()
        case .refreshBlocklists:
            onBlocklistsChanged?()
        case .bindCurrentNetwork(let profileName):
            _ = try coordinator.bindCurrentNetwork(toProfile: profileName)
        case .unbindNetwork(let gatewayMAC):
            try coordinator.unbindNetwork(gatewayMAC: gatewayMAC)
        }
        return try snapshot()
    }

    public func snapshot() throws -> ProfileSnapshot {
        let policy = try store.activeProfilePolicy()
        lock.lock()
        let notice = lastNotice
        lock.unlock()
        return ProfileSnapshot(
            profiles: try store.profiles(),
            activeProfile: policy.profile.name,
            alwaysRuleCount: policy.alwaysRules.filter(\.enabled).count,
            activeProfileRuleCount: policy.activeProfileRuleCount,
            blocklists: try store.allBlocklists(forProfile: policy.profile.name),
            selectedBlocklistIDs: policy.selectedBlocklistIDs,
            bindings: store.allNetworkBindings(),
            currentGatewayMAC: coordinator.currentGatewayMAC,
            notice: notice,
            canUndo: coordinator.canUndo,
            pendingNetworkSwitch: coordinator.pendingNetworkSwitch,
            gatewayReadProblem: coordinator.gatewayReadProblem
        )
    }

    /// Publishes the policy read in the same transaction as the change, so
    /// there is no read after the commit that could fail and leave the change
    /// saved but never enforced (#517).
    private func publish(_ policy: ProfilePolicy?) {
        guard let policy else { return }
        // A new mode, name or icon says nothing about the lists, and
        // downloading them all for it kept the helper busy (#859).
        if policy.appliedBlocklistsChanged { onBlocklistsChanged?() }
        onPolicyChanged?(policy)
    }
}
