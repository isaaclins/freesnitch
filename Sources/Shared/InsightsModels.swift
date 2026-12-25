import Foundation

public enum InsightsValidationError: Error, LocalizedError, Sendable {
    case unsupportedVersion(Int)
    case tooManyObservations(Int)
    case tooManyMappings(Int)
    case oversizedPayload(Int)
    case invalidField(String)
    case tooManyRows(Int)
    case tooManyContacts(Int)
    case invalidContactSnapshot(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedVersion(let version): return String(localized: "unsupported insights schema version \(version)")
        case .tooManyObservations(let count): return String(localized: "too many insights observations: \(count)")
        case .tooManyMappings(let count): return String(localized: "too many insights DNS mappings: \(count)")
        case .oversizedPayload(let count): return String(localized: "insights payload is too large: \(count) bytes")
        case .invalidField(let field): return String(localized: "invalid insights field: \(field)")
        case .tooManyRows(let count): return String(localized: "insights report contains too many rows: \(count)")
        case .tooManyContacts(let count): return String(localized: "insights contact snapshot contains too many contacts: \(count)")
        case .invalidContactSnapshot(let field): return String(localized: "invalid insights contact snapshot: \(field)")
        }
    }
}

public enum InsightsLimits {
    public static let schemaVersion = 1
    public static let maxBatchCount = 256
    public static let maxDNSMappingCount = 256
    public static let maxBatchBytes = 256 * 1024
    public static let maxBundleIDLength = 256
    public static let maxPathLength = 4096
    public static let maxNameLength = 256
    public static let maxHostLength = 253
    public static let maxIPAddressLength = 45
    public static let maxProtocolLength = 32
    public static let rawRetention: TimeInterval = 14 * 24 * 60 * 60
    public static let rollupRetentionDays = 365
    public static let maxDNSMappingLifetime: TimeInterval = 7 * 24 * 60 * 60
    /// The most the Insights database file may take on disk (#228). The age
    /// limits above keep 14 days of raw events and a year of rollups, but
    /// nothing bounded how much a busy Mac records inside those windows.
    /// SQLite refuses to grow the file past this, and the store drops its
    /// oldest history once it is nine tenths full, so recording keeps going.
    public static let maxDatabaseBytes: Int64 = 512 * 1024 * 1024
    /// The write-ahead log is cut back to this after each checkpoint.
    public static let maxJournalBytes: Int64 = 32 * 1024 * 1024

    /// Read-side bounds. A year of rollups must never be materialised at once,
    /// so every query carries a page size and the store refuses anything above
    /// this. These are transport bounds, not content judgements: they are
    /// applied to the request and to the encoded byte count, never to the
    /// stored values coming back out. See #57.
    public static let maxQueryPageSize = 200
    public static let maxQueryOffset = 100_000
    public static let maxQueryRangeDays = 366
    /// The most grouped app, version and destination rows one page of the
    /// Changed list reads (#574). The rows are worked through as they come
    /// and the read stops once the page is full, so this only bounds the
    /// work for a range with more pairs than any real Mac records. Reaching
    /// it marks the report incomplete instead of dropping rows silently.
    public static let maxFindingsScanRows = 200_000
    public static let maxQueryRequestBytes = 8 * 1024
    public static let maxReportBytes = 1024 * 1024
    public static let maxReportRowCount = maxQueryPageSize + 1
    /// A prepared contact set is deliberately bounded. A contact omitted from
    /// a bounded set is treated as new, never as known, so this bound can only
    /// cause an extra prompt and can never silently allow unknown traffic.
    public static let maxContactCount = 10_000
    public static let maxContactSnapshotAge: TimeInterval = 5 * 60
    public static let maxVersionLength = 256
    /// The most name lookups the log keeps (#888). They are not part of any
    /// rollup, so the oldest simply go; 200,000 took about 18 MB when measured,
    /// a small part of the budget above, however busy the Mac's DNS is.
    public static let maxDNSLookupRows = 200_000
    /// The most blocklists one lookup names, and the longest search text.
    public static let maxLookupLists = 16
    public static let maxLogSearchLength = 128
    /// How many distinct process names an unresolved-IP row may name inline.
    public static let maxUnresolvedAppNames = 5
}

/// A stable identifier derived from text, so the same app and destination keep
/// the same proposal id across queries and the UI does not reshuffle rows.
public enum InsightsIdentity {
    public static func deterministicUUID(_ value: String) -> UUID {
        var bytes = [UInt8](repeating: 0, count: 16)
        let low = fnv1a(value)
        let high = fnv1a("freesnitch-insights:" + value)
        for index in 0..<8 {
            bytes[index] = UInt8truncating(low >> (UInt64(index) * 8))
            bytes[index + 8] = UInt8truncating(high >> (UInt64(index) * 8))
        }
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                           bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }

    private static func UInt8truncating(_ value: UInt64) -> UInt8 {
        UInt8(truncatingIfNeeded: value)
    }

    private static func fnv1a(_ value: String) -> UInt64 {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in value.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 0x100000001b3
        }
        return hash
    }
}

/// What the filter did with one recorded connection (#447). Recorded by the
/// network extension at the moment the verdict is returned or, for a flow that
/// waited on an alert, when that alert settled.
public enum FlowDecision: String, Codable, Hashable, Sendable {
    /// A rule or the mode let it through, or the user answered Allow.
    case allowed
    /// A rule or the mode dropped it, or the user answered Deny.
    case blocked
    /// Let through without a filtering decision: FreeFirewall's own and local
    /// traffic, name lookups and DHCP, no policy loaded yet, or an alert that
    /// nobody answered (the fail-open path).
    case unfiltered
}

/// How the recorded connections in a row were decided (#447). Connections
/// recorded before decisions were kept are in none of the three, so a row is
/// never called Allowed or Blocked on a guess.
public struct InsightsDecisionCounts: Codable, Hashable, Sendable {
    public let allowed: Int
    public let blocked: Int
    public let unfiltered: Int

    public init(allowed: Int, blocked: Int, unfiltered: Int) {
        self.allowed = max(0, allowed)
        self.blocked = max(0, blocked)
        self.unfiltered = max(0, unfiltered)
    }

    private enum CodingKeys: String, CodingKey { case allowed, blocked, unfiltered }

    /// Through the clamping init, so a negative count from the wire reads as 0.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(allowed: try c.decode(Int.self, forKey: .allowed),
                  blocked: try c.decode(Int.self, forKey: .blocked),
                  unfiltered: try c.decode(Int.self, forKey: .unfiltered))
    }

    /// What one row says, given every connection it holds (`total`),
    /// including those recorded with no decision. A label only claims what is
    /// true of all of them.
    public enum Status: Hashable, Sendable {
        case allowed
        case blocked
        /// Some of `of` connections blocked, the rest not.
        case mixed(blocked: Int, of: Int)
        /// None blocked, but not all allowed either: some went through
        /// without a filtering decision.
        case notBlocked
        case unfiltered
        /// Not every connection has a recorded decision and none was
        /// blocked, so nothing can be said for the whole row.
        case unknown
    }

    public func status(total: Int) -> Status {
        let total = max(total, allowed + blocked + unfiltered)
        guard total > 0 else { return .unknown }
        if blocked == total { return .blocked }
        if blocked > 0 { return .mixed(blocked: blocked, of: total) }
        if allowed == total { return .allowed }
        if unfiltered == total { return .unfiltered }
        if allowed + unfiltered == total { return .notBlocked }
        return .unknown
    }
}

/// Flows the app let through on an alert without anyone answering it (#447):
/// a duplicate of an alert already on screen, a full alert queue, or a full
/// command-line registry. The extension only sees "allow" come back, so it
/// records those as allowed. The app forwards every observation batch to the
/// helper, and on the way it relabels these as `.unfiltered`, which is what
/// they were. Bounded: the oldest ids go first, and an id is used once.
public struct UnansweredAlertLedger: Sendable {
    public static let capacity = 4096
    private var order: [UUID] = []
    private var ids = Set<UUID>()

    public init() {}

    public mutating func note(_ id: UUID) {
        guard ids.insert(id).inserted else { return }
        order.append(id)
        if order.count > Self.capacity {
            ids.remove(order.removeFirst())
        }
    }

    /// The batch with every noted flow that came back as allowed relabelled,
    /// or nil when nothing in it was noted, so the caller can forward the
    /// original bytes untouched.
    public mutating func relabel(_ batch: FlowObservationBatch) -> FlowObservationBatch? {
        guard !ids.isEmpty else { return nil }
        var changed = false
        let observations = batch.observations.map { observation -> FlowObservation in
            guard ids.contains(observation.id) else { return observation }
            ids.remove(observation.id)
            order.removeAll { $0 == observation.id }
            guard observation.decision == .allowed else { return observation }
            changed = true
            return observation.withDecision(.unfiltered)
        }
        // The rule hits and byte counts ride along unchanged (#434, #467).
        return changed
            ? FlowObservationBatch(observations: observations, ruleHits: batch.ruleHits, byteCounts: batch.byteCounts)
            : nil
    }
}

public struct FlowObservation: Codable, Hashable, Sendable {
    public let schemaVersion: Int
    public let id: UUID
    public let observedAt: Date
    public let pid: Int32
    public let processBundleId: String?
    /// The team that signed `processBundleId` (#364). The helper records it on
    /// rules for that id that do not know their team yet (`RuleSigningTeam`).
    public let processTeamId: String?
    public let processPath: String
    public let processName: String
    /// Marketing version plus build from the containing app's Info.plist.
    /// Nil means no reliable containing app/version was available.
    public let processVersion: String?
    public let remoteHost: String
    public let remoteIP: String
    public let remotePort: Int
    public let direction: RuleDirection
    public let protocolName: String
    public let bytesIn: Int64?
    public let bytesOut: Int64?
    /// Nil when the sender did not know it (an older extension). Never
    /// guessed from anything else (#447).
    public private(set) var decision: FlowDecision?

    public init(connection: Connection, observedAt: Date = Date(), processVersion: String? = nil,
                decision: FlowDecision? = nil) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.id = connection.id
        self.observedAt = observedAt
        self.pid = connection.pid
        self.processBundleId = connection.processBundleId
        self.processTeamId = connection.processTeamId
        self.processPath = connection.processPath
        self.processName = connection.processName
        self.processVersion = AppVersionIdentity(processVersion)?.value
        self.remoteHost = connection.remoteHost
        self.remoteIP = connection.remoteIP
        self.remotePort = connection.remotePort
        self.direction = connection.direction
        self.protocolName = connection.protocolName
        self.bytesIn = connection.bytesIn >= 0 ? connection.bytesIn : nil
        self.bytesOut = connection.bytesOut >= 0 ? connection.bytesOut : nil
        self.decision = decision
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, id, observedAt, pid, processBundleId, processTeamId, processPath, processName,
             processVersion, remoteHost, remoteIP, remotePort, direction, protocolName, bytesIn, bytesOut, decision
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        id = try c.decode(UUID.self, forKey: .id)
        observedAt = try c.decode(Date.self, forKey: .observedAt)
        pid = try c.decode(Int32.self, forKey: .pid)
        processBundleId = try c.decodeIfPresent(String.self, forKey: .processBundleId)
        processTeamId = try c.decodeIfPresent(String.self, forKey: .processTeamId)
        processPath = try c.decode(String.self, forKey: .processPath)
        processName = try c.decode(String.self, forKey: .processName)
        processVersion = try c.decodeIfPresent(String.self, forKey: .processVersion)
        remoteHost = try c.decode(String.self, forKey: .remoteHost)
        remoteIP = try c.decode(String.self, forKey: .remoteIP)
        remotePort = try c.decode(Int.self, forKey: .remotePort)
        direction = try c.decode(RuleDirection.self, forKey: .direction)
        protocolName = try c.decode(String.self, forKey: .protocolName)
        bytesIn = try c.decodeIfPresent(Int64.self, forKey: .bytesIn)
        bytesOut = try c.decodeIfPresent(Int64.self, forKey: .bytesOut)
        // A value this build does not know reads as unknown rather than
        // failing the whole batch.
        decision = try c.decodeIfPresent(String.self, forKey: .decision).flatMap(FlowDecision.init(rawValue:))
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(id, forKey: .id)
        try c.encode(observedAt, forKey: .observedAt)
        try c.encode(pid, forKey: .pid)
        try c.encodeIfPresent(processBundleId, forKey: .processBundleId)
        try c.encodeIfPresent(processTeamId, forKey: .processTeamId)
        try c.encode(processPath, forKey: .processPath)
        try c.encode(processName, forKey: .processName)
        try c.encodeIfPresent(processVersion, forKey: .processVersion)
        try c.encode(remoteHost, forKey: .remoteHost)
        try c.encode(remoteIP, forKey: .remoteIP)
        try c.encode(remotePort, forKey: .remotePort)
        try c.encode(direction, forKey: .direction)
        try c.encode(protocolName, forKey: .protocolName)
        try c.encodeIfPresent(bytesIn, forKey: .bytesIn)
        try c.encodeIfPresent(bytesOut, forKey: .bytesOut)
        try c.encodeIfPresent(decision, forKey: .decision)
    }

    /// The same observation with another decision. Only the app uses it, for
    /// alerts it let through without anyone answering (`UnansweredAlertLedger`).
    public func withDecision(_ decision: FlowDecision) -> FlowObservation {
        var copy = self
        copy.decision = decision
        return copy
    }

    public func validate(now: Date = Date()) throws {
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard observedAt.timeIntervalSince1970.isFinite,
              observedAt <= now.addingTimeInterval(5 * 60),
              observedAt >= now.addingTimeInterval(-InsightsLimits.rawRetention) else {
            throw InsightsValidationError.invalidField("observedAt")
        }
        guard pid >= 0 else { throw InsightsValidationError.invalidField("pid") }
        try validateLength(processBundleId, InsightsLimits.maxBundleIDLength, "processBundleId")
        try validateLength(processTeamId, RuleTransportBoundary.maximumTeamIdLength, "processTeamId")
        try validateLength(processVersion, InsightsLimits.maxVersionLength, "processVersion")
        try validateLength(processPath, InsightsLimits.maxPathLength, "processPath")
        try validateLength(processName, InsightsLimits.maxNameLength, "processName")
        try validateLength(remoteHost, InsightsLimits.maxHostLength, "remoteHost")
        try validateLength(remoteIP, InsightsLimits.maxIPAddressLength, "remoteIP")
        try validateLength(protocolName, InsightsLimits.maxProtocolLength, "protocolName")
        guard remotePort >= 0 && remotePort <= 65535 else {
            throw InsightsValidationError.invalidField("remotePort")
        }
        guard remoteHost.isEmpty || PFHostValidator.kind(for: remoteHost) == .hostname || PFHostValidator.kind(for: remoteHost) == .ip else {
            throw InsightsValidationError.invalidField("remoteHost")
        }
        guard remoteIP.isEmpty || PFHostValidator.kind(for: remoteIP) == .ip else {
            throw InsightsValidationError.invalidField("remoteIP")
        }
        if let bytesIn { guard bytesIn >= 0 else { throw InsightsValidationError.invalidField("bytesIn") } }
        if let bytesOut { guard bytesOut >= 0 else { throw InsightsValidationError.invalidField("bytesOut") } }
    }

    private func validateLength(_ value: String?, _ maximum: Int, _ name: String) throws {
        guard (value?.utf8.count ?? 0) <= maximum else {
            throw InsightsValidationError.invalidField(name)
        }
    }
}

/// The offline identity of the containing app at observation time. A value is
/// only reliable when it came from an enclosing .app's Info.plist. System
/// binaries and standalone executables intentionally remain nil.
public struct AppVersionIdentity: Codable, Hashable, Sendable {
    public let value: String

    public init?(_ value: String?) {
        guard let value, !value.isEmpty, value.utf8.count <= InsightsLimits.maxVersionLength else { return nil }
        self.value = value
    }

    public var label: String { value }
}

/// A pair used by both first-contact suppression and update findings. Keeping
/// the key in shared code prevents the two policies from disagreeing about
/// whether a hostname or address represents the destination.
public struct InsightsContact: Codable, Hashable, Sendable {
    public let appIdentity: String
    public let destination: String

    public init(appIdentity: String, destination: String) {
        self.appIdentity = appIdentity
        self.destination = PFHostValidator.kind(for: destination) == .hostname
            ? destination.lowercased()
            : destination
    }

    public init?(observation: FlowObservation) {
        let app = observation.processBundleId?.isEmpty == false
            ? observation.processBundleId!
            : observation.processPath
        let destination = Self.destination(for: observation.remoteHost, ip: observation.remoteIP,
                                           port: observation.remotePort)
        guard !app.isEmpty, !destination.isEmpty else { return nil }
        self.init(appIdentity: app, destination: destination)
    }

    /// A lookup on port 53 carries the looked-up name, but the contact is
    /// with the DNS server. The store keys it the same way, so Alert mode and
    /// Insights agree on what an app has already reached (#167).
    public static func destination(for host: String, ip: String, port: Int = 0) -> String {
        guard port != 53 else { return ip }
        return PFHostValidator.kind(for: host) == .hostname ? host.lowercased() : ip
    }
}

/// This is prepared by the root helper away from the verdict path and handed
/// to the GUI. `unavailable` is represented by a missing snapshot, not by an
/// empty ready set: an empty set is evidence that the retained store was
/// successfully inspected and therefore means every contact is new.
public struct InsightsContactSnapshot: Codable, Sendable {
    public let schemaVersion: Int
    public let preparedAt: Date
    public let contacts: [InsightsContact]
    public let truncated: Bool
    /// The team Insights first saw sign each bundle id (#372), keyed by that
    /// id. A contact recorded for a bundle id only counts for a process the
    /// same team signed, because a Developer ID can sign its own binary with
    /// another app's identifier. A bundle id with no entry was only seen
    /// before teams were recorded, and its contacts count as they did then.
    public let appTeams: [String: String]

    public init(contacts: [InsightsContact], appTeams: [String: String] = [:],
                preparedAt: Date = Date(), truncated: Bool = false) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.preparedAt = preparedAt
        self.contacts = contacts
        self.appTeams = appTeams
        self.truncated = truncated
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, preparedAt, contacts, truncated, appTeams
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        preparedAt = try c.decode(Date.self, forKey: .preparedAt)
        contacts = try c.decode([InsightsContact].self, forKey: .contacts)
        truncated = try c.decode(Bool.self, forKey: .truncated)
        appTeams = try c.decodeIfPresent([String: String].self, forKey: .appTeams) ?? [:]
    }

    public func validate(now: Date = Date()) throws {
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard preparedAt.timeIntervalSince1970.isFinite,
              preparedAt <= now.addingTimeInterval(5 * 60),
              now.timeIntervalSince(preparedAt) <= InsightsLimits.maxContactSnapshotAge else {
            throw InsightsValidationError.invalidContactSnapshot("preparedAt")
        }
        guard contacts.count <= InsightsLimits.maxContactCount else {
            throw InsightsValidationError.tooManyContacts(contacts.count)
        }
        for contact in contacts {
            guard !contact.appIdentity.isEmpty,
                  contact.appIdentity.utf8.count <= InsightsLimits.maxPathLength,
                  !contact.destination.isEmpty,
                  contact.destination.utf8.count <= InsightsLimits.maxHostLength || contact.destination.utf8.count <= InsightsLimits.maxIPAddressLength,
                  PFHostValidator.kind(for: contact.destination) == .hostname || PFHostValidator.kind(for: contact.destination) == .ip else {
                throw InsightsValidationError.invalidContactSnapshot("contact")
            }
        }
        guard appTeams.count <= InsightsLimits.maxContactCount else {
            throw InsightsValidationError.invalidContactSnapshot("appTeams")
        }
        for (app, team) in appTeams {
            guard !app.isEmpty, app.utf8.count <= InsightsLimits.maxPathLength,
                  !team.isEmpty, team.utf8.count <= RuleTransportBoundary.maximumTeamIdLength else {
                throw InsightsValidationError.invalidContactSnapshot("appTeam")
            }
        }
    }

    public func contains(_ contact: InsightsContact) -> Bool {
        contacts.contains(contact)
    }
}

public enum InsightsContactDecision: String, Codable, Sendable {
    case firstContact
    case knownContact
    /// No conclusion is safe. Alert mode keeps its existing ask behavior.
    case askHistoryUnavailable
}

public struct InsightsContactClassifier: Sendable {
    private let contacts: Set<InsightsContact>?
    private let appTeams: [String: String]

    public init(snapshot: InsightsContactSnapshot?, now: Date = Date()) {
        guard let snapshot, (try? snapshot.validate(now: now)) != nil else {
            self.contacts = nil
            self.appTeams = [:]
            return
        }
        self.contacts = Set(snapshot.contacts)
        self.appTeams = snapshot.appTeams
    }

    public var isAvailable: Bool { contacts != nil }

    public func decision(for observation: FlowObservation) -> InsightsContactDecision {
        guard let contacts else { return .askHistoryUnavailable }
        guard let contact = InsightsContact(observation: observation),
              isSignedByRecordedTeam(bundleId: observation.processBundleId, team: observation.processTeamId)
        else { return .firstContact }
        return contacts.contains(contact) ? .knownContact : .firstContact
    }

    /// False when Insights saw this bundle id signed by another team (#372):
    /// the app's history is not this process's history.
    private func isSignedByRecordedTeam(bundleId: String?, team: String?) -> Bool {
        guard let bundleId, !bundleId.isEmpty, let recorded = appTeams[bundleId] else { return true }
        return team == recorded
    }

    public func decision(for connection: Connection) -> InsightsContactDecision {
        decision(for: FlowObservation(connection: connection))
    }

    public func knownDestinationCount(for connection: Connection) -> Int? {
        guard let contacts else { return nil }
        let app = connection.processBundleId?.isEmpty == false
            ? connection.processBundleId!
            : connection.processPath
        guard !app.isEmpty,
              isSignedByRecordedTeam(bundleId: connection.processBundleId, team: connection.processTeamId)
        else { return 0 }
        return contacts.reduce(into: 0) { count, contact in
            if contact.appIdentity == app { count += 1 }
        }
    }
}

/// The GUI's copy of the helper's contact history. Deleting the history drops
/// it at once, and no answer is taken while the delete runs or from a request
/// made before it finished, so the next connection is judged against the
/// emptied history instead of a copy that is up to 30 seconds old (#229).
public struct InsightsContactCache: Sendable {
    public private(set) var classifier = InsightsContactClassifier(snapshot: nil)
    private var generation: UInt64 = 0
    private var deletesRunning = 0

    public init() {}

    /// Call before asking the helper; hand the token back with its answer.
    public mutating func beginRefresh() -> UInt64 {
        generation &+= 1
        return generation
    }

    /// Applies the helper's answer unless a newer request came after it, or a
    /// delete is running or finished after it was asked. Returns whether it
    /// was applied.
    @discardableResult
    public mutating func apply(_ snapshot: InsightsContactSnapshot?, for token: UInt64,
                               now: Date = Date()) -> Bool {
        guard deletesRunning == 0, token == generation else { return false }
        classifier = InsightsContactClassifier(snapshot: snapshot, now: now)
        return true
    }

    /// Delete History was pressed: forget every known destination (alert
    /// mode asks while nothing is known) until `endDelete()`.
    public mutating func beginDelete() {
        deletesRunning += 1
        forget()
    }

    /// The helper answered the delete. Answers asked for before this point
    /// are dropped; refresh afterwards to load the emptied history.
    public mutating func endDelete() {
        deletesRunning = max(0, deletesRunning - 1)
        forget()
    }

    private mutating func forget() {
        generation &+= 1
        classifier = InsightsContactClassifier(snapshot: nil)
    }
}

/// A finding is an observed destination difference, not a malware or causation
/// claim. Missing version identities are displayed as unknown and never filled
/// with a guessed marketing version.
public struct InsightsBehaviourFinding: Codable, Sendable, Hashable, Identifiable {
    public var id: String { appIdentity + "\\u{1F}" + destination + "\\u{1F}" + (newVersion ?? "unknown") }
    public let appIdentity: String
    public let displayName: String
    public let oldVersion: String?
    public let newVersion: String?
    public let destination: String
    public let firstSeen: Date
    public let connectionCount: Int
    public let versionKnown: Bool

    public init(appIdentity: String, displayName: String, oldVersion: String?, newVersion: String?,
                destination: String, firstSeen: Date, connectionCount: Int, versionKnown: Bool) {
        self.appIdentity = appIdentity
        self.displayName = displayName
        self.oldVersion = oldVersion
        self.newVersion = newVersion
        self.destination = destination
        self.firstSeen = firstSeen
        self.connectionCount = connectionCount
        self.versionKnown = versionKnown
    }

    /// A sentence, not a diff. This used to print "0.0.312 -> 0.0.318" in a
    /// monospaced font, which reads as developer output rather than as a fact
    /// about an app (#125).
    public var versionLabel: String {
        guard versionKnown else { return String(localized: "Version not known") }
        guard let old = oldVersion, let new = newVersion else {
            if let only = newVersion ?? oldVersion { return String(localized: "Version \(only)") }
            return String(localized: "Version not known")
        }
        return String(localized: "Version \(old) to \(new)")
    }

    public var wording: String {
        versionKnown ? String(localized: "New since update") : String(localized: "New destination, app version not known")
    }

    /// The count is already on the row as a chip, so the sentence carries only
    /// what the chip cannot: since when.
    public var evidence: String {
        String(localized: "First seen \(firstSeen.formatted(date: .abbreviated, time: .shortened)).")
    }

    public func proposedRule(processBundleId: String? = nil, processPath: String? = nil) -> InsightsProposedRule? {
        guard PFHostValidator.kind(for: destination) == .hostname || PFHostValidator.kind(for: destination) == .ip else { return nil }
        let domain = PFHostValidator.kind(for: destination) == .hostname ? destination : nil
        let ip = domain == nil ? destination : nil
        return InsightsProposedRule(appIdentity: appIdentity, appDisplayName: displayName,
                                    processBundleId: processBundleId, processPath: processPath,
                                    domain: domain, remoteIP: ip, connectionCount: connectionCount,
                                    otherAppCount: 0, lastSeen: firstSeen)
    }
}

public struct FlowObservationBatch: Codable, Sendable {
    public let schemaVersion: Int
    public let observations: [FlowObservation]
    /// Rule matches counted since the last batch (#434). Optional so a batch
    /// from an extension without hit counting still decodes, and a helper
    /// without it ignores the field.
    public let ruleHits: [RuleHit]?
    /// Bytes allowed flows have moved so far (#467). Optional for the same
    /// reason as `ruleHits`: older senders and receivers skip it.
    public let byteCounts: [FlowByteCount]?

    public init(observations: [FlowObservation], ruleHits: [RuleHit]? = nil, byteCounts: [FlowByteCount]? = nil) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.observations = observations
        self.ruleHits = ruleHits.flatMap { $0.isEmpty ? nil : $0 }
        self.byteCounts = byteCounts.flatMap { $0.isEmpty ? nil : $0 }
    }

    public func validate(payloadBytes: Int, now: Date = Date()) throws {
        guard payloadBytes >= 0 && payloadBytes <= InsightsLimits.maxBatchBytes else {
            throw InsightsValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard observations.count <= InsightsLimits.maxBatchCount else {
            throw InsightsValidationError.tooManyObservations(observations.count)
        }
        for observation in observations { try observation.validate(now: now) }
        // Too many hits is a malformed batch. A single bad hit (a clock that
        // moved back, say) only costs that hit: see `validRuleHits`.
        guard (ruleHits?.count ?? 0) <= InsightsLimits.maxBatchCount else {
            throw InsightsValidationError.invalidField("ruleHits")
        }
        guard (byteCounts?.count ?? 0) <= InsightsLimits.maxBatchCount else {
            throw InsightsValidationError.invalidField("byteCounts")
        }
    }

    /// The byte counts worth recording: valid ones, each flow at most once
    /// (the larger count wins). An invalid count costs only itself (#467).
    public func validByteCounts() -> [FlowByteCount] {
        guard let byteCounts, byteCounts.count <= InsightsLimits.maxBatchCount else { return [] }
        var byFlow: [UUID: FlowByteCount] = [:]
        var order: [UUID] = []
        for count in byteCounts where count.isValid {
            if let seen = byFlow[count.flowID] {
                byFlow[count.flowID] = seen.merged(with: count)
            } else {
                byFlow[count.flowID] = count
                order.append(count.flowID)
            }
        }
        return order.compactMap { byFlow[$0] }
    }

    /// The hits worth recording: valid ones, each rule at most once. Invalid
    /// hits are dropped without costing the batch its observations (#434).
    public func validRuleHits(now: Date = Date()) -> [RuleHit] {
        guard let ruleHits, ruleHits.count <= InsightsLimits.maxBatchCount else { return [] }
        var seen = Set<UUID>()
        return ruleHits.filter { hit in
            (try? hit.validate(now: now)) != nil && seen.insert(hit.ruleID).inserted
        }
    }
}

public struct DNSMapping: Codable, Hashable, Sendable {
    public let schemaVersion: Int
    public let domain: String
    public let ip: String
    public let observedAt: Date
    public let expiresAt: Date

    public init(domain: String, ip: String, observedAt: Date = Date(), expiresAt: Date? = nil) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.domain = domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        self.ip = ip
        self.observedAt = observedAt
        self.expiresAt = expiresAt ?? observedAt.addingTimeInterval(5 * 60)
    }

    public func validate(now: Date = Date()) throws {
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard domain.utf8.count > 0 && domain.utf8.count <= InsightsLimits.maxHostLength,
              PFHostValidator.kind(for: domain) == .hostname else {
            throw InsightsValidationError.invalidField("domain")
        }
        guard ip.utf8.count > 0 && ip.utf8.count <= InsightsLimits.maxIPAddressLength,
              PFHostValidator.kind(for: ip) == .ip else {
            throw InsightsValidationError.invalidField("ip")
        }
        guard observedAt.timeIntervalSince1970.isFinite,
              expiresAt.timeIntervalSince1970.isFinite,
              observedAt <= now.addingTimeInterval(5 * 60),
              observedAt >= now.addingTimeInterval(-InsightsLimits.rawRetention),
              expiresAt >= observedAt,
              expiresAt <= observedAt.addingTimeInterval(InsightsLimits.maxDNSMappingLifetime) else {
            throw InsightsValidationError.invalidField("DNS timestamps")
        }
    }
}

public struct DNSMappingBatch: Codable, Sendable {
    public let schemaVersion: Int
    public let mappings: [DNSMapping]

    public init(mappings: [DNSMapping]) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.mappings = mappings
    }

    public func validate(payloadBytes: Int, now: Date = Date()) throws {
        guard payloadBytes >= 0 && payloadBytes <= InsightsLimits.maxBatchBytes else {
            throw InsightsValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard mappings.count <= InsightsLimits.maxDNSMappingCount else {
            throw InsightsValidationError.tooManyMappings(mappings.count)
        }
        for mapping in mappings { try mapping.validate(now: now) }
    }
}

// MARK: - Read side

public enum InsightsQueryKind: String, Codable, Sendable {
    /// The default axis: which apps talked, per D6.
    case apps
    /// The destinations one app reached, with the inline correlation note.
    case destinations
    /// Destinations that never appeared in a DNS answer, per D10.
    case unresolved
    /// Proposed, never enforced, rules per D2 and D7.
    case proposals
    /// Offline observations of destinations first seen after a reliable app build change.
    case findings
    /// Store-wide counters used to describe the quality of the picture.
    case overview
    /// Single connections and name lookups, newest first, or grouped by
    /// name with the most blocked first (#888).
    case log
}

/// Which storage answered a query. Raw events keep byte counts, ports and
/// timestamps for 14 days; older ranges can only be answered from daily
/// rollups, which are per day and never carry per-flow detail.
public enum InsightsDataSource: String, Codable, Sendable {
    case rawEvents
    case dailyRollups

    public var explanation: String {
        switch self {
        case .rawEvents:
            return String(localized: "Raw events, kept for 14 days.")
        case .dailyRollups:
            return String(localized: "Daily rollups, kept for a year. Counts and bytes per day, no per-connection detail.")
        }
    }
}

public struct InsightsQuery: Codable, Sendable, Hashable {
    public let schemaVersion: Int
    public let kind: InsightsQueryKind
    /// Bundle identifier when known, otherwise the executable path. Required
    /// for `.destinations`.
    public let appIdentity: String?
    /// A destination as the store keys it: the name when one was asked for,
    /// otherwise the address. Only for `.apps`, where it narrows the list to
    /// the apps that reached this one destination, so a shared address can be
    /// traced back to every app behind it (#435).
    public let destinationKey: String?
    /// With `destinationKey`: count only flows that carried no name, the way
    /// No Name counts an address (lookups to a resolver carry the name). The Apps tab counts a lookup as a contact with the
    /// resolver (#167), so its "Show Apps" list keeps them. Optional so a
    /// query without it still decodes.
    public let excludesLookups: Bool?
    public let since: Date
    public let until: Date
    public let limit: Int
    public let offset: Int
    /// The history the first page of a list was read from, as the report for
    /// that page gave it back. The pages after it pass it on with the same
    /// range, so a connection recorded in between, even one that happened
    /// before `until` and arrived late, can't push rows past the offset and
    /// out of sight (#576). Nil asks for everything recorded so far. Ranges
    /// answered from the daily rollups read them with whatever was recorded
    /// after it taken back out (#752). Optional so a query without it still
    /// decodes.
    public let recordedThrough: Int64?
    /// The same line for the DNS answers, which decide what No Name hides
    /// (#576).
    public let namesRecordedThrough: Int64?
    /// What the log shows. Only for `.log`; nil shows everything. Optional so
    /// a query without it still decodes.
    public let log: InsightsLogFilter?

    public init(kind: InsightsQueryKind,
                appIdentity: String? = nil,
                destinationKey: String? = nil,
                excludesLookups: Bool? = nil,
                since: Date,
                until: Date = Date(),
                limit: Int = 50,
                offset: Int = 0,
                recordedThrough: Int64? = nil,
                namesRecordedThrough: Int64? = nil,
                log: InsightsLogFilter? = nil) {
        self.log = log
        self.schemaVersion = InsightsLimits.schemaVersion
        self.kind = kind
        self.appIdentity = appIdentity
        self.destinationKey = destinationKey
        self.excludesLookups = excludesLookups
        self.since = since
        self.until = until
        self.limit = limit
        self.offset = offset
        self.recordedThrough = recordedThrough
        self.namesRecordedThrough = namesRecordedThrough
    }

    public func validate(payloadBytes: Int = 0, now: Date = Date()) throws {
        guard payloadBytes >= 0 && payloadBytes <= InsightsLimits.maxQueryRequestBytes else {
            throw InsightsValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        guard since.timeIntervalSince1970.isFinite, until.timeIntervalSince1970.isFinite else {
            throw InsightsValidationError.invalidField("range")
        }
        guard since < until else { throw InsightsValidationError.invalidField("range") }
        guard until <= now.addingTimeInterval(5 * 60) else {
            throw InsightsValidationError.invalidField("until")
        }
        let maximumRange = Double(InsightsLimits.maxQueryRangeDays) * 24 * 60 * 60
        guard until.timeIntervalSince(since) <= maximumRange else {
            throw InsightsValidationError.invalidField("range")
        }
        guard limit >= 1 && limit <= InsightsLimits.maxQueryPageSize else {
            throw InsightsValidationError.invalidField("limit")
        }
        guard offset >= 0 && offset <= InsightsLimits.maxQueryOffset else {
            throw InsightsValidationError.invalidField("offset")
        }
        if let recordedThrough, recordedThrough < 0 {
            throw InsightsValidationError.invalidField("recordedThrough")
        }
        if let namesRecordedThrough, namesRecordedThrough < 0 {
            throw InsightsValidationError.invalidField("namesRecordedThrough")
        }
        if let appIdentity {
            guard !appIdentity.isEmpty, appIdentity.utf8.count <= InsightsLimits.maxPathLength else {
                throw InsightsValidationError.invalidField("appIdentity")
            }
        }
        if let destinationKey {
            guard kind == .apps, !destinationKey.isEmpty,
                  destinationKey.utf8.count <= InsightsLimits.maxHostLength else {
                throw InsightsValidationError.invalidField("destinationKey")
            }
        }
        if let log {
            guard kind == .log, (log.search?.utf8.count ?? 0) <= InsightsLimits.maxLogSearchLength * 4,
                  (log.blocklist?.utf8.count ?? 0) <= InsightsLimits.maxPathLength else {
                throw InsightsValidationError.invalidField("log")
            }
        }
        if kind == .destinations {
            guard let appIdentity, !appIdentity.isEmpty else {
                throw InsightsValidationError.invalidField("appIdentity")
            }
        }
    }
}

/// Which part of the log to show (#888).
public struct InsightsLogFilter: Codable, Sendable, Hashable {
    /// Matched anywhere in the name, the address or the app's name.
    public var search: String?
    /// The search also means Apple's shared web process, which carries
    /// Safari's traffic but not its name. Only the app knows how that process
    /// is called on screen, so it says so.
    public var searchFindsWebContent = false
    public var decision: FlowDecision?
    /// Only what this blocklist blocked, by its name.
    public var blocklist: String?
    /// One row per name instead of one per request, most blocked first.
    public var groupedByName: Bool

    public init(search: String? = nil, decision: FlowDecision? = nil, blocklist: String? = nil,
                groupedByName: Bool = false) {
        self.search = search
        self.decision = decision
        self.blocklist = blocklist
        self.groupedByName = groupedByName
    }
}

/// What decided a name lookup (#888). A lookup nothing decided, because no
/// rule or list covers it, has none.
public enum DNSLookupCause: String, Codable, Hashable, Sendable {
    /// A blocklist has the name. `detail` is the matching entry.
    case blocklist
    /// A rule, allow or deny. `detail` is the host it names, if any.
    case rule
    /// No rule covers it and the mode is Silent Deny.
    case mode
    /// The user answered Deny on an alert.
    case alert
    /// DNS rebind protection. `detail` is the private address.
    case privateAddress
    /// Allowed, but the DNS server gave no usable answer.
    case unanswered
}

/// One settled name lookup on its way into the log (#888).
public struct DNSLookup: Hashable, Sendable {
    public let observedAt: Date
    public let domain: String
    public let blocked: Bool
    public let cause: DNSLookupCause?
    public let detail: String?
    /// The name the answer led to, when that one was refused.
    public let target: String?
    /// The blocklists that have the name; filled in off the DNS path.
    public var blocklists: [String] = []

    public init(observedAt: Date = Date(), domain: String, blocked: Bool, cause: DNSLookupCause? = nil,
                detail: String? = nil, target: String? = nil, blocklists: [String] = []) {
        self.observedAt = observedAt
        self.domain = domain
        self.blocked = blocked
        self.cause = cause
        self.detail = detail
        self.target = target
        self.blocklists = blocklists
    }
}

/// One line of the log: a connection, a name lookup, or, grouped by name,
/// every request for one name (#888).
public struct InsightsLogEntry: Codable, Sendable, Hashable, Identifiable {
    public enum Kind: String, Codable, Sendable { case connection, lookup, group }

    public let id: String
    public let kind: Kind
    /// When it happened; for a group, the latest time.
    public let time: Date
    /// The name when one is known, otherwise the address.
    public let destination: String
    public let remoteIP: String?
    /// The app behind a connection. A lookup reaches the DNS proxy without one.
    public let appName: String?
    public let processBundleId: String?
    public let processPath: String?
    public let count: Int
    public let decisions: InsightsDecisionCounts
    /// Why a lookup was answered the way it was; for a group, why its latest
    /// blocked lookup was blocked.
    public let cause: DNSLookupCause?
    public let detail: String?
    /// The name the answer led to, when that name and not the one looked up
    /// is what got the lookup blocked.
    public let target: String?
    /// Every enabled blocklist that had the name when it was blocked.
    public let blocklists: [String]

    public init(id: String, kind: Kind, time: Date, destination: String, remoteIP: String? = nil,
                appName: String? = nil, processBundleId: String? = nil, processPath: String? = nil,
                count: Int = 1, decisions: InsightsDecisionCounts, cause: DNSLookupCause? = nil,
                detail: String? = nil, target: String? = nil, blocklists: [String] = []) {
        self.id = id
        self.kind = kind
        self.time = time
        self.destination = destination
        self.remoteIP = remoteIP
        self.appName = appName
        self.processBundleId = processBundleId
        self.processPath = processPath
        self.count = count
        self.decisions = decisions
        self.cause = cause
        self.detail = detail
        self.target = target
        self.blocklists = blocklists
    }

    public var status: InsightsDecisionCounts.Status { decisions.status(total: count) }
    /// The name a rule has to allow to let this through: the one the answer
    /// led to when that is what was blocked.
    public var blockedName: String { target ?? destination }
    /// Blocked by a list or by rebind protection, which an allow rule for the
    /// exact name overrides.
    public var canAllowAnyway: Bool {
        decisions.blocked > 0 && (cause == .blocklist || cause == .privateAddress)
    }
}

public struct InsightsAppSummary: Codable, Sendable, Hashable, Identifiable {
    public var id: String { appIdentity }
    public let appIdentity: String
    public let displayName: String
    public let processBundleId: String?
    public let processPath: String?
    public let destinationCount: Int
    public let connectionCount: Int
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Date?
    /// Nil from a helper that does not count decisions yet (#447).
    public let decisions: InsightsDecisionCounts?

    public init(appIdentity: String, displayName: String, processBundleId: String?, processPath: String?,
                destinationCount: Int, connectionCount: Int, bytesIn: Int64, bytesOut: Int64, lastSeen: Date?,
                decisions: InsightsDecisionCounts? = nil) {
        self.appIdentity = appIdentity
        self.displayName = displayName
        self.processBundleId = processBundleId
        self.processPath = processPath
        self.destinationCount = destinationCount
        self.connectionCount = connectionCount
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.lastSeen = lastSeen
        self.decisions = decisions
    }

    public var blockedCount: Int { decisions?.blocked ?? 0 }
}

public struct InsightsDestinationSummary: Codable, Sendable, Hashable, Identifiable {
    public var id: String { appIdentity + "\u{1F}" + destinationKey }
    public let appIdentity: String
    /// The hostname the app asked for when one was seen, otherwise the address.
    public let destinationKey: String
    /// Only ever from the local DNS answer map. Never a reverse lookup, never
    /// an online lookup. Nil means no name is known, and the UI says so.
    public let resolvedDomain: String?
    public let remoteIP: String?
    public let connectionCount: Int
    public let bytesIn: Int64
    public let bytesOut: Int64
    /// How many OTHER apps reached the same destination in the same range.
    /// Co-occurrence only: it says nothing about why.
    public let otherAppCount: Int
    public let lastSeen: Date?
    /// Nil from a helper that does not count decisions yet (#447).
    public let decisions: InsightsDecisionCounts?

    public init(appIdentity: String, destinationKey: String, resolvedDomain: String?, remoteIP: String?,
                connectionCount: Int, bytesIn: Int64, bytesOut: Int64, otherAppCount: Int, lastSeen: Date?,
                decisions: InsightsDecisionCounts? = nil) {
        self.appIdentity = appIdentity
        self.destinationKey = destinationKey
        self.resolvedDomain = resolvedDomain
        self.remoteIP = remoteIP
        self.connectionCount = connectionCount
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.otherAppCount = otherAppCount
        self.lastSeen = lastSeen
        self.decisions = decisions
    }

    public var isNameKnown: Bool { resolvedDomain != nil }
    public var displayName: String { resolvedDomain ?? destinationKey }

    /// The inline correlation note from D6. States co-occurrence and nothing
    /// else: no shared cause is observable from socket flows.
    public var correlationNote: String? {
        guard otherAppCount > 0 else { return nil }
        // The catalog holds the singular and every language's plural forms.
        return String(localized: "also contacted by \(otherAppCount) other apps")
    }
}

public struct InsightsUnresolvedDestination: Codable, Sendable, Hashable, Identifiable {
    public var id: String { remoteIP }
    public let remoteIP: String
    public let connectionCount: Int
    public let appCount: Int
    /// Bounded sample of the processes that reached this address.
    public let appNames: [String]
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let lastSeen: Date?

    public init(remoteIP: String, connectionCount: Int, appCount: Int, appNames: [String],
                bytesIn: Int64, bytesOut: Int64, lastSeen: Date?) {
        self.remoteIP = remoteIP
        self.connectionCount = connectionCount
        self.appCount = appCount
        self.appNames = appNames
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.lastSeen = lastSeen
    }

    /// D10 is explicit that this is a signal to look at, not a verdict. VPNs,
    /// Tailscale, NTP and plenty of ordinary software connect to bare
    /// addresses, and the DNS map is only as complete as the DNS proxy.
    public static let signalWording =
        String(localized: "Apps usually look up a name before they connect. FreeFirewall saw no lookup for these addresses. That is often harmless: VPNs, Tailscale, time servers and apps that do their own lookups connect to addresses directly. Worth a glance, not a verdict.")
}

/// A proposal. Nothing here is in force. A human accepts each one, per D2.
public struct InsightsProposedRule: Codable, Sendable, Hashable, Identifiable {
    public let id: UUID
    public let appIdentity: String
    public let appDisplayName: String
    public let processBundleId: String?
    public let processPath: String?
    /// The name the app asked for. When this is nil no name is known, and the
    /// UI must say so before the user accepts an address-pinned rule (D7).
    public let domain: String?
    public let remoteIP: String?
    public let connectionCount: Int
    public let otherAppCount: Int
    public let lastSeen: Date?

    public init(appIdentity: String, appDisplayName: String, processBundleId: String?, processPath: String?,
                domain: String?, remoteIP: String?, connectionCount: Int, otherAppCount: Int, lastSeen: Date?) {
        self.id = InsightsIdentity.deterministicUUID(appIdentity + "\u{1F}" + (domain ?? remoteIP ?? ""))
        self.appIdentity = appIdentity
        self.appDisplayName = appDisplayName
        self.processBundleId = processBundleId
        self.processPath = processPath
        self.domain = domain
        self.remoteIP = remoteIP
        self.connectionCount = connectionCount
        self.otherAppCount = otherAppCount
        self.lastSeen = lastSeen
    }

    public var isDomainScoped: Bool { domain != nil }
    /// True when no name was ever seen for the destination. An address-pinned
    /// rule goes stale as CDN addresses rotate, so the user must choose it
    /// knowingly rather than have one written silently.
    public var requiresExplicitIPChoice: Bool { domain == nil }

    public var destinationLabel: String { domain ?? remoteIP ?? "" }

    /// Observed facts only.
    public var evidence: String {
        var text = "\(appDisplayName) reached \(destinationLabel) \(connectionCount) time"
        if connectionCount != 1 { text += "s" }
        if otherAppCount > 0 {
            text += "; also contacted by \(otherAppCount) other app"
            if otherAppCount != 1 { text += "s" }
        }
        return text + "."
    }

    /// True when an enabled rule already covers this destination for this app,
    /// so Insights should not offer it again. A name is compared the way the
    /// matcher compares it, wildcard and suffix rules included (#332). An
    /// address is compared the way the matcher compares it too: one IPv6
    /// address in any spelling, a range that contains it, and an address or
    /// range typed into the hostname field.
    /// A rule only covers the proposal when it would match every outgoing
    /// connection the proposal stands for: no port restriction, a direction of
    /// outgoing or any, and not expired at `now` (#331).
    public func isCovered(by rules: [Rule], now: Date = Date()) -> Bool {
        let matcher = RuleMatcher()
        return rules.contains { rule in
            guard rule.enabled else { return false }
            // The matcher skips a rule once its expiry has passed.
            if let expiresAt = rule.expiresAt, expiresAt < now { return false }
            guard rule.direction != .incoming else { return false }
            // Same port reading as the matcher (#218).
            if rule.restrictsPort { return false }
            let destinationMatches: Bool
            if let domain {
                // Same comparison as the matcher, so a wildcard (*.example.com)
                // or suffix (.example.com) rule covers api.example.com. Case is
                // ignored, because DNS names are.
                if let host = rule.remoteHost, !host.isEmpty {
                    destinationMatches = matcher.hostMatches(pattern: host.lowercased(), host: domain.lowercased())
                } else {
                    destinationMatches = false
                }
            } else if let remoteIP, !remoteIP.isEmpty {
                let ruleAddress = (rule.remoteIP ?? "").isEmpty ? rule.addressInHostField : rule.remoteIP
                if let ruleAddress {
                    destinationMatches = matcher.ipMatches(pattern: ruleAddress, ip: remoteIP)
                } else {
                    destinationMatches = false
                }
            } else {
                return false
            }
            guard destinationMatches else { return false }

            // A selector-free rule is wider and therefore covers this app too.
            let hasAppSelector = rule.processBundleId != nil || rule.processPath != nil || rule.processName != nil
            guard hasAppSelector else { return true }
            if let bundle = processBundleId, rule.processBundleId == bundle { return true }
            if let path = processPath, rule.processPath == path { return true }
            return rule.processName == appDisplayName
        }
    }

    /// App-specific and domain-scoped whenever a name is known (D7).
    public func rule(action: RuleAction = .deny, profile: String = "default") -> Rule {
        if let domain {
            return Rule(processBundleId: processBundleId,
                        processPath: processPath,
                        processName: appDisplayName,
                        remoteHost: domain,
                        remoteIP: nil,
                        remotePort: nil,
                        direction: .outgoing,
                        action: action,
                        scope: .domain,
                        priority: 100,
                        profile: profile,
                        groupName: "Insights",
                        notes: "Proposed by Insights. \(evidence)")
        }
        return Rule(processBundleId: processBundleId,
                    processPath: processPath,
                    processName: appDisplayName,
                    remoteHost: remoteIP,
                    remoteIP: remoteIP,
                    remotePort: nil,
                    direction: .outgoing,
                    action: action,
                    scope: .ip,
                    priority: 100,
                    profile: profile,
                    groupName: "Insights",
                    notes: "Proposed by Insights, pinned to an address because no DNS name was ever seen for it. \(evidence)")
    }

    /// The one extra click from the correlation view: the same destination for
    /// every app. Only offered when a name is known.
    public func widenedRule(action: RuleAction = .deny, profile: String = "default") -> Rule? {
        guard let domain else { return nil }
        return Rule(processBundleId: nil,
                    processPath: nil,
                    processName: nil,
                    remoteHost: domain,
                    remoteIP: nil,
                    remotePort: nil,
                    direction: .outgoing,
                    action: action,
                    scope: .domain,
                    priority: 100,
                    profile: profile,
                    groupName: "Insights",
                    notes: "Proposed by Insights, widened to every app. \(evidence)")
    }
}

public struct InsightsOverview: Codable, Sendable, Hashable {
    public let recordingEnabled: Bool
    public let rawObservationCount: Int
    public let dnsMappingCount: Int
    public let rollupRowCount: Int
    public let appCount: Int
    public let oldestObservation: Date?
    public let newestObservation: Date?

    public init(recordingEnabled: Bool, rawObservationCount: Int, dnsMappingCount: Int, rollupRowCount: Int,
                appCount: Int, oldestObservation: Date?, newestObservation: Date?) {
        self.recordingEnabled = recordingEnabled
        self.rawObservationCount = rawObservationCount
        self.dnsMappingCount = dnsMappingCount
        self.rollupRowCount = rollupRowCount
        self.appCount = appCount
        self.oldestObservation = oldestObservation
        self.newestObservation = newestObservation
    }

    /// D5's known limits, stated rather than hidden behind bare addresses.
    public var namingNote: String {
        dnsMappingCount == 0
            ? String(localized: "No DNS answers have been recorded, so destinations are shown as raw addresses. FreeFirewall only learns names from the DNS proxy, which runs when enforcement is on, and apps that resolve names themselves bypass it.")
            : InsightsOverview.generalNamingNote
    }

    /// What the page says about names when it has no current overview: the
    /// first load, or a refresh whose overview failed. It makes no claim about
    /// how many DNS answers exist, so it can't contradict names the other
    /// queries just resolved (#289).
    public static let generalNamingNote = String(localized: "Names come from DNS answers seen on this Mac. Apps that resolve names themselves are shown as raw addresses.")

    /// The note for whatever overview the page holds right now.
    public static func namingNote(for overview: InsightsOverview?) -> String {
        overview?.namingNote ?? generalNamingNote
    }
}

public struct InsightsReport: Codable, Sendable {
    public let schemaVersion: Int
    public let kind: InsightsQueryKind
    public let generatedAt: Date
    public let rangeStart: Date
    public let rangeEnd: Date
    public let source: InsightsDataSource
    public let recordingEnabled: Bool
    public let limit: Int
    public let offset: Int
    public let hasMore: Bool
    public let apps: [InsightsAppSummary]
    public let destinations: [InsightsDestinationSummary]
    public let unresolved: [InsightsUnresolvedDestination]
    public let proposals: [InsightsProposedRule]
    public let findings: [InsightsBehaviourFinding]
    public let overview: InsightsOverview?
    /// Log lines (#888). A helper from before the log never sends them.
    public let log: [InsightsLogEntry]
    /// The destination the apps were narrowed to, echoed from the query. A
    /// helper from before that filter never sets it, which is how the app
    /// tells an unfiltered list from a narrowed one (#435).
    public let destinationKey: String?
    /// True when the helper stopped reading before the end of the range, so
    /// the rows may not be all there are (#574). A helper from before that
    /// never sends it.
    public let incomplete: Bool
    /// The history this page was read from: the query's own when it sent
    /// one, otherwise everything recorded when the page was read. The app
    /// passes it back with the next page of the same list (#576). A helper
    /// from before that never sets it.
    public let recordedThrough: Int64?
    /// The same for the DNS answers (`InsightsQuery.namesRecordedThrough`).
    public let namesRecordedThrough: Int64?
    /// How many history rows this page read, whether or not each became a
    /// row in the reply. The next page starts that far on, through
    /// `pageAdvance`, which keeps it between the rows sent and one page. Only
    /// Suggestions sets it, because the helper drops the pairs no rule could
    /// match (#777). A helper from before that never sends it.
    public let rowsRead: Int?

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, kind, generatedAt, rangeStart, rangeEnd, source, recordingEnabled,
             limit, offset, hasMore, apps, destinations, unresolved, proposals, findings, overview, log,
             destinationKey, incomplete, recordedThrough, namesRecordedThrough, rowsRead
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        kind = try c.decode(InsightsQueryKind.self, forKey: .kind)
        generatedAt = try c.decode(Date.self, forKey: .generatedAt)
        rangeStart = try c.decode(Date.self, forKey: .rangeStart)
        rangeEnd = try c.decode(Date.self, forKey: .rangeEnd)
        source = try c.decode(InsightsDataSource.self, forKey: .source)
        recordingEnabled = try c.decode(Bool.self, forKey: .recordingEnabled)
        limit = try c.decode(Int.self, forKey: .limit)
        offset = try c.decode(Int.self, forKey: .offset)
        hasMore = try c.decode(Bool.self, forKey: .hasMore)
        apps = try c.decode([InsightsAppSummary].self, forKey: .apps)
        destinations = try c.decode([InsightsDestinationSummary].self, forKey: .destinations)
        unresolved = try c.decode([InsightsUnresolvedDestination].self, forKey: .unresolved)
        proposals = try c.decode([InsightsProposedRule].self, forKey: .proposals)
        findings = try c.decodeIfPresent([InsightsBehaviourFinding].self, forKey: .findings) ?? []
        overview = try c.decodeIfPresent(InsightsOverview.self, forKey: .overview)
        log = try c.decodeIfPresent([InsightsLogEntry].self, forKey: .log) ?? []
        destinationKey = try c.decodeIfPresent(String.self, forKey: .destinationKey)
        incomplete = try c.decodeIfPresent(Bool.self, forKey: .incomplete) ?? false
        recordedThrough = try c.decodeIfPresent(Int64.self, forKey: .recordedThrough)
        namesRecordedThrough = try c.decodeIfPresent(Int64.self, forKey: .namesRecordedThrough)
        rowsRead = try c.decodeIfPresent(Int.self, forKey: .rowsRead)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(kind, forKey: .kind)
        try c.encode(generatedAt, forKey: .generatedAt)
        try c.encode(rangeStart, forKey: .rangeStart)
        try c.encode(rangeEnd, forKey: .rangeEnd)
        try c.encode(source, forKey: .source)
        try c.encode(recordingEnabled, forKey: .recordingEnabled)
        try c.encode(limit, forKey: .limit)
        try c.encode(offset, forKey: .offset)
        try c.encode(hasMore, forKey: .hasMore)
        try c.encode(apps, forKey: .apps)
        try c.encode(destinations, forKey: .destinations)
        try c.encode(unresolved, forKey: .unresolved)
        try c.encode(proposals, forKey: .proposals)
        try c.encode(findings, forKey: .findings)
        try c.encodeIfPresent(overview, forKey: .overview)
        try c.encode(log, forKey: .log)
        try c.encodeIfPresent(destinationKey, forKey: .destinationKey)
        try c.encode(incomplete, forKey: .incomplete)
        try c.encodeIfPresent(recordedThrough, forKey: .recordedThrough)
        try c.encodeIfPresent(namesRecordedThrough, forKey: .namesRecordedThrough)
        try c.encodeIfPresent(rowsRead, forKey: .rowsRead)
    }

    public init(kind: InsightsQueryKind,
                generatedAt: Date = Date(),
                rangeStart: Date,
                rangeEnd: Date,
                source: InsightsDataSource,
                recordingEnabled: Bool,
                limit: Int,
                offset: Int,
                hasMore: Bool,
                apps: [InsightsAppSummary] = [],
                destinations: [InsightsDestinationSummary] = [],
                unresolved: [InsightsUnresolvedDestination] = [],
                proposals: [InsightsProposedRule] = [],
                findings: [InsightsBehaviourFinding] = [],
                overview: InsightsOverview? = nil,
                log: [InsightsLogEntry] = [],
                destinationKey: String? = nil,
                incomplete: Bool = false,
                recordedThrough: Int64? = nil,
                namesRecordedThrough: Int64? = nil,
                rowsRead: Int? = nil) {
        self.schemaVersion = InsightsLimits.schemaVersion
        self.rowsRead = rowsRead
        self.incomplete = incomplete
        self.destinationKey = destinationKey
        self.recordedThrough = recordedThrough
        self.namesRecordedThrough = namesRecordedThrough
        self.kind = kind
        self.generatedAt = generatedAt
        self.rangeStart = rangeStart
        self.rangeEnd = rangeEnd
        self.source = source
        self.recordingEnabled = recordingEnabled
        self.limit = limit
        self.offset = offset
        self.hasMore = hasMore
        self.apps = apps
        self.destinations = destinations
        self.unresolved = unresolved
        self.proposals = proposals
        self.findings = findings
        self.overview = overview
        self.log = log
    }

    /// How far the next page of this list starts past this one's offset:
    /// the history rows the helper read when it says (#777), else the rows
    /// it sent. Never fewer than the rows sent, never more than a page.
    public var pageAdvance: Int {
        let sent = apps.count + destinations.count + unresolved.count + proposals.count + findings.count + log.count
        guard let rowsRead else { return sent }
        return max(sent, min(rowsRead, limit))
    }

    /// Bounds only. Reading our own store back out must never re-judge the
    /// CONTENT of what was stored: a single odd legacy row would otherwise hide
    /// the whole picture from the user, which is exactly what happened in #57.
    public func validateBounds(payloadBytes: Int) throws {
        guard payloadBytes >= 0 && payloadBytes <= InsightsLimits.maxReportBytes else {
            throw InsightsValidationError.oversizedPayload(payloadBytes)
        }
        guard schemaVersion == InsightsLimits.schemaVersion else {
            throw InsightsValidationError.unsupportedVersion(schemaVersion)
        }
        let rows = apps.count + destinations.count + unresolved.count + proposals.count + findings.count + log.count
        guard rows <= InsightsLimits.maxReportRowCount else {
            throw InsightsValidationError.tooManyRows(rows)
        }
    }
}
