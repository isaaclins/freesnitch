import Foundation

/// The pending-alert registry: the only path by which a process that does not
/// own the network extension's callback connection can see and answer a paused
/// flow.
///
/// The shape of the problem, which the rest of this file exists to respect:
/// `FilterDataProvider` pauses a flow and asks the *GUI* over the app-group
/// channel. The helper never sees that flow, and the CLI is deliberately not a
/// notification client (`XPCPeerValidator.isCLI` in `HelperService.listener`).
/// So the GUI registers the alert it is already showing with the helper, the
/// CLI lists and answers through the helper, and the verdict travels back to
/// the GUI, which is the only process that can answer the extension.
///
/// Three properties matter, and each one is a bug this type exists to prevent:
/// - an alert resolves exactly once, so a CLI answer racing the GUI answer
///   cannot decide the same flow twice
/// - a registry entry expires strictly before the flow's own budget, so the
///   CLI can never become a way to pause traffic for longer than the extension
///   already allows
/// - the table is bounded, exactly like the DNS ask table, so a wedged client
///   cannot grow it forever
public enum PendingAlertLimits {
    /// The budget `FilterDataProvider` gives a paused flow, and the same one
    /// `DNSAskCoordinator.askTimeout` uses. Both resume with the fail-open
    /// default when it runs out.
    public static let flowAskTimeout: TimeInterval = 60

    /// Subtracted from the flow budget so a registry entry always dies before
    /// the flow it describes. Answering an alert whose flow already resumed is
    /// pointless, and pretending otherwise would be a lie to the CLI user.
    public static let answerGrace: TimeInterval = 5

    /// The longest a registered alert can stay answerable. Strictly shorter
    /// than `flowAskTimeout`; `Scripts/test_pending_alerts.sh` asserts that
    /// against the real extension and helper sources.
    public static let maxLifetime: TimeInterval = flowAskTimeout - answerGrace

    /// Hard bound on registered alerts. Past this, do not queue: the
    /// registration resolves immediately with the fail-open default, which is
    /// what the GUI and the DNS ask table already do on overflow.
    public static let capacity = 12

    /// Bounded memory of alerts that already finished, so an id that timed out
    /// or was answered gets a specific answer instead of "not found".
    public static let historyCapacity = 64

    public static let maxDescriptorBytes = 8 * 1024
    public static let maxRequestBytes = 8 * 1024
    public static let maxListingBytes = 256 * 1024

    /// Bounds for `--remember <duration>`.
    public static let minRememberDuration: TimeInterval = 60
    public static let maxRememberDuration: TimeInterval = 30 * 24 * 60 * 60
    /// What `--temporary` means when no duration is given.
    public static let temporaryRememberDuration: TimeInterval = 60 * 60
}

public enum PendingAlertError: LocalizedError, Equatable {
    case invalidDescriptor(String)
    case unsupportedScope(String)
    case invalidDuration(String)

    public var errorDescription: String? {
        switch self {
        case .invalidDescriptor(let reason): return "invalid pending alert: \(reason)"
        case .unsupportedScope(let reason): return reason
        case .invalidDuration(let reason): return reason
        }
    }
}

/// The remember scopes a command line answer can pick. They only partly match
/// the alert panel's scopes (see `PendingAlertRuleFactory`).
///
/// On the wire and on the command line each is one word, and a domain level is
/// `domain:<name>`: the name and every name under it, like the alert panel's
/// "cdn.example.com and subdomains" (#831).
public enum PendingAlertScope: Hashable, Sendable, Codable {
    case process
    case domain
    case ip
    case port
    /// A parent of the alert's host (or the host itself), down to its
    /// registrable domain from the Public Suffix List. Which names are levels
    /// of the host is decided against the alert, not here.
    case domainLevel(String)

    public static let domainLevelPrefix = "domain:"

    public var ruleScope: RuleScope {
        switch self {
        case .process: return .process
        case .domain, .domainLevel: return .domain
        case .ip: return .ip
        case .port: return .port
        }
    }

    public var rawValue: String {
        switch self {
        case .process: return "process"
        case .domain: return "domain"
        case .ip: return "ip"
        case .port: return "port"
        case .domainLevel(let level): return Self.domainLevelPrefix + level
        }
    }

    public init?(rawValue: String) {
        switch rawValue {
        case "process": self = .process
        case "domain": self = .domain
        case "ip": self = .ip
        case "port": self = .port
        default:
            guard rawValue.hasPrefix(Self.domainLevelPrefix) else { return nil }
            let level = String(rawValue.dropFirst(Self.domainLevelPrefix.count))
            // A name with at least two labels and nothing a host name cannot
            // hold. Whether it is a level of this alert's host is checked
            // against the alert.
            guard level.contains("."), !level.hasPrefix("."), !level.contains(".."),
                  !level.contains(where: { $0.isWhitespace || $0 == "*" || $0 == "/" || $0 == ":" }),
                  level.utf8.count <= 253 else { return nil }
            self = .domainLevel(level)
        }
    }

    /// Reads what the user typed: the scope words in any case, and a domain
    /// level with case and one final root dot ignored.
    public static func parse(_ value: String) -> PendingAlertScope? {
        let lowered = value.lowercased()
        if lowered.hasPrefix(domainLevelPrefix) {
            let level = lowercasedHostName(String(lowered.dropFirst(domainLevelPrefix.count)))
            return PendingAlertScope(rawValue: domainLevelPrefix + level)
        }
        return PendingAlertScope(rawValue: lowered)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        guard let scope = PendingAlertScope(rawValue: raw) else {
            throw DecodingError.dataCorruptedError(in: container,
                                                   debugDescription: "unknown alert scope `\(raw)`")
        }
        self = scope
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// How long a remembered decision lives. `.no` is the CLI default: answer the
/// flow and store nothing, which is the alert panel with "Remember" unchecked.
public struct PendingAlertRemember: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable {
        case no
        case forever
        case duration
    }

    public let kind: Kind
    /// Seconds, only for `.duration`.
    public let seconds: TimeInterval?

    public static let no = PendingAlertRemember(kind: .no, seconds: nil)
    public static let forever = PendingAlertRemember(kind: .forever, seconds: nil)

    public static func duration(_ seconds: TimeInterval) -> PendingAlertRemember {
        PendingAlertRemember(kind: .duration, seconds: seconds)
    }

    public var storesRule: Bool { kind != .no }

    public func expiration(from now: Date) -> Date? {
        guard kind == .duration, let seconds else { return nil }
        return now.addingTimeInterval(seconds)
    }

    public var describedValue: String {
        switch kind {
        case .no: return "no"
        case .forever: return "forever"
        case .duration: return PendingAlertDuration.describe(seconds ?? 0)
        }
    }

    public func validate() throws {
        guard kind == .duration else { return }
        guard let seconds else {
            throw PendingAlertError.invalidDuration("a remembered duration is missing its length")
        }
        try PendingAlertDuration.validate(seconds)
    }
}

/// When each question on screen stops being answerable (#225). An unanswered
/// question is closed with the fail-open allow once its window, the registry's
/// `maxLifetime`, has passed: before the extension's own timeout, so the app's
/// reply is the one the flow gets and the next question comes up.
///
/// Suspending clock, like the extension's own ask timeout (which counts
/// `DispatchTime` uptime): it ignores changes to the wall clock and pauses
/// while the Mac sleeps, so a question on screen at sleep keeps the rest of
/// its window after waking instead of being closed with an allow (#559).
public struct PendingAlertDeadlines: Sendable {
    private var deadlines: [UUID: SuspendingClock.Instant] = [:]

    public init() {}

    public var count: Int { deadlines.count }

    public mutating func start(_ id: UUID, at now: SuspendingClock.Instant) {
        deadlines[id] = now.advanced(by: .seconds(PendingAlertLimits.maxLifetime))
    }

    public mutating func end(_ id: UUID) {
        deadlines[id] = nil
    }

    /// The questions whose window has passed, oldest deadline first.
    public func due(at now: SuspendingClock.Instant) -> [UUID] {
        deadlines.filter { $0.value <= now }.sorted { $0.value < $1.value }.map(\.key)
    }
}

/// Parses `5m`, `90s`, `2h`, `7d`, and `forever`. Kept here rather than in the
/// CLI parser so the helper validates the same bounds it is told about.
public enum PendingAlertDuration {
    public static func parse(_ value: String) throws -> PendingAlertRemember {
        let text = value.trimmingCharacters(in: .whitespaces).lowercased()
        guard !text.isEmpty else {
            throw PendingAlertError.invalidDuration("a remembered duration cannot be empty")
        }
        if text == "forever" || text == "permanent" || text == "always" {
            return .forever
        }
        let unit = text.last!
        let multiplier: TimeInterval
        switch unit {
        case "s": multiplier = 1
        case "m": multiplier = 60
        case "h": multiplier = 3600
        case "d": multiplier = 86400
        default:
            throw PendingAlertError.invalidDuration(
                "`\(value)` is not a duration; use forever or a number followed by s, m, h, or d, for example 30m")
        }
        let amount = text.dropLast()
        guard let count = Double(amount), count > 0 else {
            throw PendingAlertError.invalidDuration(
                "`\(value)` is not a duration; use forever or a number followed by s, m, h, or d, for example 30m")
        }
        let seconds = count * multiplier
        try validate(seconds)
        return .duration(seconds)
    }

    public static func validate(_ seconds: TimeInterval) throws {
        guard seconds >= PendingAlertLimits.minRememberDuration else {
            throw PendingAlertError.invalidDuration(
                "a remembered decision must last at least \(Int(PendingAlertLimits.minRememberDuration)) seconds")
        }
        guard seconds <= PendingAlertLimits.maxRememberDuration else {
            throw PendingAlertError.invalidDuration(
                "a remembered decision cannot last longer than \(Int(PendingAlertLimits.maxRememberDuration / 86400)) days; use forever for a permanent rule")
        }
    }

    public static func describe(_ seconds: TimeInterval) -> String {
        if seconds >= 86400, seconds.truncatingRemainder(dividingBy: 86400) == 0 {
            return "\(Int(seconds / 86400))d"
        }
        if seconds >= 3600, seconds.truncatingRemainder(dividingBy: 3600) == 0 {
            return "\(Int(seconds / 3600))h"
        }
        if seconds >= 60, seconds.truncatingRemainder(dividingBy: 60) == 0 {
            return "\(Int(seconds / 60))m"
        }
        return "\(Int(seconds))s"
    }
}

/// What the CLI is shown about a paused flow. This is a copy, not a handle:
/// the flow itself stays with the GUI and the extension.
public struct PendingAlertDescriptor: Codable, Sendable, Equatable, Identifiable {
    public let id: UUID
    public let processName: String
    public let processPath: String
    public let processBundleId: String?
    /// The team that signed `processBundleId` (#364). A rule made from this
    /// alert records it, so another team's binary with the same identifier
    /// does not get the answer.
    public let processTeamId: String?
    /// The bundle id the Info.plist claims when it is not the signed one. Ask
    /// rules match it too, so where the answer's rule goes depends on it (#880).
    public let claimedBundleId: String?
    public let remoteHost: String
    public let remoteIP: String
    public let remotePort: Int
    public let direction: RuleDirection
    public let protocolName: String
    public let askedAt: Date
    public let expiresAt: Date

    public init(id: UUID,
                processName: String,
                processPath: String,
                processBundleId: String?,
                processTeamId: String? = nil,
                claimedBundleId: String? = nil,
                remoteHost: String,
                remoteIP: String,
                remotePort: Int,
                direction: RuleDirection,
                protocolName: String,
                askedAt: Date,
                expiresAt: Date) {
        self.id = id
        self.processName = processName
        self.processPath = processPath
        self.processBundleId = processBundleId
        self.processTeamId = processTeamId
        self.claimedBundleId = claimedBundleId
        self.remoteHost = remoteHost
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.direction = direction
        self.protocolName = protocolName
        self.askedAt = askedAt
        self.expiresAt = expiresAt
    }

    public init(id: UUID, connection: Connection, askedAt: Date = Date(), expiresAt: Date) {
        self.init(id: id,
                  processName: connection.processName,
                  processPath: connection.processPath,
                  processBundleId: connection.processBundleId,
                  processTeamId: connection.processTeamId,
                  // Any app can claim any text; one too long to send is left out,
                  // so it cannot hide the alert from the command line.
                  claimedBundleId: connection.claimedBundleId.flatMap { $0.count <= 512 ? $0 : nil },
                  remoteHost: connection.remoteHost,
                  remoteIP: connection.remoteIP,
                  remotePort: connection.remotePort,
                  direction: connection.direction,
                  protocolName: connection.protocolName,
                  askedAt: askedAt,
                  expiresAt: expiresAt)
    }

    /// The name if one is known, otherwise the address. Never invented.
    public var destination: String {
        remoteHost.isEmpty ? remoteIP : remoteHost
    }

    public var hasHostname: Bool {
        !remoteHost.isEmpty && PFHostValidator.kind(for: remoteHost) == .hostname
    }

    public func secondsRemaining(now: Date = Date()) -> Int {
        max(0, Int(expiresAt.timeIntervalSince(now).rounded()))
    }

    public func withExpiration(_ date: Date) -> PendingAlertDescriptor {
        PendingAlertDescriptor(id: id,
                               processName: processName,
                               processPath: processPath,
                               processBundleId: processBundleId,
                               processTeamId: processTeamId,
                               claimedBundleId: claimedBundleId,
                               remoteHost: remoteHost,
                               remoteIP: remoteIP,
                               remotePort: remotePort,
                               direction: direction,
                               protocolName: protocolName,
                               askedAt: askedAt,
                               expiresAt: date)
    }

    public func validate() throws {
        guard remotePort >= 0, remotePort <= 65535 else {
            throw PendingAlertError.invalidDescriptor("remote port \(remotePort) is out of range")
        }
        guard processName.count <= 512, processPath.count <= 1024,
              remoteHost.count <= 512, remoteIP.count <= 128,
              (processBundleId?.count ?? 0) <= 512, (processTeamId?.count ?? 0) <= 64,
              (claimedBundleId?.count ?? 0) <= 512,
              protocolName.count <= 32 else {
            throw PendingAlertError.invalidDescriptor("a descriptor field exceeds its length bound")
        }
    }
}

/// Who answered. The registry records this so the loser of a race is told what
/// beat it instead of a generic failure.
public enum PendingAlertAnswerer: String, Codable, Sendable {
    case cli
    case gui
}

/// Delivered to whoever registered the alert (the GUI) when it finishes. This
/// is the value that lets the GUI answer the extension.
public struct PendingAlertResolution: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable {
        /// A human answered, through the GUI or through the CLI.
        case answered
        /// The registrant answered it itself and took the entry back.
        case withdrawn
        /// Nobody answered inside the registry's budget. The flow still
        /// resumes on its own timeout with the fail-open default.
        case expired
        /// The registry was full. Nothing was queued.
        case overflow
    }

    public let kind: Kind
    public let allow: Bool?
    public let answeredBy: PendingAlertAnswerer?
    public let at: Date

    public init(kind: Kind, allow: Bool?, answeredBy: PendingAlertAnswerer?, at: Date) {
        self.kind = kind
        self.allow = allow
        self.answeredBy = answeredBy
        self.at = at
    }

    public static func answered(allow: Bool, by answerer: PendingAlertAnswerer, at: Date = Date()) -> Self {
        Self(kind: .answered, allow: allow, answeredBy: answerer, at: at)
    }

    public static func withdrawn(at: Date = Date()) -> Self {
        Self(kind: .withdrawn, allow: nil, answeredBy: .gui, at: at)
    }

    public static func expired(at: Date = Date()) -> Self {
        Self(kind: .expired, allow: nil, answeredBy: nil, at: at)
    }

    public static func overflow(at: Date = Date()) -> Self {
        Self(kind: .overflow, allow: nil, answeredBy: nil, at: at)
    }

    /// The verdict to apply to the flow, or nil when this resolution carries no
    /// human decision. A nil here is never a deny: the caller falls back to the
    /// same fail-open default the extension uses on timeout.
    public var flowVerdict: Bool? {
        kind == .answered ? allow : nil
    }
}

/// The answer a caller sends for one alert.
public struct PendingAlertAnswer: Codable, Sendable, Equatable {
    public let allow: Bool
    public let scope: PendingAlertScope?
    public let remember: PendingAlertRemember

    public init(allow: Bool, scope: PendingAlertScope? = nil, remember: PendingAlertRemember = .no) {
        self.allow = allow
        self.scope = scope
        self.remember = remember
    }

    public func validate() throws {
        try remember.validate()
        if scope != nil, !remember.storesRule {
            throw PendingAlertError.unsupportedScope(
                "a scope only applies to a remembered decision; add --remember or --temporary")
        }
    }
}

public struct PendingAlertAnswerRequest: Codable, Sendable {
    public let id: UUID
    public let answer: PendingAlertAnswer

    public init(id: UUID, answer: PendingAlertAnswer) {
        self.id = id
        self.answer = answer
    }
}

/// The reply to `alerts answer`, including the specific reason an id could not
/// be answered.
public struct PendingAlertAnswerResponse: Codable, Sendable {
    public enum State: String, Codable, Sendable {
        case answered
        case alreadyAnswered = "already-answered"
        case expired
        /// The app that showed the alert disconnected before anyone answered.
        /// The flow is not resumed yet: the extension resumes it with the
        /// fail-open default when its own ask timeout runs out (#203).
        case ownerDisconnected = "owner-disconnected"
        case unknown
    }

    public let id: UUID
    public let state: State
    public let allow: Bool?
    public let answeredBy: PendingAlertAnswerer?
    public let resolvedAt: Date?
    public let descriptor: PendingAlertDescriptor?
    public let ruleStored: Bool
    public let ruleID: UUID?
    public let ruleMessage: String?
    public let message: String

    public init(id: UUID,
                state: State,
                allow: Bool? = nil,
                answeredBy: PendingAlertAnswerer? = nil,
                resolvedAt: Date? = nil,
                descriptor: PendingAlertDescriptor? = nil,
                ruleStored: Bool = false,
                ruleID: UUID? = nil,
                ruleMessage: String? = nil,
                message: String) {
        self.id = id
        self.state = state
        self.allow = allow
        self.answeredBy = answeredBy
        self.resolvedAt = resolvedAt
        self.descriptor = descriptor
        self.ruleStored = ruleStored
        self.ruleID = ruleID
        self.ruleMessage = ruleMessage
        self.message = message
    }
}

/// What `alerts list` returns. An empty list is never presented as a failure,
/// and never without saying why it is empty.
public struct PendingAlertListing: Codable, Sendable {
    public let alerts: [PendingAlertDescriptor]
    public let guiAttached: Bool
    public let capacity: Int
    public let reason: String?

    public static let noGUIReason = """
        No FreeFirewall app is connected to the helper. Connection alerts are raised by the network \
        extension against the running app, so none can exist and none can be answered while the app \
        is not running. Flows still resume with the fail-open default when their ask timeout expires.
        """

    public static let noneReason = "No connection alert is waiting for an answer."

    public init(alerts: [PendingAlertDescriptor], guiAttached: Bool, capacity: Int = PendingAlertLimits.capacity) {
        self.alerts = alerts
        self.guiAttached = guiAttached
        self.capacity = capacity
        if !alerts.isEmpty {
            self.reason = nil
        } else if guiAttached {
            self.reason = Self.noneReason
        } else {
            self.reason = Self.noGUIReason
        }
    }
}

/// Turns a command line answer into the rule it asked to remember, using the
/// CLI's own scopes (process, domain, ip and port). The alert panel's scopes
/// only partly overlap: it has no port-only rule, and the CLI has no
/// address-and-port rule.
public enum PendingAlertRuleFactory {
    /// The scope the GUI would pick: the name when one is known, the address
    /// otherwise. Never a rule that matches nothing.
    public static func defaultScope(for descriptor: PendingAlertDescriptor) -> PendingAlertScope {
        descriptor.hasHostname ? .domain : .ip
    }

    /// The names `--scope domain:<name>` accepts for this alert, nearest
    /// first: the host and its parents down to the registrable domain. Empty
    /// for an alert known only by its address, and when the list is missing.
    public static func domainLevels(for descriptor: PendingAlertDescriptor,
                                    suffixes: PublicSuffixList?) -> [String] {
        guard descriptor.hasHostname, let suffixes else { return [] }
        return suffixes.domainLevels(of: descriptor.remoteHost)
    }

    /// The level a `domain:<name>` scope stands for, in the host's own form.
    /// Throws when the name is not a level of this alert's host: a name that
    /// is not a parent of the host, or one the Public Suffix List says many
    /// owners share (`co.uk`, `github.io`). The helper checks this before it
    /// answers the flow, so a wrong name answers nothing.
    public static func checkedDomainLevel(_ level: String,
                                          for descriptor: PendingAlertDescriptor,
                                          suffixes: PublicSuffixList?) throws -> String {
        guard descriptor.hasHostname else {
            throw PendingAlertError.unsupportedScope(
                "this alert has no host name, so it has no domain levels; use --scope ip")
        }
        guard let suffixes else {
            throw PendingAlertError.unsupportedScope(
                "the Public Suffix List is missing from the app, so no domain level can be checked; use --scope domain")
        }
        if let matched = suffixes.domainLevel(matching: level, of: descriptor.remoteHost) {
            return matched
        }
        let offered = suffixes.domainLevels(of: descriptor.remoteHost)
        let choices = offered.isEmpty
            ? "this host has no domain level, so use --scope domain"
            : "this alert offers " + offered.map { "domain:\($0)" }.joined(separator: ", ")
        throw PendingAlertError.unsupportedScope(
            "`\(level)` is not a domain level of \(descriptor.remoteHost): \(choices)")
    }

    /// Why an answer must be refused before it answers anything, or nil.
    /// Only a domain level is checked this early (#831): it is the one scope
    /// whose names are typed, so a typo or a shared suffix is refused while
    /// the alert is still waiting and can be answered again. An alert that is
    /// no longer waiting is left to the claim, which says why.
    public static func refusalBeforeAnswer(_ request: PendingAlertAnswerRequest,
                                           waiting: [PendingAlertDescriptor],
                                           suffixes: PublicSuffixList?) -> String? {
        guard request.answer.remember.storesRule,
              case .domainLevel(let level) = request.answer.scope,
              let alert = waiting.first(where: { $0.id == request.id }) else { return nil }
        do {
            _ = try checkedDomainLevel(level, for: alert, suffixes: suffixes)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    public static func rule(for descriptor: PendingAlertDescriptor,
                            answer: PendingAlertAnswer,
                            profile: String,
                            suffixes: PublicSuffixList? = nil,
                            stored: [Rule] = [],
                            now: Date = Date()) throws -> Rule? {
        guard answer.remember.storesRule else { return nil }
        let scope = answer.scope ?? defaultScope(for: descriptor)
        let action: RuleAction = answer.allow ? .allow : .deny
        let expiresAt = answer.remember.expiration(from: now)
        let temporary = expiresAt != nil
        let notes = "Created from “freefirewall alerts answer”"

        switch scope {
        case .process:
            guard descriptor.processBundleId != nil || !descriptor.processPath.isEmpty else {
                throw PendingAlertError.unsupportedScope(
                    "this alert carries no application identity, so a process-scoped rule would match nothing")
            }
            let rule = Rule(processBundleId: descriptor.processBundleId,
                            processTeamId: descriptor.processTeamId,
                            processPath: descriptor.processPath.isEmpty ? nil : descriptor.processPath,
                            processName: descriptor.processName.isEmpty ? nil : descriptor.processName,
                            direction: descriptor.direction,
                            action: action,
                            scope: .process,
                            profile: profile,
                            notes: notes,
                            temporary: temporary,
                            expiresAt: expiresAt)
            // The same placement as the alert window's answer (#880).
            let asked = Connection(pid: 0,
                                   processName: descriptor.processName,
                                   processPath: descriptor.processPath,
                                   processBundleId: descriptor.processBundleId,
                                   processTeamId: descriptor.processTeamId,
                                   claimedBundleId: descriptor.claimedBundleId,
                                   remoteHost: descriptor.remoteHost,
                                   remoteIP: descriptor.remoteIP,
                                   remotePort: descriptor.remotePort,
                                   direction: descriptor.direction)
            return asked.placingBelowOtherRules(rule, stored: stored)
        case .domain:
            guard descriptor.hasHostname else {
                throw PendingAlertError.unsupportedScope(
                    "this alert has no resolvable host name, so a domain-scoped rule would match nothing; use --scope ip")
            }
            return Rule(processBundleId: descriptor.processBundleId,
                        processTeamId: descriptor.processTeamId,
                        processPath: descriptor.processPath.isEmpty ? nil : descriptor.processPath,
                        processName: descriptor.processName.isEmpty ? nil : descriptor.processName,
                        remoteHost: descriptor.remoteHost,
                        direction: descriptor.direction,
                        action: action,
                        scope: .domain,
                        profile: profile,
                        notes: notes,
                        temporary: temporary,
                        expiresAt: expiresAt)
        case .domainLevel(let level):
            // The same rule the alert panel saves for "<level> and
            // subdomains": `*.<level>`, which covers the level itself and
            // every name under it.
            let matched = try checkedDomainLevel(level, for: descriptor, suffixes: suffixes)
            return Rule(processBundleId: descriptor.processBundleId,
                        processTeamId: descriptor.processTeamId,
                        processPath: descriptor.processPath.isEmpty ? nil : descriptor.processPath,
                        processName: descriptor.processName.isEmpty ? nil : descriptor.processName,
                        remoteHost: "*." + matched,
                        direction: descriptor.direction,
                        action: action,
                        scope: .domain,
                        profile: profile,
                        notes: notes,
                        temporary: temporary,
                        expiresAt: expiresAt)
        case .ip:
            guard !descriptor.remoteIP.isEmpty,
                  RuleAddressValidator.rejectionReason(forRemoteIP: descriptor.remoteIP) == nil else {
                throw PendingAlertError.unsupportedScope(
                    "this alert has no usable remote address, so an address-scoped rule would match nothing")
            }
            return Rule(processBundleId: descriptor.processBundleId,
                        processTeamId: descriptor.processTeamId,
                        processPath: descriptor.processPath.isEmpty ? nil : descriptor.processPath,
                        processName: descriptor.processName.isEmpty ? nil : descriptor.processName,
                        remoteIP: descriptor.remoteIP,
                        direction: descriptor.direction,
                        action: action,
                        scope: .ip,
                        profile: profile,
                        notes: notes,
                        temporary: temporary,
                        expiresAt: expiresAt)
        case .port:
            guard descriptor.remotePort > 0 else {
                throw PendingAlertError.unsupportedScope(
                    "this alert carries no remote port, so a port-scoped rule would match nothing")
            }
            return Rule(processBundleId: descriptor.processBundleId,
                        processTeamId: descriptor.processTeamId,
                        processPath: descriptor.processPath.isEmpty ? nil : descriptor.processPath,
                        processName: descriptor.processName.isEmpty ? nil : descriptor.processName,
                        remotePort: descriptor.remotePort,
                        direction: descriptor.direction,
                        action: action,
                        scope: .port,
                        profile: profile,
                        notes: notes,
                        temporary: temporary,
                        expiresAt: expiresAt)
        }
    }
}

/// The bounded table of alerts that can currently be answered from outside the
/// process that owns the flow.
///
/// Every rule here mirrors `DNSAskCoordinator`: no completion runs while the
/// lock is held, every entry has one exit, and the table cannot grow past its
/// capacity.
public final class PendingAlertRegistry: @unchecked Sendable {
    /// Fail open, exactly like the extension's no-GUI path and the DNS ask
    /// table. A registration that cannot be queued, or an alert nobody
    /// answers, must never turn into a block.
    public static let defaultDecision = true

    public enum Admission: Equatable {
        /// Queued; the resolution callback will run exactly once, later.
        case registered
        /// Nothing was queued. The callback already ran with this resolution.
        case resolvedImmediately(PendingAlertResolution)
    }

    /// Why an id cannot be answered. Each case is a distinct, specific answer;
    /// none of them is a generic failure.
    public enum AnswerOutcome: Equatable {
        case answered(PendingAlertDescriptor)
        case alreadyAnswered(by: PendingAlertAnswerer, at: Date)
        case expired(at: Date)
        /// The app that registered it went away before an answer (#203).
        case ownerDisconnected(at: Date)
        case unknown
    }

    private struct Entry {
        let descriptor: PendingAlertDescriptor
        /// When the entry expires on `uptime`. `descriptor.expiresAt` is the
        /// same moment in wall-clock time, kept for display only: a change of
        /// the system clock must not expire a live question early, and sleep
        /// must not use up its window (#559).
        let deadline: SuspendingClock.Instant
        let ownerKey: ObjectIdentifier?
        let resolve: (PendingAlertResolution) -> Void
    }

    private enum HistoryOutcome: Equatable {
        case answered(by: PendingAlertAnswerer)
        case expired
        case ownerDisconnected
    }

    private var entries: [UUID: Entry] = [:]
    private var history: [UUID: (outcome: HistoryOutcome, at: Date)] = [:]
    private var historyOrder: [UUID] = []
    private let lock = NSLock()
    /// Runs `fire` once, `after` seconds from now.
    public typealias ExpiryScheduler = (_ after: TimeInterval, _ fire: @escaping () -> Void) -> Void
    private let scheduleExpiry: ExpiryScheduler
    /// The clock entries expire on. It pauses during sleep and ignores the
    /// wall clock, like the extension's ask timeout and the expiry queue's
    /// `DispatchTime` (#559).
    public typealias UptimeClock = () -> SuspendingClock.Instant
    private let uptime: UptimeClock

    /// By default expiry runs on its own utility queue. It must never share a
    /// queue with XPC handling, because an expiry that waits behind a request
    /// is the same hang it exists to break. A test passes its own scheduler so
    /// it can fire an expiry when it chooses instead of waiting for real time,
    /// and its own uptime clock so it can move time without the wall clock.
    public init(scheduleExpiry: ExpiryScheduler? = nil,
                uptime: @escaping UptimeClock = { SuspendingClock.now }) {
        self.uptime = uptime
        if let scheduleExpiry {
            self.scheduleExpiry = scheduleExpiry
        } else {
            let expiryQueue = DispatchQueue(label: "io.isaaclins.freesnitch.pending-alert-expiry", qos: .utility)
            self.scheduleExpiry = { after, fire in
                expiryQueue.asyncAfter(deadline: .now() + after, execute: fire)
            }
        }
    }

    /// Number of alerts currently answerable. Test seam and diagnostics.
    public var count: Int {
        lock.lock()
        let value = entries.count
        lock.unlock()
        return value
    }

    /// Registers an alert the caller is already showing.
    ///
    /// The deadline is clamped to `PendingAlertLimits.maxLifetime`, so a caller
    /// cannot ask the helper to hold an answerable entry for longer than the
    /// flow's own budget however wrong its clock or its arithmetic is.
    @discardableResult
    public func register(_ descriptor: PendingAlertDescriptor,
                         ownerKey: ObjectIdentifier? = nil,
                         now: Date = Date(),
                         onResolve: @escaping (PendingAlertResolution) -> Void) -> Admission {
        let ceiling = now.addingTimeInterval(PendingAlertLimits.maxLifetime)
        let deadline = min(descriptor.expiresAt, ceiling)
        guard deadline > now else {
            let resolution = PendingAlertResolution.expired(at: now)
            onResolve(resolution)
            return .resolvedImmediately(resolution)
        }
        let clamped = descriptor.withExpiration(deadline)

        lock.lock()
        if entries.count >= PendingAlertLimits.capacity || entries[clamped.id] != nil {
            lock.unlock()
            // Do not queue past the bound, and never replace a live entry: the
            // caller resumes the flow with the fail-open default instead, which
            // is what the GUI and the DNS ask table already do here.
            let resolution = PendingAlertResolution.overflow(at: now)
            onResolve(resolution)
            return .resolvedImmediately(resolution)
        }
        let budget = deadline.timeIntervalSince(now)
        entries[clamped.id] = Entry(descriptor: clamped,
                                    deadline: uptime().advanced(by: .nanoseconds(Int64(budget * 1_000_000_000))),
                                    ownerKey: ownerKey,
                                    resolve: onResolve)
        lock.unlock()

        scheduleExpiry(budget) { [weak self] in
            self?.expire(id: clamped.id)
        }
        return .registered
    }

    /// Answers one alert. The entry is removed under the lock, so exactly one
    /// caller can ever win; every later caller is told what beat it.
    public func answer(id: UUID,
                       allow: Bool,
                       by answerer: PendingAlertAnswerer,
                       now: Date = Date()) -> AnswerOutcome {
        lock.lock()
        guard let entry = entries.removeValue(forKey: id) else {
            let recorded = history[id]
            lock.unlock()
            return Self.outcome(for: recorded)
        }
        record(id: id, outcome: .answered(by: answerer), at: now)
        lock.unlock()
        entry.resolve(.answered(allow: allow, by: answerer, at: now))
        return .answered(entry.descriptor)
    }

    /// The registrant took the alert back because a human answered it there.
    /// This is a claim, not a cancellation: it closes the entry so a CLI answer
    /// arriving afterwards is told the GUI already answered.
    public func withdraw(id: UUID, now: Date = Date()) -> AnswerOutcome {
        lock.lock()
        guard let entry = entries.removeValue(forKey: id) else {
            let recorded = history[id]
            lock.unlock()
            return Self.outcome(for: recorded)
        }
        record(id: id, outcome: .answered(by: .gui), at: now)
        lock.unlock()
        entry.resolve(.withdrawn(at: now))
        return .answered(entry.descriptor)
    }

    /// Drops every entry registered over a connection that went away. Their
    /// flows are still resumed by the extension's own timeout, which has not
    /// necessarily run out yet, so they are recorded as disconnected rather
    /// than expired: a later answer must not be told the flow already resumed
    /// (#203).
    public func withdrawAll(ownerKey: ObjectIdentifier, now: Date = Date()) {
        lock.lock()
        let doomed = entries.filter { $0.value.ownerKey == ownerKey }
        for id in doomed.keys {
            entries.removeValue(forKey: id)
            record(id: id, outcome: .ownerDisconnected, at: now)
        }
        lock.unlock()
        for entry in doomed.values { entry.resolve(.withdrawn(at: now)) }
    }

    /// The alerts that can be answered right now, oldest first. Due entries are
    /// expired first, so a caller can never be shown an alert it cannot answer.
    /// Each one's `expiresAt` is read off its uptime deadline against `now`,
    /// so `freefirewall alerts` shows the time actually left after a sleep or a
    /// change of the system clock (#559).
    public func pending(now: Date = Date()) -> [PendingAlertDescriptor] {
        expireDueEntries(now: now)
        let current = uptime()
        lock.lock()
        let descriptors = entries.values.map { entry in
            let left = current.duration(to: entry.deadline).components
            let seconds = Double(left.seconds) + Double(left.attoseconds) / 1e18
            return entry.descriptor.withExpiration(now.addingTimeInterval(seconds))
        }
        lock.unlock()
        return descriptors.sorted { $0.askedAt < $1.askedAt }
    }

    /// Expires everything whose budget has run out on the uptime clock. The
    /// scheduled timer calls the same path; this exists so a read, or a test,
    /// cannot observe an entry that is already past its deadline. `now` only
    /// stamps the history; it never decides what is due (#559).
    public func expireDueEntries(now: Date = Date()) {
        let current = uptime()
        lock.lock()
        let due = entries.filter { $0.value.deadline <= current }
        for id in due.keys {
            entries.removeValue(forKey: id)
            record(id: id, outcome: .expired, at: now)
        }
        lock.unlock()
        for entry in due.values { entry.resolve(.expired(at: now)) }
    }

    private func expire(id: UUID, now: Date = Date()) {
        lock.lock()
        guard let entry = entries.removeValue(forKey: id) else {
            lock.unlock()
            return
        }
        record(id: id, outcome: .expired, at: now)
        lock.unlock()
        entry.resolve(.expired(at: now))
    }

    /// Caller holds the lock.
    private func record(id: UUID, outcome: HistoryOutcome, at: Date) {
        if history[id] == nil { historyOrder.append(id) }
        history[id] = (outcome, at)
        while historyOrder.count > PendingAlertLimits.historyCapacity {
            let oldest = historyOrder.removeFirst()
            history.removeValue(forKey: oldest)
        }
    }

    private static func outcome(for recorded: (outcome: HistoryOutcome, at: Date)?) -> AnswerOutcome {
        guard let recorded else { return .unknown }
        switch recorded.outcome {
        case .answered(let answerer): return .alreadyAnswered(by: answerer, at: recorded.at)
        case .expired: return .expired(at: recorded.at)
        case .ownerDisconnected: return .ownerDisconnected(at: recorded.at)
        }
    }
}

extension Connection {
    /// What a remembered "This host" answer keys on: the name when the flow
    /// carries a real one, the address otherwise. The extension puts the
    /// address in `remoteHost` when a flow has no name, so testing that field
    /// for emptiness stored a numeric address as a hostname rule (#224). Such
    /// a rule is an address rule, and it has to keep matching that address
    /// when a later flow to it also carries a name.
    public var rememberedHostDestination: (host: String?, ip: String?) {
        let kind = remoteHost.isEmpty ? nil : PFHostValidator.kind(for: remoteHost)
        if !remoteHost.isEmpty, kind != .ip, kind != .cidr {
            return (remoteHost, nil)
        }
        return (nil, remoteIP.isEmpty ? remoteHost : remoteIP)
    }
}
