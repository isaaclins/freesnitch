import Foundation

/// The single policy boundary for rule payloads crossing process boundaries.
/// Every caller validates the encoded byte count before asking JSON to decode,
/// then validates the complete decoded value before it can be committed.
public enum RuleTransportBoundary {
    /// The live payload is streamed over XPC, so it is bounded generously
    /// enough that a policy at `maximumDecodedRuleCount` genuinely fits.
    /// A realistic rule costs roughly 570 bytes encoded, so the maximum rule
    /// count needs about 2.3 MB; this leaves headroom for long process paths
    /// and notes without admitting an unbounded payload.
    public static let maximumEncodedSnapshotBytes = 8 * 1024 * 1024
    public static let maximumEncodedRuleBatchBytes = maximumEncodedSnapshotBytes
    public static let maximumEncodedSingleRuleBytes = 32 * 1024
    public static let maximumDecodedRuleCount = 4096

    /// The boot snapshot is different in kind: it is persisted by the system
    /// inside NEFilterManager provider preferences rather than streamed, so it
    /// stays small deliberately. Its rule cap is derived from its byte cap at
    /// the measured cost per rule, so this channel is self-consistent too.
    /// Exceeding it is reported as a persistence failure by the caller rather
    /// than silently truncating policy.
    public static let maximumEncodedBootSnapshotBytes = 512 * 1024
    public static let maximumBootSnapshotRuleCount = 800

    public static let maximumProcessBundleIDBytes = 256
    /// A team id is ten characters; the bound only keeps junk out.
    public static let maximumTeamIdLength = 64
    public static let maximumProcessPathBytes = 4096
    public static let maximumProcessNameBytes = 256
    public static let maximumRemoteHostBytes = 255
    public static let maximumRemoteIPBytes = 45
    public static let maximumProfileBytes = 256
    public static let maximumGroupNameBytes = 256
    public static let maximumNotesBytes = 8192
    /// The rule store keeps priority and hit count in 32-bit SQLite
    /// columns, so a value outside these ranges can't be saved (#202).
    public static let priorityRange = Int(Int32.min)...Int(Int32.max)
    public static let hitCountRange = 0...Int(Int32.max)

    public enum PayloadKind: String, Sendable {
        case snapshot
        case bootSnapshot
        case ruleBatch
        case singleRule

        fileprivate var label: String {
            switch self {
            case .snapshot: return String(localized: "rule snapshot", comment: "Starts the message \"… payload is oversized\"")
            case .bootSnapshot: return String(localized: "boot rule snapshot", comment: "Starts the message \"… payload is oversized\"")
            case .ruleBatch: return String(localized: "rule batch", comment: "Starts the message \"… payload is oversized\"")
            case .singleRule: return String(localized: "single rule", comment: "Starts the message \"… payload is oversized\"")
            }
        }
    }

    public enum ValidationError: Error, LocalizedError, Equatable, Sendable {
        case oversized(kind: PayloadKind, actualBytes: Int, maximumBytes: Int)
        case tooManyRules(actualCount: Int, maximumCount: Int)
        case fieldTooLong(field: String, actualBytes: Int, maximumBytes: Int)
        case invalidField(field: String, reason: String)

        public var errorDescription: String? {
            switch self {
            case .oversized(let kind, let actualBytes, let maximumBytes):
                return String(localized: "\(kind.label) payload is oversized: \(actualBytes) bytes (maximum \(maximumBytes)).")
            case .tooManyRules(let actualCount, let maximumCount):
                return String(localized: "rule payload contains too many rules: \(actualCount) (maximum \(maximumCount)).")
            case .fieldTooLong(let field, let actualBytes, let maximumBytes):
                return String(localized: "rule field \(field) is too long: \(actualBytes) UTF-8 bytes (maximum \(maximumBytes)).")
            case .invalidField(let field, let reason):
                return String(localized: "invalid rule field \(field): \(reason).")
            }
        }
    }

    /// These checks intentionally inspect only `Data.count`. They are the
    /// pre-decode half of the boundary and must stay free of JSON decoding.
    public static func validateSnapshotBytes(_ data: Data) throws {
        try validateEncodedBytes(data, kind: .snapshot, maximum: maximumEncodedSnapshotBytes)
    }

    public static func validateBootSnapshotBytes(_ data: Data) throws {
        try validateEncodedBytes(data, kind: .bootSnapshot, maximum: maximumEncodedBootSnapshotBytes)
    }

    public static func validateRuleBatchBytes(_ data: Data) throws {
        try validateEncodedBytes(data, kind: .ruleBatch, maximum: maximumEncodedRuleBatchBytes)
    }

    public static func validateSingleRuleBytes(_ data: Data) throws {
        try validateEncodedBytes(data, kind: .singleRule, maximum: maximumEncodedSingleRuleBytes)
    }

    public static func validate(snapshot: SharedRuleBridge.Snapshot) throws {
        try validate(rules: snapshot.rules)
    }

    /// Validates the whole array. No prefix or subset is ever accepted.
    public static func validate(rules: [Rule]) throws {
        guard rules.count <= maximumDecodedRuleCount else {
            throw ValidationError.tooManyRules(actualCount: rules.count,
                                               maximumCount: maximumDecodedRuleCount)
        }
        for rule in rules {
            try validate(rule: rule)
        }
    }

    /// A team id as Apple issues it (ten upper-case letters and digits), or
    /// `"apple"`, the signer recorded for Apple's own code
    /// (`CodeSigningIdentity.appleTeam`, spelled out so this file stands alone).
    public static func isWellFormedTeamId(_ team: String) -> Bool {
        if team == "apple" { return true }
        return team.utf8.count == 10 && team.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) }
    }

    public static func validate(rule: Rule) throws {
        try validateLength(rule.processBundleId, field: "processBundleId", maximum: maximumProcessBundleIDBytes)
        try validateLength(rule.processTeamId, field: "processTeamId", maximum: maximumTeamIdLength)
        // A malformed team could never match, so the rule would silently
        // never apply (#364).
        if let team = rule.processTeamId, !team.isEmpty, !isWellFormedTeamId(team) {
            throw ValidationError.invalidField(field: "processTeamId",
                                               reason: "expected a ten-character Apple team id or \"apple\"")
        }
        try validateLength(rule.processPath, field: "processPath", maximum: maximumProcessPathBytes)
        try validateLength(rule.processName, field: "processName", maximum: maximumProcessNameBytes)
        try validateLength(rule.remoteHost, field: "remoteHost", maximum: maximumRemoteHostBytes)
        try validateLength(rule.remoteIP, field: "remoteIP", maximum: maximumRemoteIPBytes)
        try validateLength(rule.profile, field: "profile", maximum: maximumProfileBytes)
        try validateLength(rule.groupName, field: "groupName", maximum: maximumGroupNameBytes)
        try validateLength(rule.notes, field: "notes", maximum: maximumNotesBytes)

        if let reason = RuleAddressValidator.rejectionReason(forRemoteIP: rule.remoteIP) {
            throw ValidationError.invalidField(field: "remoteIP", reason: reason)
        }
        if let reason = rejectionReason(forRemoteHost: rule.remoteHost) {
            throw ValidationError.invalidField(field: "remoteHost", reason: reason)
        }
        if let remotePort = rule.remotePort, !(0...65535).contains(remotePort) {
            throw ValidationError.invalidField(field: "remotePort", reason: "expected a value from 0 through 65535")
        }
        if !priorityRange.contains(rule.priority) {
            throw ValidationError.invalidField(field: "priority",
                                               reason: "expected a value from \(priorityRange.lowerBound) through \(priorityRange.upperBound)")
        }
        if !hitCountRange.contains(rule.hitCount) {
            throw ValidationError.invalidField(field: "hitCount",
                                               reason: "expected a value from 0 through \(hitCountRange.upperBound)")
        }
    }

    /// Bounding a payload and judging its content are different jobs.
    ///
    /// Bounds protect every process from an oversized or absurd payload and
    /// therefore apply to everything crossing a process boundary. Content rules
    /// decide what may ENTER the policy, and belong on the ingest paths only.
    /// Applying content rules when reading our OWN store back out meant a
    /// single legacy row, such as a reverse-DNS rule created before that rule
    /// existed, made the helper return nothing at all and hid every rule from
    /// the user. See #57.
    public static func validateBounds(rules: [Rule]) throws {
        guard rules.count <= maximumDecodedRuleCount else {
            throw ValidationError.tooManyRules(actualCount: rules.count,
                                               maximumCount: maximumDecodedRuleCount)
        }
    }

    public static func encodeSnapshot(_ snapshot: SharedRuleBridge.Snapshot) throws -> Data {
        try validateBounds(rules: snapshot.rules)
        let data = try FreeSnitchWireCodec.encode(snapshot)
        try validateSnapshotBytes(data)
        return data
    }

    public static func encodeRuleBatch(_ rules: [Rule]) throws -> Data {
        try validateBounds(rules: rules)
        let data = try FreeSnitchWireCodec.encode(rules)
        try validateRuleBatchBytes(data)
        return data
    }

    public static func encodeSingleRule(_ rule: Rule) throws -> Data {
        let data = try FreeSnitchWireCodec.encode(rule)
        try validateSingleRuleBytes(data)
        return data
    }

    private static func rejectionReason(forRemoteHost raw: String?) -> String? {
        guard let value = raw, !value.isEmpty else { return nil }
        // `.example.com` means the same as `*.example.com` (#199), so both
        // spellings get the same check (#488).
        let base: String
        let isDomainPattern: Bool
        if value.hasPrefix("*.") {
            base = String(value.dropFirst(2))
            isDomainPattern = true
        } else if value.hasPrefix(".") {
            base = String(value.dropFirst())
            isDomainPattern = true
        } else {
            base = value
            isDomainPattern = false
        }
        guard !base.isEmpty, PFHostValidator.kind(for: base) != nil else {
            return PFHostValidator.rejectionReason(for: base)
        }
        if isDomainPattern && PFHostValidator.kind(for: base) != .hostname {
            return "wildcard remoteHost patterns must target a hostname"
        }
        return nil
    }

    private static func validateEncodedBytes(_ data: Data,
                                             kind: PayloadKind,
                                             maximum: Int) throws {
        guard data.count <= maximum else {
            throw ValidationError.oversized(kind: kind,
                                            actualBytes: data.count,
                                            maximumBytes: maximum)
        }
    }

    private static func validateLength(_ value: String?,
                                       field: String,
                                       maximum: Int) throws {
        let bytes = value?.utf8.count ?? 0
        guard bytes <= maximum else {
            throw ValidationError.fieldTooLong(field: field,
                                               actualBytes: bytes,
                                               maximumBytes: maximum)
        }
    }
}
