import Foundation

/// A deny for every app that the network extension accepted (#181).
///
/// pf can't tell apps, hostnames or questions apart, so such a deny behind a
/// rule that names one blocks what the user allowed. The helper leaves it to
/// the extension, but only a deny the extension really holds: with the app
/// closed a profile switch reaches pf and not the extension, and a refused
/// policy leaves it with older rules. Everything that decides what the deny
/// blocks is compared, so an edited one counts as not held.
public struct ExtensionHeldDeny: Codable, Hashable, Sendable {
    let id: UUID
    let remoteHost: String?
    let remoteIP: String?
    let remotePort: Int?
    let direction: RuleDirection
    let priority: Int
    /// Whole seconds: the store and the wire keep dates in different epochs.
    let expiresAt: Int64?

    /// Nil for a rule that is not an enabled deny for every app.
    public init?(_ rule: Rule) {
        guard rule.enabled, rule.action == .deny,
              (rule.processBundleId ?? "").isEmpty, (rule.processPath ?? "").isEmpty else { return nil }
        id = rule.id
        remoteHost = rule.remoteHost
        remoteIP = rule.remoteIP
        remotePort = rule.remotePort
        direction = rule.direction
        priority = rule.priority
        expiresAt = rule.expiresAt.map { Int64($0.timeIntervalSince1970.rounded()) }
    }
}

/// Whether the app can tell the helper that the network extension filters with
/// the rules it last accepted (#181).
public enum ExtensionFilteringReport {
    /// The answer to send while the filter is on, or nil to leave the last
    /// one standing.
    ///
    /// A dropped link or a failed call says nothing by itself: the filter is
    /// restarted or macOS replaced its process, and the app is about to
    /// register again. Reporting "not filtering" for that moment would make
    /// pf cut the connections the user allowed. It counts only once the
    /// attempts are used up, or the extension answered the rules it was sent
    /// (`answered`) and still holds none.
    public static func decide(holdsRules: Bool, answered: Bool, gaveUpReconnecting: Bool) -> Bool? {
        if holdsRules { return true }
        return answered || gaveUpReconnecting ? false : nil
    }
}
