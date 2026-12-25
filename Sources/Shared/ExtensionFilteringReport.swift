import Foundation

/// The rules the network extension accepted, as the app reports them to the
/// helper (#181).
///
/// pf can't tell apps, hostnames or questions apart, so a deny for every app
/// behind a rule that names one blocks what the user allowed. The helper
/// leaves such a deny to the extension, but only when the rules the extension
/// really holds make it enforce that deny: with the app closed a profile
/// switch reaches pf and not the extension, and a refused policy leaves it
/// with older rules.
public enum ExtensionHeldRules {
    /// The enabled rules in the matcher's order, each reduced to what decides
    /// a match. An app's deny is left out: it only makes the extension
    /// stricter, and pf never carries it.
    public static func accepted(_ rules: [Rule]) -> [Rule] {
        PreparedRuleSet(rules: rules).ordered.filter {
            $0.action != .deny || ($0.processBundleId ?? "").isEmpty && ($0.processPath ?? "").isEmpty
        }.map(matchingPart)
    }

    /// The rule without names, notes and usage, so two copies are equal when
    /// they match the same connections. Expiry is in whole seconds, because
    /// the store and the wire keep dates in different epochs, and rounded
    /// down, so a reported rule never outlives the real one.
    public static func matchingPart(_ rule: Rule) -> Rule {
        Rule(id: rule.id, processBundleId: rule.processBundleId, processTeamId: rule.processTeamId,
             processPath: rule.processPath, remoteHost: rule.remoteHost, remoteIP: rule.remoteIP,
             remotePort: rule.remotePort, direction: rule.direction, action: rule.action, scope: .ip,
             priority: rule.priority, enabled: rule.enabled, createdAt: Date(timeIntervalSince1970: 0),
             expiresAt: rule.expiresAt.map { Date(timeIntervalSince1970: $0.timeIntervalSince1970.rounded(.down)) })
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
