import Foundation

/// Keeps a remembered alert answer from storing a rule that is already there.
///
/// A process that opens the same new connection several times in a row used to
/// leave one identical rule per answer. A remembered answer that repeats a
/// stored rule now counts as a use of that rule instead: its hit count goes up
/// by one, and its expiry only ever grows.
///
/// Only rules that decide exactly the same connections the same way are
/// copies. Anything the matcher or the user can tell apart (verdict, app,
/// signing team, destination, port, direction, scope, profile, priority,
/// group, temporary, enabled) keeps them separate.
public enum RuleDuplicates {
    /// The rules with `incoming` absorbed by the stored rule it repeats, and
    /// that rule's id, or nil when no enabled, unexpired stored rule repeats
    /// it and `incoming` should be stored as it is.
    public static func absorbing(_ incoming: Rule, into rules: [Rule], at now: Date)
        -> (rules: [Rule], keptID: UUID)? {
        guard let index = rules.firstIndex(where: { stored in
            stored.id != incoming.id
                && stored.enabled
                && !isExpired(stored, at: now)
                && isCopy(incoming, of: stored)
        }) else { return nil }
        var updated = rules
        var kept = updated[index]
        kept.hitCount = kept.hitCount >= Int(Int32.max) ? Int(Int32.max) : kept.hitCount + 1
        kept.lastUsedAt = max(kept.lastUsedAt ?? .distantPast, now)
        kept.expiresAt = laterExpiry(kept.expiresAt, incoming.expiresAt)
        updated[index] = kept
        return (updated, kept.id)
    }

    /// Whether `incoming` decides the same connections the same way as
    /// `stored`. Expiry is left out: absorbing stretches it instead.
    static func isCopy(_ incoming: Rule, of stored: Rule) -> Bool {
        incoming.action == stored.action
            && incoming.direction == stored.direction
            && incoming.scope == stored.scope
            && incoming.priority == stored.priority
            && incoming.profile == stored.profile
            && incoming.enabled == stored.enabled
            && incoming.temporary == stored.temporary
            && incoming.remotePort == stored.remotePort
            && text(incoming.processBundleId) == text(stored.processBundleId)
            && text(incoming.processPath) == text(stored.processPath)
            && text(incoming.groupName) == text(stored.groupName)
            && host(incoming.remoteHost) == host(stored.remoteHost)
            && text(incoming.remoteIP) == text(stored.remoteIP)
            && sameTeam(incoming.processTeamId, stored: stored.processTeamId)
    }

    /// A stored rule may have learned its signing team after it was saved
    /// (RuleSigningTeam). An answer without a team is still a copy of it; two
    /// different teams are not.
    private static func sameTeam(_ incoming: String?, stored: String?) -> Bool {
        let a = text(incoming), b = text(stored)
        return a == nil || a == b
    }

    private static func isExpired(_ rule: Rule, at now: Date) -> Bool {
        guard let expiresAt = rule.expiresAt else { return false }
        return expiresAt <= now
    }

    /// No expiry is the latest of all.
    private static func laterExpiry(_ a: Date?, _ b: Date?) -> Date? {
        guard let a, let b else { return nil }
        return max(a, b)
    }

    private static func text(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        return value
    }

    private static func host(_ value: String?) -> String? {
        text(value).map(lowercasedHostName)
    }
}
