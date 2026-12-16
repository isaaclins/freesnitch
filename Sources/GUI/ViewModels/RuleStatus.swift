import Foundation

/// What the Rules window's Status column says about a rule.
///
/// A rule's own switch is not enough: a rule of a profile that isn't the
/// active one is stored and switched on, but nothing enforces it until that
/// profile becomes active. It used to read "Enabled", exactly like a rule in
/// force (#840).
enum RuleStatus: Equatable {
    case disabled
    /// Switched on, but its profile isn't the active one.
    case notActive(profile: String)
    case temporary
    case enabled

    init(_ rule: Rule, activeProfile: String) {
        if !rule.enabled {
            self = .disabled
        } else if !rule.appliesNow(in: activeProfile) {
            self = .notActive(profile: rule.profile)
        } else if rule.temporary {
            self = .temporary
        } else {
            self = .enabled
        }
    }

    /// Whether the rule is enforced right now.
    var inForce: Bool {
        switch self {
        case .temporary, .enabled: return true
        case .disabled, .notActive: return false
        }
    }

    var label: String {
        switch self {
        case .disabled:
            return String(localized: "Disabled", comment: "Rule status")
        case .notActive:
            return String(localized: "rule-status.not-active", defaultValue: "Not active",
                          comment: "Rule status: the rule is on, but its profile is not the active one")
        case .temporary:
            return String(localized: "rule-status.temporary", defaultValue: "Temporary", comment: "Rule status: this one rule is temporary")
        case .enabled:
            return String(localized: "Enabled", comment: "Rule status")
        }
    }

    /// Off first, then waiting, then in force, so sorting the column groups
    /// the rules that do nothing right now.
    var sortRank: Int {
        switch self {
        case .disabled: return 0
        case .notActive: return 1
        case .temporary: return 2
        case .enabled: return 3
        }
    }
}

extension Rule {
    /// Whether this rule's profile is applying. It says nothing about the
    /// rule's own switch; `RuleStatus` combines the two.
    func appliesNow(in activeProfile: String) -> Bool {
        profile == Profile.alwaysName || profile == activeProfile
    }
}
