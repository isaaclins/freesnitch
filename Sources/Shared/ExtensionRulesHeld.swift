import Foundation

/// Whether the network extension holds rules, from what it last answered.
///
/// The extension keeps enforcing the last rules it accepted while the helper is
/// slow, restarting or gone, and while it refuses a newer snapshot. Only its
/// own answers say whether it holds any; a helper that can't be read says
/// nothing about it (#863).
public struct ExtensionRulesHeld: Equatable, Sendable {
    public private(set) var holdsRules = false

    public init() {}

    /// The extension answered a registration or a delivery, or the call to it
    /// failed (`.unavailable`: then nothing is known, so nothing is claimed).
    public mutating func answered(_ status: SharedRuleBridge.SnapshotStatus) {
        switch status.state {
        case .ready:
            holdsRules = true
        case .unavailable:
            holdsRules = false
        case .invalid:
            // Refused because of the rules it already holds. A payload that
            // could not be read leaves what it held as it was.
            if status.rejection != nil { holdsRules = true }
        }
    }

    /// The link dropped or the filter stopped: whatever runs next may have
    /// started without rules, until it answers.
    public mutating func lost() {
        holdsRules = false
    }
}
