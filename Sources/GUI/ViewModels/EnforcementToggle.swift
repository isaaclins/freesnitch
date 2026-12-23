import Foundation

/// What the enforcement toggle shows, what it saves as the user's choice, and
/// what a reconnect to the helper turns on. AppState drives it and mirrors
/// `shown` into the toggle and `saved` into the preference. It is kept apart
/// from AppState, with no UI or helper in it, so a harness can run every path
/// (#510).
struct EnforcementToggle: Equatable {
    /// What the toggle shows: what can still block right now.
    private(set) var shown: Bool
    /// The user's saved choice. A reconnect turns enforcement on only from this.
    private(set) var saved: Bool
    /// The latest helper status said pf reads as on only because of rules a
    /// previous helper left and a helper start could not clear (#510). That is
    /// shown as on but never saved as on: the user never chose it, and a saved
    /// "on" would make the next reconnect turn enforcement on for real.
    private(set) var onlyLeftover = false

    init(saved: Bool) {
        self.saved = saved
        shown = saved
    }

    /// The user flipped the toggle. The caller sends it to the helper.
    mutating func userChose(_ value: Bool) {
        shown = value
        saved = value
    }

    /// Demo only: shows enforcement as on, or off, without saving anything.
    mutating func showDemo(on: Bool = true) {
        shown = on
    }

    /// A helper status arrived. The toggle follows what can still block, so a
    /// helper that was restarted, or that stood enforcement down on its own,
    /// corrects it (#211). Answers that arrive while a change is in flight are
    /// stale by definition and only update the leftover flag.
    mutating func statusArrived(active: Bool, onlyLeftover: Bool, changePending: Bool) {
        self.onlyLeftover = onlyLeftover
        guard !changePending, active != shown else { return }
        showWithoutApplying(active)
    }

    /// The helper carried a change out. Either way the anchor is now this
    /// helper's own or empty, so nothing left over is in pf any more.
    mutating func changeSucceeded() {
        onlyLeftover = false
    }

    /// The helper refused, or never heard the request: the toggle goes back to
    /// the state the system is really in.
    mutating func changeFailed(revertingTo value: Bool) {
        showWithoutApplying(value)
    }

    /// The saved preference changed outside this toggle (another window, the
    /// command line, or this app's own write coming back as a notification).
    /// Left-over pf rules keep showing as on, except while a change is in
    /// flight: the user's own turn-off posts this notification too, and the
    /// toggle would bounce back on until the next status.
    mutating func savedChoiceChanged(to value: Bool, changePending: Bool) {
        saved = value
        shown = value || (onlyLeftover && !changePending)
    }

    /// Whether a reconnect asks the helper to turn enforcement on.
    var reconnectTurnsOn: Bool { saved }

    private mutating func showWithoutApplying(_ value: Bool) {
        shown = value
        if value && onlyLeftover { return }
        saved = value
    }
}
