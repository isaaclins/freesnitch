import Foundation

enum HelperRepairState: Equatable {
    case idle
    case inProgress
    case manualRequired(String)
}

/// Lets one helper restart run at a time: a Repair Helper attempt (#216) or
/// the automatic restart after an in-place update (#547), never both.
///
/// An attempt holds the gate from the click until its privileged work is over
/// (the authorization prompt and kickstart, or the registration call). After a
/// registration the state stays `.inProgress` while FreeFirewall waits for the
/// helper to reconnect, and that wait still counts as the same attempt: a
/// second click then would register again or open a second prompt. The banner
/// shows the button as "Repairing…" and disabled for as long as this refuses.
///
/// The automatic update restart asks the running helper to kickstart itself
/// and re-checks a few seconds later. While it is under way a click waits for
/// it (the button reads "Restarting…"), and while a manual attempt runs the
/// automatic restart is skipped, so the two kickstarts can't overlap and only
/// the restart that actually ran reports into the banner.
struct HelperRepairGate {
    /// True while privileged repair work runs. Polling pauses meanwhile.
    private(set) var isHeld = false
    /// The automatic update restart in flight, if any. Its callbacks report
    /// only while this still matches the id they started with.
    private(set) var automaticRestart: UUID?

    var isAutomaticRestartRunning: Bool { automaticRestart != nil }

    /// Starts a manual attempt, or returns false when a manual attempt or the
    /// automatic update restart is still running.
    mutating func begin(state: HelperRepairState) -> Bool {
        guard !isHeld, automaticRestart == nil, state != .inProgress else { return false }
        isHeld = true
        return true
    }

    /// The privileged part is over. A later attempt can start once the state
    /// has left `.inProgress` too.
    mutating func release() {
        isHeld = false
    }

    /// Starts the automatic update restart, or returns nil while a manual
    /// attempt (or another automatic restart) is running.
    mutating func beginAutomaticRestart(state: HelperRepairState) -> UUID? {
        guard !isHeld, automaticRestart == nil, state != .inProgress else { return nil }
        let id = UUID()
        automaticRestart = id
        return id
    }

    /// True while `id` is still the automatic restart in flight.
    func ownsAutomaticRestart(_ id: UUID) -> Bool {
        automaticRestart == id
    }

    /// Ends the automatic restart `id`. Returns false when it had already
    /// ended (timed out, or the helper came back first), so a late callback
    /// knows not to report.
    mutating func endAutomaticRestart(_ id: UUID) -> Bool {
        guard automaticRestart == id else { return false }
        automaticRestart = nil
        return true
    }

    /// The helper answered with the installed build, so whatever automatic
    /// restart was running is over.
    mutating func endAnyAutomaticRestart() {
        automaticRestart = nil
    }
}
