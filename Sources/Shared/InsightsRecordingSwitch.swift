import Foundation

/// How a request to turn Insights recording on or off ended (#285).
///
/// `refused` means the helper answered no, or the request never left the app:
/// the setting is known to be unchanged. `unconfirmed` means the request went
/// out and no answer came back (the connection dropped, or the helper said
/// nothing in time): the helper may or may not have changed it.
enum InsightsRecordingChangeResult: Equatable {
    case applied
    case refused(String)
    case unconfirmed(String)
}

/// What the Insights "Record history" switch shows, kept apart from SwiftUI so
/// the lost-reply case can be checked without a helper.
///
/// The switch shows the value being asked for while a change is out, and
/// otherwise only what the helper last reported. A change that ends without a
/// confirmed answer never leaves the asked-for value on screen: a refusal goes
/// back to the helper's last value, and an unconfirmed change shows nothing
/// until the helper is asked again.
struct InsightsRecordingSwitch: Equatable {
    /// The last value the helper reported. nil when it hasn't said, or when
    /// the last change could not be confirmed.
    private(set) var confirmed: Bool?
    /// The value asked for while a change is waiting for its answer.
    private(set) var requested: Bool?
    private var requestID: UUID?

    var shown: Bool? { requested ?? confirmed }
    var isPending: Bool { requestID != nil }

    /// Starts a change. Returns nil while another change is still out, so a
    /// second click can't race the first one's answer.
    mutating func begin(_ value: Bool) -> UUID? {
        guard requestID == nil else { return nil }
        let id = UUID()
        requestID = id
        requested = value
        return id
    }

    /// Ends the change `id`. Returns false for an answer to a change that is
    /// no longer the one waiting.
    @discardableResult
    mutating func finish(_ id: UUID, _ result: InsightsRecordingChangeResult) -> Bool {
        guard requestID == id else { return false }
        switch result {
        case .applied:
            confirmed = requested
        case .refused:
            break
        case .unconfirmed:
            confirmed = nil
        }
        requestID = nil
        requested = nil
        return true
    }

    /// The value from a helper report, or nil when the report failed.
    mutating func helperReported(_ value: Bool?) {
        confirmed = value
    }
}
