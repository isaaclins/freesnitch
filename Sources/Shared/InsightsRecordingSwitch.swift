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

    /// What the page does once a change has ended.
    enum Followup: Equatable {
        /// Applied: reload the page.
        case reload
        /// Refused: say why; the switch is back on the helper's last value.
        case notice(String)
        /// Unconfirmed: say so, and ask the helper for the setting again.
        case noticeAndReread(String)
    }

    /// Ends the change `id`. Returns nil for an answer to a change that is no
    /// longer the one waiting, which changes nothing.
    mutating func finish(_ id: UUID, _ result: InsightsRecordingChangeResult) -> Followup? {
        guard requestID == id, let asked = requested else { return nil }
        requestID = nil
        requested = nil
        switch result {
        case .applied:
            confirmed = asked
            return .reload
        case .refused(let message):
            return .notice(message)
        case .unconfirmed(let reason):
            confirmed = nil
            return .noticeAndReread(asked
                ? String(localized: "Could not confirm that recording was turned on. \(reason) The switch shows what the helper reports.")
                : String(localized: "Could not confirm that recording was turned off. \(reason) The switch shows what the helper reports."))
        }
    }

    /// The value from a helper report, or nil when the report failed.
    mutating func helperReported(_ value: Bool?) {
        confirmed = value
    }
}

/// One recording change sent to the helper, ended exactly once (#285): by the
/// helper's reply, by the connection's error, or by the deadline, whichever
/// comes first. The transport and the clock are passed in, so the lost-reply
/// and silent-helper cases run in a test without XPC.
enum InsightsRecordingRequest {
    static let deadlineSeconds: TimeInterval = 10

    /// `send` hands the request to the helper and returns false when there is
    /// no connection to send it on. It gets a closure for a transport error
    /// (with its reason) and one for the helper's reply. `schedule` runs its
    /// closure after the given number of seconds and returns a way to cancel
    /// it, used when the request ends first.
    static func run(send: (_ transportFailed: @escaping (String) -> Void,
                           _ reply: @escaping (Bool, String?) -> Void) -> Bool,
                    schedule: (TimeInterval, @escaping () -> Void) -> () -> Void,
                    completion: @escaping (InsightsRecordingChangeResult) -> Void) {
        let lock = NSLock()
        var finished = false
        var cancelDeadline: (() -> Void)?
        let finish: (InsightsRecordingChangeResult) -> Void = { result in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            let cancel = cancelDeadline
            cancelDeadline = nil
            lock.unlock()
            cancel?()
            completion(result)
        }
        let sent = send({ reason in
            finish(.unconfirmed(String(localized: "The connection to the FreeFirewall helper dropped before it answered: \(reason)")))
        }, { ok, message in
            finish(ok ? .applied : .refused(message ?? String(localized: "The helper refused the recording change.")))
        })
        guard sent else {
            finish(.refused(String(localized: "The FreeFirewall helper is not connected.")))
            return
        }
        let cancel = schedule(deadlineSeconds) {
            finish(.unconfirmed(String(localized: "The FreeFirewall helper did not answer within 10 seconds.")))
        }
        // The reply may already have come while this was being set up.
        lock.lock()
        if finished {
            lock.unlock()
            cancel()
        } else {
            cancelDeadline = cancel
            lock.unlock()
        }
    }
}
