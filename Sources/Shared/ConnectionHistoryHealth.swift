import Foundation

/// Connections the helper observed but could not save to its connection table
/// since it started (#277).
///
/// The app gets new connections live, but the command line only reads what was
/// saved. Without this a failing database left `freefirewall monitor
/// connections` printing old rows, or none, as if they were current.
public struct ConnectionHistoryWriteFailure: Codable, Sendable, Equatable {
    /// The most recent save failed, so nothing observed since `lastFailedAt`
    /// is in the saved list.
    public let failingNow: Bool
    /// Connections that could not be saved since the helper started.
    public let unsavedCount: Int
    public let firstFailedAt: Date
    public let lastFailedAt: Date
    /// When the current run of failures began. Saves that worked between an
    /// earlier failure and this one are not part of it.
    public let failingSince: Date
    public let lastError: String

    public init(failingNow: Bool, unsavedCount: Int, firstFailedAt: Date, lastFailedAt: Date, failingSince: Date, lastError: String) {
        self.failingNow = failingNow
        self.failingSince = failingSince
        self.unsavedCount = unsavedCount
        self.firstFailedAt = firstFailedAt
        self.lastFailedAt = lastFailedAt
        self.lastError = lastError
    }

    /// One plain sentence for anything that shows saved connections.
    ///
    /// Counts are connection records: the monitor saves every open socket on
    /// each poll, so one long-lived connection can be several records.
    public var warning: String {
        let first = Self.format(firstFailedAt)
        let last = Self.format(lastFailedAt)
        let noun = unsavedCount == 1 ? "connection record" : "connection records"
        if failingNow {
            return "The helper has not been able to save new connections since \(Self.format(failingSince)) (\(unsavedCount) \(noun) not saved, last error: \(lastError)). "
                + "These are the last saved records, not the current ones."
        }
        return "The helper could not save \(unsavedCount) \(noun) between \(first) and \(last) (last error: \(lastError)). "
            + "Saving works again, but this list may be missing connections from that time."
    }

    /// The warning for a list of saved rows, or nil when the failure cannot
    /// affect it. While saves fail the list is never current. After they work
    /// again the gap only matters while it is inside the time the list covers.
    /// A list that came back shorter than its limit holds everything saved,
    /// so it covers the gap however new its rows are. A full list covers only
    /// back to its oldest row: once every row postdates the last failure, a
    /// warning would be false.
    /// - Parameter coversAllSaved: the helper returned fewer rows than it was
    ///   asked for, so nothing older was left out.
    public func warning(forSavedRows rows: [Connection], coversAllSaved: Bool) -> String? {
        if failingNow || coversAllSaved { return warning }
        guard let oldest = rows.map(\.lastSeen).min() else { return warning }
        return lastFailedAt >= oldest ? warning : nil
    }

    /// The `freefirewall status` line.
    public var statusLine: String {
        let noun = unsavedCount == 1 ? "connection record" : "connection records"
        if failingNow {
            return "not saving since \(Self.format(failingSince)) (\(unsavedCount) \(noun) not saved, last error: \(lastError)); "
                + "saved connection lists are out of date"
        }
        return "saving (\(unsavedCount) \(noun) could not be saved between \(Self.format(firstFailedAt)) and \(Self.format(lastFailedAt)), last error: \(lastError))"
    }

    /// Local time, as everywhere else the command line prints a time for people.
    private static func format(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss zzz"
        return formatter.string(from: date)
    }
}

extension Connection {
    /// How many saved connections the helper hands out for the current list.
    public static let savedListLimit = 500
}

/// Counts failed connection saves in the helper so they can be reported
/// instead of dropped (#277). Thread safe: the monitor saves off the main
/// thread while status requests read it from XPC threads.
public final class ConnectionHistoryHealth: @unchecked Sendable {
    /// What changed with one save, so the caller logs a transition once
    /// instead of one line per connection.
    public enum Transition: Equatable {
        case none
        case startedFailing
        case recovered(unsaved: Int)
    }

    private let lock = NSLock()
    private var unsavedCount = 0
    private var firstFailedAt: Date?
    private var lastFailedAt: Date?
    private var failingSince: Date?
    private var lastError = ""
    private var failingNow = false

    public init() {}

    @discardableResult
    public func recordFailure(_ error: Error, at date: Date = Date()) -> Transition {
        lock.lock(); defer { lock.unlock() }
        unsavedCount += 1
        if firstFailedAt == nil { firstFailedAt = date }
        lastFailedAt = date
        lastError = error.localizedDescription
        let wasFailing = failingNow
        if !wasFailing { failingSince = date }
        failingNow = true
        return wasFailing ? .none : .startedFailing
    }

    @discardableResult
    public func recordSuccess() -> Transition {
        lock.lock(); defer { lock.unlock() }
        guard failingNow else { return .none }
        failingNow = false
        return .recovered(unsaved: unsavedCount)
    }

    /// Nil while every save since the helper started has worked.
    public func snapshot() -> ConnectionHistoryWriteFailure? {
        lock.lock(); defer { lock.unlock() }
        guard let first = firstFailedAt, let last = lastFailedAt, let since = failingSince else { return nil }
        return ConnectionHistoryWriteFailure(failingNow: failingNow, unsavedCount: unsavedCount,
                                             firstFailedAt: first, lastFailedAt: last, failingSince: since,
                                             lastError: lastError)
    }
}
