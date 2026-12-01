import Foundation

/// Connections the helper observed but could not save to its connection table
/// since it started (#277).
///
/// The app gets new connections live, but the command line only reads what was
/// saved. Without this a failing database left `freesnitch monitor
/// connections` printing old rows, or none, as if they were current.
public struct ConnectionHistoryWriteFailure: Codable, Sendable, Equatable {
    /// The most recent save failed, so nothing observed since `lastFailedAt`
    /// is in the saved list.
    public let failingNow: Bool
    /// Connections that could not be saved since the helper started.
    public let unsavedCount: Int
    public let firstFailedAt: Date
    public let lastFailedAt: Date
    public let lastError: String

    public init(failingNow: Bool, unsavedCount: Int, firstFailedAt: Date, lastFailedAt: Date, lastError: String) {
        self.failingNow = failingNow
        self.unsavedCount = unsavedCount
        self.firstFailedAt = firstFailedAt
        self.lastFailedAt = lastFailedAt
        self.lastError = lastError
    }

    /// One plain sentence for anything that shows saved connections.
    public var warning: String {
        let first = Self.format(firstFailedAt)
        let last = Self.format(lastFailedAt)
        let noun = unsavedCount == 1 ? "connection" : "connections"
        if failingNow {
            return "The helper has not been able to save new connections since \(first) (\(unsavedCount) \(noun) not saved, last error: \(lastError)). "
                + "These are the last saved records, not the current ones."
        }
        return "The helper could not save \(unsavedCount) \(noun) between \(first) and \(last) (last error: \(lastError)). "
            + "Saving works again, but those connections are missing from this list."
    }

    private static func format(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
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
        guard let first = firstFailedAt, let last = lastFailedAt else { return nil }
        return ConnectionHistoryWriteFailure(failingNow: failingNow, unsavedCount: unsavedCount,
                                             firstFailedAt: first, lastFailedAt: last, lastError: lastError)
    }
}
