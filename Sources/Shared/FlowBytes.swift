import Foundation
import Darwin

/// How many bytes one allowed flow has moved so far (#467). The network
/// extension learns this from the flow's reports after its verdict (every few
/// seconds while it is open, and once when it closes) and sends it with its
/// observation batches. The helper adds it to that flow's Insights record.
///
/// The counts are what macOS reported for the whole flow, not what changed
/// since the last report, so a later count replaces an earlier one and never
/// adds to it. A count that is lower than one already seen is ignored.
public struct FlowByteCount: Codable, Hashable, Sendable {
    /// The flow's identifier, which is also its observation's id.
    public let flowID: UUID
    public let bytesIn: Int64
    public let bytesOut: Int64

    public init(flowID: UUID, bytesIn: Int64, bytesOut: Int64) {
        self.flowID = flowID
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }

    /// Far above what one flow can move between two reports or in its life,
    /// low enough that adding a year of them can never overflow a rollup.
    public static let maxBytes: Int64 = 1 << 50

    public var isValid: Bool {
        bytesIn >= 0 && bytesOut >= 0 && bytesIn <= Self.maxBytes && bytesOut <= Self.maxBytes
            && (bytesIn > 0 || bytesOut > 0)
    }

    /// The larger of two counts for the same flow, per direction.
    public func merged(with other: FlowByteCount) -> FlowByteCount {
        FlowByteCount(flowID: flowID, bytesIn: max(bytesIn, other.bytesIn), bytesOut: max(bytesOut, other.bytesOut))
    }
}

/// The extension's latest byte count per open flow. Recording is
/// trylock-only, like the rule hit tally: a report that arrives while the
/// tally is being read is skipped, and the flow's next report (or its close)
/// carries the same total anyway. Nothing here is on the verdict path: the
/// reports arrive after the verdict was applied.
final class FlowByteTally: @unchecked Sendable {
    /// The tally stops taking new flows at this size until the next drain.
    /// Flows it already holds still get their counts updated.
    let capacity: Int
    private var counts: [UUID: FlowByteCount] = [:]
    private var order: [UUID] = []
    private let lock: UnsafeMutablePointer<os_unfair_lock_s>

    init(capacity: Int = 4096) {
        precondition(capacity > 0)
        self.capacity = capacity
        self.lock = .allocate(capacity: 1)
        self.lock.initialize(to: os_unfair_lock_s())
    }

    deinit {
        lock.deinitialize(count: 1)
        lock.deallocate()
    }

    /// Returns false when the count was not kept (contended, full, or
    /// nothing moved yet).
    @discardableResult
    func record(_ count: FlowByteCount) -> Bool {
        guard count.isValid else { return false }
        guard os_unfair_lock_trylock(lock) else { return false }
        defer { os_unfair_lock_unlock(lock) }
        if let seen = counts[count.flowID] {
            counts[count.flowID] = seen.merged(with: count)
            return true
        }
        guard counts.count < capacity else { return false }
        counts[count.flowID] = count
        order.append(count.flowID)
        return true
    }

    var isEmpty: Bool {
        os_unfair_lock_lock(lock)
        defer { os_unfair_lock_unlock(lock) }
        return counts.isEmpty
    }

    /// Takes up to `maximum` flows' counts out, oldest first. Off the
    /// verdict path, so it may wait.
    func drain(maximum: Int) -> [FlowByteCount] {
        guard maximum > 0 else { return [] }
        os_unfair_lock_lock(lock)
        defer { os_unfair_lock_unlock(lock) }
        let taken = order.prefix(maximum)
        let result = taken.compactMap { counts.removeValue(forKey: $0) }
        order.removeFirst(taken.count)
        return result
    }

    /// Puts counts back after a batch that could not be sent, keeping the
    /// larger count where the flow reported again since.
    func restore(_ values: [FlowByteCount]) {
        os_unfair_lock_lock(lock)
        defer { os_unfair_lock_unlock(lock) }
        for value in values {
            if let seen = counts[value.flowID] {
                counts[value.flowID] = seen.merged(with: value)
            } else if counts.count < capacity {
                counts[value.flowID] = value
                order.append(value.flowID)
            }
        }
    }
}
