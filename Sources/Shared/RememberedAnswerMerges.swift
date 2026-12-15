import Foundation

/// Which stored rule each recently remembered answer was merged into.
///
/// A remembered answer that repeats a stored rule adds a hit to that rule and
/// is not stored itself (RuleDuplicates), so its own id never reaches the
/// store. When the firewall refuses the change after it was written, the app
/// shows the answer as unsaved and its retry sends the same rule, same id,
/// again. Without this record the retry was merged a second time and one
/// answer counted two hits (#834).
///
/// Kept in the helper's memory only and bounded: a retry comes seconds after
/// the refusal it answers. Hit counts decide nothing, so a retry after the
/// helper restarted, which counts once more, is harmless.
public struct RememberedAnswerMerges: Sendable {
    public static let capacity = 256

    private var keptByAnswer: [UUID: UUID] = [:]
    private var order: [UUID] = []

    public init() {}

    /// The stored rule `answerID` was merged into, if it was.
    public func rule(mergedFrom answerID: UUID) -> UUID? {
        keptByAnswer[answerID]
    }

    /// Records the outcome of a remembered answer as it committed. An answer
    /// stored as its own row needs no record: its id finds it.
    public mutating func record(answer answerID: UUID, storedAs storedID: UUID) {
        guard answerID != storedID else { return }
        if keptByAnswer.updateValue(storedID, forKey: answerID) == nil {
            order.append(answerID)
        }
        while order.count > Self.capacity {
            keptByAnswer.removeValue(forKey: order.removeFirst())
        }
    }
}
