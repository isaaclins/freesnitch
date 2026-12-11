import Foundation

/// Every profile's rules, read from the helper for the Rules window and the
/// Profiles counts. Display only: nothing is enforced from it.
///
/// Reads can finish out of order, so only the newest one may publish. A failed
/// read clears the list, so the window falls back to the policy in force
/// instead of keeping a list that may be stale.
struct RulesInEveryProfile {
    /// Nil until a read has succeeded, or when the newest read failed.
    private(set) var rules: [Rule]?
    private var latestRequest = 0

    /// Starts a read and returns the number its answer has to carry.
    mutating func beginRead() -> Int {
        latestRequest &+= 1
        return latestRequest
    }

    /// Takes the answer of read `request`. Returns false and changes nothing
    /// when a newer read has started since.
    @discardableResult
    mutating func finishRead(_ request: Int, with every: [Rule]?) -> Bool {
        guard request == latestRequest else { return false }
        rules = every
        return true
    }

    /// What the Rules window lists: every profile's rules once read, otherwise
    /// the policy in force.
    func displayed(inForce: [Rule]) -> [Rule] {
        rules ?? inForce
    }

    /// Brings hit counts and last-used times up to date without another read.
    /// Returns true when anything changed.
    @discardableResult
    mutating func applyUsage(_ stored: [UUID: Rule]) -> Bool {
        guard var every = rules else { return false }
        var changed = false
        for index in every.indices {
            guard let latest = stored[every[index].id],
                  latest.hitCount != every[index].hitCount || latest.lastUsedAt != every[index].lastUsedAt
            else { continue }
            every[index].hitCount = latest.hitCount
            every[index].lastUsedAt = latest.lastUsedAt
            changed = true
        }
        if changed { rules = every }
        return changed
    }
}
