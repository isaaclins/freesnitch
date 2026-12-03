import Foundation

/// What Settings > Recent activity forgets when Insights history is deleted
/// (#295).
///
/// The helper reports every DNS lookup it answered or refused as a log line
/// naming the domain ("example.com -> 93.184.216.34", "blocked: example.com").
/// Those lines are history of what this Mac looked up, the same thing the
/// delete promises to remove, so they go with it. Everything else in that
/// list (a rejected change, a helper that failed to register, a rule the
/// helper refused) is about FreeSnitch itself and stays.
enum RecentActivityHistoryDelete {
    /// The helper's log levels for a DNS lookup it answered or refused.
    static let lookupLevels: Set<String> = ["resolve", "block"]

    static func keeps(level: String) -> Bool {
        !lookupLevels.contains(level)
    }
}
