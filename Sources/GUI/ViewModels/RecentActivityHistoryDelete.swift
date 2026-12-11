import Foundation

/// Which lines in Settings > Recent activity go when Insights history is
/// deleted (#295).
///
/// Two kinds of line name what this Mac reached: the helper's report of each
/// DNS lookup it answered or refused ("example.com -> 93.184.216.34",
/// "blocked: example.com"), and the app's own note of a connection it let
/// through without asking ("Allowed Safari to reach example.com ..."). Both
/// are the history the delete promises to remove, so they go with it.
/// Everything else in that list (a rejected change, a helper that failed to
/// register, a rule the helper refused) is about FreeFirewall itself and stays.
enum RecentActivityHistoryDelete {
    /// The helper's log levels for a DNS lookup it answered or refused.
    static let lookupLevels: Set<String> = ["resolve", "block"]

    /// Whether a line the helper sent names a lookup.
    static func namesHistory(helperLevel level: String) -> Bool {
        lookupLevels.contains(level)
    }

    /// The lines left once the history is deleted.
    static func afterDelete<Entry>(_ entries: [Entry], namesHistory: (Entry) -> Bool) -> [Entry] {
        entries.filter { !namesHistory($0) }
    }
}
