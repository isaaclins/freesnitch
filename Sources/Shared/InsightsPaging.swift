import Foundation

/// How far one Insights list pages before the screen says "choose a shorter
/// range" instead of offering another page (#136).
///
/// Every list on the Insights page is judged by its own length: a long Apps
/// list must not put the Changed or Suggestions footer at its limit (#575).
public enum InsightsPaging {
    /// One page per request. The helper refuses anything larger, and a year of
    /// rollups is never pulled across at once.
    public static let pageSize = 50
    /// A bounded screen: past this the answer is "narrow the range", not a
    /// longer list.
    public static let maximumPages = 10

    /// Whether a page starting at `offset` may still be asked for.
    public static func allowsPage(at offset: Int) -> Bool {
        offset >= 0 && offset <= pageSize * maximumPages
    }

    /// Whether the next page of a list with `loaded` rows would be refused.
    public static func isAtLimit(loaded: Int) -> Bool {
        !allowsPage(at: loaded)
    }
}
