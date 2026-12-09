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

/// What each Insights list's first page was read from (#576). The pages after
/// it read the same range and the same recorded history, so a connection or
/// DNS answer recorded in between can't move rows past the offset and out of
/// sight. `List` names the lists one screen pages.
public struct InsightsPageWindows<List: Hashable> {
    public struct Window: Equatable, Sendable {
        public let since: Date
        public let until: Date
        public var recordedThrough: Int64?
        public var namesRecordedThrough: Int64?
    }

    private var windows: [List: Window] = [:]

    public init() {}

    /// The window a page reads. A first page (offset 0) starts a new one for
    /// its list and replaces the old; a later page reuses its list's window.
    /// `list` is nil for a one-off query such as the overview, which keeps
    /// no window.
    public mutating func window(for list: List?, offset: Int, range: TimeInterval,
                                now: Date = Date()) -> Window {
        if offset > 0, let list, let pinned = windows[list] { return pinned }
        let window = Window(since: now.addingTimeInterval(-range), until: now,
                            recordedThrough: nil, namesRecordedThrough: nil)
        if let list { windows[list] = window }
        return window
    }

    /// Keeps how far the history went when a list's first page was read. A
    /// reply for a window since replaced, or for a later page, changes nothing.
    public mutating func pin(_ list: List, from report: InsightsReport, for request: InsightsQuery) {
        guard request.offset == 0, let window = windows[list],
              window.since == request.since, window.until == request.until else { return }
        windows[list]?.recordedThrough = report.recordedThrough
        windows[list]?.namesRecordedThrough = report.namesRecordedThrough
    }

    /// A later page never lists a row the reader already has: with daily
    /// totals, today's still grow and a row can come back on a later page.
    public static func appending<Row: Identifiable>(_ page: [Row], to rows: [Row]) -> [Row] {
        let known = Set(rows.map(\.id))
        return rows + page.filter { !known.contains($0.id) }
    }
}
