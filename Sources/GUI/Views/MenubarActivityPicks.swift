import Foundation

/// Which rows the menu bar panel shows while it is open.
///
/// The panel lists the busiest apps, and traffic changes several times a
/// second. Its rows carry Allow and Deny, so a row that moved between press
/// and release would put the decision on another app. A row therefore keeps
/// its place until the panel closes; busier newcomers only fill free places.
enum MenubarActivityPicks {
    static let maxRows = 3

    /// `held` in its own order, then the first of `ranked` that still fit.
    static func filling(_ held: [String], from ranked: [String], limit: Int = maxRows) -> [String] {
        var picks = held
        for id in ranked where picks.count < limit && !picks.contains(id) {
            picks.append(id)
        }
        return picks
    }

    static func busiestDestinations(of app: MonitorAppNode) -> [String] {
        app.destinations
            .sorted { ($0.traffic.total, $1.order) > ($1.traffic.total, $0.order) }
            .map(\.id)
    }
}
