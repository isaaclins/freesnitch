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

    /// The Network Monitor's row an app in the panel stands for, and so what
    /// Allow and Deny there decide.
    struct MonitorRow: Equatable {
        /// `MonitorAppNode.id`.
        let id: String
        /// Titled after one app, but its rule covers every app's web pages.
        let isSharedWebContent: Bool
    }

    /// The Monitor's row for each app in the panel. An app that shows web
    /// pages has two, its own process and its web content (#881), and the
    /// panel stands for the one that moved more.
    static func monitorRows(for connections: [Connection], app: (Connection) -> String) -> [String: MonitorRow] {
        var rows: [String: [String: (row: MonitorRow, bytes: Int64)]] = [:]
        for connection in connections {
            let id = MonitorTreeKey.app(connection)
            let row = MonitorRow(id: id, isSharedWebContent: connection.webContentAppName != nil)
            rows[app(connection), default: [:]][id, default: (row, 0)].bytes += connection.bytesIn + connection.bytesOut
        }
        return rows.compactMapValues { candidates in
            candidates.values.max { ($0.bytes, $1.row.id) < ($1.bytes, $0.row.id) }?.row
        }
    }

    /// The rows under an opened app, settled the moment it is opened. Apps
    /// sit below them with their own Allow and Deny, so this block never
    /// changes height by itself: not for a new destination, not for one that
    /// went quiet, and not for the line that counts the rest.
    struct Opened {
        private(set) var destinations: [MonitorDestinationNode]
        let hiddenCount: Int

        init(_ app: MonitorAppNode) {
            destinations = MenubarActivityPicks.busiestDestinations(of: app)
                .prefix(maxRows)
                .compactMap { id in app.destinations.first { $0.id == id } }
            hiddenCount = max(0, app.destinationCount - destinations.count)
        }

        /// Newer numbers for the same rows. A name learned for an address
        /// after the app was opened waits for the next opening: it would add
        /// the address as a second line and push the rows below down.
        mutating func refresh(from app: MonitorAppNode) {
            destinations = destinations.map { held in
                guard var newer = app.destinations.first(where: { $0.id == held.id }) else { return held }
                newer.label = held.label
                newer.labelIsSeenName = held.labelIsSeenName
                return newer
            }
        }
    }

    static func busiestDestinations(of app: MonitorAppNode) -> [String] {
        app.destinations
            .sorted { ($0.traffic.total, $1.order) > ($1.traffic.total, $0.order) }
            .map(\.id)
    }
}
