import Foundation

/// Synthetic Insights rows for the demo harness.
///
/// Insights reads through the privileged helper, so a demo build shows four
/// empty panes and a UI change to this screen cannot be reviewed before it
/// ships. That is exactly how a blank panel reached a release once. Everything
/// here is fixed, local, and gated on `FREESNITCH_DEMO`, so an installed copy
/// never reaches it.
enum InsightsDemoData {
    static var isEnabled: Bool {
        DemoMode.isOn
    }

    /// `FREESNITCH_DEMO_INSIGHTS_INCOMPLETE=1`: the helper stopped reading the
    /// range before its end, for reviewing what the Changed list says then
    /// (#574).
    static var findingsIncomplete: Bool {
        isEnabled && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_INSIGHTS_INCOMPLETE"] == "1"
    }

    private static let now = Date()

    /// Each demo app and the destinations it reached, busiest first as the
    /// helper returns them. The app rows are summed from these, so an app's
    /// destination, connection, byte and blocked counts always match what
    /// selecting it shows (#450).
    private static let catalogue: [(identity: String, name: String, path: String, rows: [Row])] = [
        ("com.apple.TV", "TV", "/System/Applications/TV.app", [
            Row("play-edge.itunes.apple.com", "17.253.115.201", 9_400, 2_940_000_000, 48_000_000, otherApps: 1, allowed: 9_400),
            Row("is1-ssl.mzstatic.com", "2a01:b740:a42:200::3", 2_100, 22_800_000, 1_900_000, otherApps: 2, allowed: 2_100),
            Row("xp.apple.com", "17.253.144.12", 610, 0, 1_200, otherApps: 3, blocked: 610),
            Row(nil, "203.0.113.42", 340, 5_400_000, 900_000, otherApps: 0, allowed: 220, blocked: 120)
        ]),
        ("com.apple.AppStore", "App Store", "/System/Applications/App Store.app", [
            Row("apps.apple.com", "17.253.144.11", 980, 286_000_000, 31_000_000, otherApps: 4, allowed: 980),
            // No decisions: recorded before decisions were kept, so the demo
            // shows that state too (#447).
            Row("apps.mzstatic.com", "17.253.27.204", 360, 74_000_000, 5_200_000, otherApps: 2),
            Row("osxapps.itunes.apple.com", "17.253.27.205", 120, 1_912_000_000, 600_000, otherApps: 0, allowed: 120)
        ]),
        ("com.apple.Music", "Music", "/System/Applications/Music.app", [
            Row("aod.itunes.apple.com", "17.253.53.207", 3_910, 1_210_000_000, 4_000_000, otherApps: 0, allowed: 3_910),
            Row("play.itunes.apple.com", "17.253.53.208", 640, 21_400_000, 1_400_000, otherApps: 0, allowed: 640),
            Row("is2-ssl.mzstatic.com", "17.253.53.210", 210, 8_600_000, 800_000, otherApps: 2, unfiltered: 210)
        ]),
        ("com.apple.MobileSMS", "Messages", "/System/Applications/Messages.app", [
            Row("init.ess.apple.com", "17.188.182.10", 7_800, 768_000_000, 95_000_000, otherApps: 0, allowed: 7_800),
            Row("content.icloud.com", "17.248.211.66", 1_320, 96_000_000, 7_300_000, otherApps: 0, allowed: 908, blocked: 412),
            Row("metrics.icloud.com", "17.248.211.70", 412, 1_200_000, 2_100_000, otherApps: 0, allowed: 412),
            Row(nil, "192.0.2.51", 38, 784_000, 196_000, otherApps: 2, allowed: 38)
        ]),
        ("com.apple.Safari", "Safari", "/Applications/Safari.app", [
            Row("www.apple.com", "17.253.144.10", 4_200, 412_000_000, 21_000_000, otherApps: 1, allowed: 4_200),
            Row("en.wikipedia.org", "185.15.59.224", 3_900, 248_000_000, 16_400_000, otherApps: 0, allowed: 3_900),
            Row("www.google.com", "142.250.203.100", 2_860, 102_000_000, 14_300_000, otherApps: 2, allowed: 2_860),
            Row("www.googletagmanager.com", "142.250.203.104", 640, 0, 100_000, otherApps: 1, blocked: 640)
        ]),
        ("com.apple.podcasts", "Podcasts", "/System/Applications/Podcasts.app", [
            Row("podcasts.apple.com", "17.253.17.208", 1_890, 298_000_000, 54_000_000, otherApps: 2, allowed: 1_890),
            Row("amp-api.podcasts.apple.com", "17.253.17.209", 320, 24_000_000, 4_000_000, otherApps: 0, allowed: 320)
        ]),
        ("com.apple.mail", "Mail", "/System/Applications/Mail.app", [
            Row("imap.gmail.com", "142.250.27.108", 2_310, 231_000_000, 4_000_000, otherApps: 0, allowed: 2_310),
            Row("smtp.gmail.com", "142.250.27.109", 640, 2_000_000, 31_000_000, otherApps: 0, allowed: 640),
            Row("p42-imap.mail.me.com", "17.42.251.41", 530, 45_000_000, 1_000_000, otherApps: 0, allowed: 530)
        ]),
        ("com.apple.Maps", "Maps", "/System/Applications/Maps.app", [
            Row("gspe35-ssl.ls.apple.com", "17.253.97.202", 5_420, 22_000_000, 18_000_000, otherApps: 0, allowed: 5_420),
            Row("cdn3.apple-mapkit.com", "17.253.97.210", 636, 57_900_000, 11_900_000, otherApps: 0, allowed: 636),
            Row("configuration.ls.apple.com", "17.253.97.211", 44, 100_000, 100_000, otherApps: 0, allowed: 44),
            Row(nil, "192.0.2.51", 15, 280_000, 70_000, otherApps: 2, allowed: 15)
        ]),
        ("/usr/bin/curl", "curl", "/usr/bin/curl", [
            Row(nil, "192.0.2.51", 7, 72_000, 18_000, otherApps: 2, allowed: 7)
        ]),
        ("com.apple.weather", "Weather", "/System/Applications/Weather.app", [
            Row("weatherkit.apple.com", "17.253.57.198", 316, 43_200_000, 5_780_000, otherApps: 0, allowed: 316),
            Row(nil, "198.51.100.77", 96, 8_300_000, 920_000, otherApps: 0, allowed: 96)
        ])
    ]

    /// Busiest first, as the helper orders them.
    static let apps: [InsightsAppSummary] = catalogue
        .map { app($0.identity, $0.name, $0.path, $0.rows) }
        .sorted { $0.connectionCount != $1.connectionCount ? $0.connectionCount > $1.connectionCount : $0.appIdentity < $1.appIdentity }

    static func destinations(for appIdentity: String) -> [InsightsDestinationSummary] {
        guard let entry = catalogue.first(where: { $0.identity == appIdentity }) else { return [] }
        return entry.rows.map { destination(appIdentity, $0) }
    }

    /// The apps behind one destination, as the helper's narrowed `.apps`
    /// query returns them: busiest first, each with its own count (#435).
    static func apps(reaching key: String, owner: String? = nil, otherApps: Int = 0,
                     connections: Int = 0) -> [InsightsAppSummary] {
        if unresolved.contains(where: { $0.remoteIP == key }) {
            // No Name and Apps must agree on bytes in each direction, even
            // when several apps reached the same address.
            return catalogue.compactMap { entry -> InsightsAppSummary? in
                guard let row = entry.rows.first(where: { $0.domain == nil && $0.ip == key }) else { return nil }
                return app(entry.identity, entry.name, entry.path, [row])
            }.sorted { $0.connectionCount > $1.connectionCount }
        } else {
            // An Apps-tab destination: the app it belongs to, then as many
            // others as its "also contacted by" note says.
            let own = apps.first { $0.appIdentity == owner }
            let others = apps.filter { $0.appIdentity != owner }.prefix(otherApps)
            var rows: [InsightsAppSummary] = []
            if let own { rows.append(reaching(own, connections, Int64(connections) * 4_000)) }
            for (index, other) in others.enumerated() {
                let count = max(1, connections / (index + 2))
                rows.append(reaching(other, count, Int64(count) * 4_000))
            }
            return rows
        }
    }

    private static func reaching(_ app: InsightsAppSummary, _ connections: Int, _ bytes: Int64) -> InsightsAppSummary {
        InsightsAppSummary(appIdentity: app.appIdentity, displayName: app.displayName,
                           processBundleId: app.processBundleId, processPath: app.processPath,
                           destinationCount: 1, connectionCount: connections,
                           bytesIn: bytes * 4 / 5, bytesOut: bytes / 5, lastSeen: now)
    }

    static let unresolved: [InsightsUnresolvedDestination] = [
        InsightsUnresolvedDestination(remoteIP: "203.0.113.42", connectionCount: 340, appCount: 1,
                                      appNames: ["TV"], bytesIn: 5_400_000, bytesOut: 900_000, lastSeen: now),
        InsightsUnresolvedDestination(remoteIP: "198.51.100.77", connectionCount: 96, appCount: 1,
                                      appNames: ["Weather"], bytesIn: 8_300_000, bytesOut: 920_000, lastSeen: now),
        InsightsUnresolvedDestination(remoteIP: "192.0.2.51", connectionCount: 60, appCount: 3,
                                      appNames: [], bytesIn: 1_136_000, bytesOut: 284_000, lastSeen: now)
    ]

    static let proposals: [InsightsProposedRule] = [
        InsightsProposedRule(appIdentity: "com.apple.MobileSMS", appDisplayName: "Messages",
                             processBundleId: "com.apple.MobileSMS",
                             processPath: "/System/Applications/Messages.app",
                             domain: "metrics.icloud.com", remoteIP: nil,
                             connectionCount: 412, otherAppCount: 0, lastSeen: now),
        InsightsProposedRule(appIdentity: "com.apple.TV", appDisplayName: "TV",
                             processBundleId: "com.apple.TV", processPath: "/System/Applications/TV.app",
                             domain: "xp.apple.com", remoteIP: nil,
                             connectionCount: 610, otherAppCount: 3, lastSeen: now),
        InsightsProposedRule(appIdentity: "com.apple.weather", appDisplayName: "Weather",
                             processBundleId: "com.apple.weather", processPath: "/System/Applications/Weather.app",
                             domain: nil, remoteIP: "198.51.100.77",
                             connectionCount: 96, otherAppCount: 0, lastSeen: now)
    ]

    static let findings: [InsightsBehaviourFinding] = [
        InsightsBehaviourFinding(appIdentity: "com.apple.MobileSMS", displayName: "Messages",
                                 oldVersion: "14.0", newVersion: "14.1",
                                 destination: "metrics.icloud.com", firstSeen: now,
                                 connectionCount: 128, versionKnown: true),
        InsightsBehaviourFinding(appIdentity: "com.apple.Maps", displayName: "Maps",
                                 oldVersion: nil, newVersion: nil,
                                 destination: "configuration.ls.apple.com", firstSeen: now,
                                 connectionCount: 44, versionKnown: false)
    ]

    /// `FREESNITCH_DEMO_INSIGHTS_GROUPED=1`: the log opens grouped by name.
    static var logGrouped: Bool {
        isEnabled && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_INSIGHTS_GROUPED"] == "1"
    }

    /// The log's sample lines (#888), filtered the way the helper does it.
    static func log(_ filter: InsightsLogFilter) -> [InsightsLogEntry] {
        let rows = logLines.filter { entry in
            let search = (filter.search ?? "").lowercased()
            return (search.isEmpty || entry.destination.contains(search) || entry.appName?.lowercased().contains(search) == true
                    || (filter.searchFindsWebContent && entry.appName?.hasPrefix("com.apple.WebKit") == true))
                && (filter.blocklist.map(entry.blocklists.contains) ?? true)
                && (filter.decision.map { $0 == decision(entry) } ?? true)
        }
        guard filter.groupedByName else { return rows }
        return Dictionary(grouping: rows, by: \.destination).map { name, rows in
            // More than the lines above, as a real week would have.
            let times = 7 + name.count * 13 % 90
            let blocked = rows.filter { decision($0) == .blocked }.count * times
            let unfiltered = rows.filter { decision($0) == .unfiltered }.count * times
            let latest = rows.first { decision($0) == .blocked && $0.cause != nil }
            return InsightsLogEntry(id: "group-" + name, kind: .group, time: rows[0].time, destination: name,
                                    remoteIP: rows.compactMap(\.remoteIP).first, count: rows.count * times,
                                    decisions: InsightsDecisionCounts(allowed: rows.count * times - blocked - unfiltered,
                                                                      blocked: blocked, unfiltered: unfiltered),
                                    cause: latest?.cause, detail: latest?.detail, target: latest?.target,
                                    blocklists: latest?.blocklists ?? [])
        }.sorted { ($0.decisions.blocked, $0.count, $1.destination) > ($1.decisions.blocked, $1.count, $0.destination) }
    }

    private static func decision(_ entry: InsightsLogEntry) -> FlowDecision {
        entry.decisions.blocked > 0 ? .blocked : entry.decisions.unfiltered > 0 ? .unfiltered : .allowed
    }

    private static let logLines: [InsightsLogEntry] = {
        func line(_ ago: TimeInterval, _ name: String, app: String? = nil, _ decision: FlowDecision = .allowed,
                  _ cause: DNSLookupCause? = nil, _ detail: String? = nil, target: String? = nil,
                  lists: [String] = []) -> InsightsLogEntry {
            let known = app.flatMap { app in catalogue.first { $0.name == app } }
            // Safari's web pages come from the process it shares with other apps.
            let web = "com.apple.WebKit.Networking"
            return InsightsLogEntry(
                id: "\(ago)-\(name)-\(app ?? "")", kind: app == nil ? .lookup : .connection,
                time: now.addingTimeInterval(-ago), destination: name,
                remoteIP: known?.rows.first { $0.domain == name || $0.ip == name }?.ip,
                appName: app == "Safari" ? web : app, processBundleId: app == "Safari" ? web : known?.identity,
                processPath: app == "Safari"
                    ? "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/\(web).xpc/Contents/MacOS/\(web)" : known?.path,
                decisions: InsightsDecisionCounts(allowed: decision == .allowed ? 1 : 0, blocked: decision == .blocked ? 1 : 0,
                                                  unfiltered: decision == .unfiltered ? 1 : 0),
                cause: cause, detail: detail, target: target, blocklists: lists)
        }
        return [
            line(4, "ssl.google-analytics.com", .blocked, .blocklist, "google-analytics.com", lists: ["HaGeZi Multi Light", "OISD"]),
            line(7, "www.apple.com", app: "Safari"),
            line(7, "www.apple.com"),
            line(12, "www.googletagmanager.com", app: "Safari", .blocked),
            line(18, "ad.doubleclick.net", .blocked, .blocklist, "doubleclick.net", lists: ["HaGeZi Multi Light"]),
            line(25, "imap.gmail.com", app: "Mail"),
            line(31, "xp.apple.com", app: "TV", .blocked),
            line(44, "metrics.example.org", .blocked, .blocklist, "tracker.example.net", target: "tracker.example.net", lists: ["OISD"]),
            line(52, "aod.itunes.apple.com", app: "Music"),
            line(53, "aod.itunes.apple.com"),
            line(71, "198.51.100.77", app: "Weather", .unfiltered),
            line(96, "router.example.org", .blocked, .privateAddress, "192.168.1.1"),
            line(140, "pixel.example.net", .blocked, .rule, "*.example.net"),
            line(180, "en.wikipedia.org", app: "Safari"),
            line(181, "en.wikipedia.org"),
            line(300, "updates.example.com", .allowed, .rule, "*.example.com"),
            line(420, "intranet.example.org", .allowed, .unanswered),
            line(93_000, "podcasts.apple.com", app: "Podcasts"),
            line(93_100, "ad.doubleclick.net", .blocked, .blocklist, "doubleclick.net", lists: ["HaGeZi Multi Light"]),
        ]
    }()

    /// One demo destination row. A row with no decisions at all stands for one
    /// recorded before decisions were kept (#447).
    private struct Row {
        let domain: String?
        let ip: String
        let count: Int
        let bytesIn: Int64
        let bytesOut: Int64
        let otherApps: Int
        let decisions: InsightsDecisionCounts?

        init(_ domain: String?, _ ip: String, _ count: Int, _ bytesIn: Int64, _ bytesOut: Int64,
             otherApps: Int, allowed: Int = 0, blocked: Int = 0, unfiltered: Int = 0) {
            self.domain = domain
            self.ip = ip
            self.count = count
            self.bytesIn = bytesIn
            self.bytesOut = bytesOut
            self.otherApps = otherApps
            self.decisions = allowed + blocked + unfiltered == 0
                ? nil
                : InsightsDecisionCounts(allowed: allowed, blocked: blocked, unfiltered: unfiltered)
        }
    }

    /// The app row the helper would return for these destinations: their
    /// count and the sums of their connections, bytes and decisions.
    private static func app(_ identity: String, _ name: String, _ path: String, _ rows: [Row]) -> InsightsAppSummary {
        let decided = rows.compactMap(\.decisions)
        return InsightsAppSummary(appIdentity: identity, displayName: name,
                                  processBundleId: identity.contains(".") ? identity : nil,
                                  processPath: path,
                                  destinationCount: rows.count,
                                  connectionCount: rows.reduce(0) { $0 + $1.count },
                                  bytesIn: rows.reduce(0) { $0 + $1.bytesIn },
                                  bytesOut: rows.reduce(0) { $0 + $1.bytesOut },
                                  lastSeen: now,
                                  decisions: InsightsDecisionCounts(allowed: decided.reduce(0) { $0 + $1.allowed },
                                                                    blocked: decided.reduce(0) { $0 + $1.blocked },
                                                                    unfiltered: decided.reduce(0) { $0 + $1.unfiltered }))
    }

    private static func destination(_ identity: String, _ row: Row) -> InsightsDestinationSummary {
        InsightsDestinationSummary(appIdentity: identity,
                                   destinationKey: row.domain ?? row.ip,
                                   resolvedDomain: row.domain,
                                   remoteIP: row.ip,
                                   connectionCount: row.count,
                                   bytesIn: row.bytesIn,
                                   bytesOut: row.bytesOut,
                                   otherAppCount: row.otherApps,
                                   lastSeen: now,
                                   decisions: row.decisions)
    }
}
