import Foundation

/// The live monitor's app/destination tree, as data.
///
/// This file deliberately imports nothing but Foundation and the shared
/// models. It knows nothing about SwiftUI, AppState or HelperClient, for two
/// reasons:
///
/// 1. Grouping runs OFF the render path, on a background task, so it has to be
///    a plain value transformation that can be handed to another executor.
/// 2. `Scripts/test_monitor_tree.sh` compiles exactly this file against
///    `Sources/Shared` and proves the ordering, rollup and bounding properties
///    on the shipping code rather than on a copy of it.
///
/// Nothing here decides anything. A `MonitorRuleTarget` only describes a rule
/// the user could ask the helper to store; the helper validates and owns it.

// MARK: - Bounds

/// Every number here bounds work or output. The live monitor can hand us
/// thousands of connections several times a second, so grouping is linear in
/// the connection count and everything downstream of it is capped.
enum MonitorTreeLimits {
    /// App rows a snapshot may contain.
    static let maxApps = 200
    /// Destination rows one app may show when expanded.
    static let maxDestinationsPerApp = 120
    /// Distinct destinations tracked per app while grouping. Traffic from
    /// destinations past this cap still rolls up into the app row, it just
    /// gets no row of its own. This is what stops a port scan or a chatty
    /// resolver from turning one app into an unbounded dictionary.
    static let trackedDestinationsPerApp = 512
    /// Rows remembered by the ordering ledger. Pruned only for keys that are
    /// absent from the current snapshot, so a visible row never moves.
    static let orderLedgerCapacity = 8192
}

// MARK: - Values

struct MonitorTrafficTotals: Hashable, Sendable {
    var bytesIn: Int64 = 0
    var bytesOut: Int64 = 0

    var total: Int64 { bytesIn &+ bytesOut }

    mutating func add(bytesIn incoming: Int64, bytesOut outgoing: Int64) {
        bytesIn &+= max(0, incoming)
        bytesOut &+= max(0, outgoing)
    }
}

struct MonitorDestinationNode: Identifiable, Hashable, Sendable {
    /// Stable for the life of the destination under this app.
    let id: String
    let appID: String
    /// What the row shows: the resolved name when there is one, else the IP.
    var label: String
    /// True when `label` is a name the helper recently saw this address
    /// under, rather than a name the connection asked for. The rule the row
    /// writes is still the address, so the row shows the address too (#168).
    var labelIsSeenName: Bool = false
    /// The domain to write into a rule, when this destination has one.
    let remoteHost: String?
    /// The literal address to write into a rule, when there is no name.
    let remoteIP: String?
    /// True when connections grouped under this row went to more than one
    /// address; `remoteIP` is the first one seen (#194).
    var hasOtherAddresses: Bool = false
    let countryCode: String?
    let connectionCount: Int
    /// How many of those connections the filter denied. The Monitor never
    /// showed a connection's verdict anywhere, so the menu bar's "Recently
    /// denied" badge pointed at a list that did not exist (#138).
    let deniedCount: Int
    let traffic: MonitorTrafficTotals
    /// Arrival rank. Ordering only; never derived from traffic.
    let order: UInt64
}

extension MonitorDestinationNode {
    /// A row named after a seen name still writes and removes a rule for its
    /// address, so the buttons and prompts say which address.
    var decisionSubject: String {
        guard labelIsSeenName, let ip = remoteIP else { return label }
        return "\(label) (\(ip))"
    }
}

struct MonitorAppNode: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let bundleID: String?
    let path: String?
    let connectionCount: Int
    /// Denied connections, rolled up over every destination of this app.
    let deniedCount: Int
    /// Distinct destinations this app contacted, including the ones with no
    /// row of their own.
    let destinationCount: Int
    /// Rolled up over every connection of this app, including destinations
    /// that were not given a row.
    let traffic: MonitorTrafficTotals
    var destinations: [MonitorDestinationNode]
    /// Tracked destinations that did not fit `maxDestinationsPerApp`.
    let hiddenDestinationCount: Int
    /// Connections past `trackedDestinationsPerApp`: counted and rolled up,
    /// never given a row.
    let ungroupedConnectionCount: Int
    /// Largest destination total under this app, for bar scaling.
    let peakDestinationTraffic: Int64
    let order: UInt64
    /// What the row is titled when that is not the process's own name: the
    /// app a helper process belongs to, or what a shared system service does
    /// (#169). Display only; `name` and the rule target stay the process.
    var displayName: String? = nil
    /// The bundle to take the row's icon from when it is not the process's.
    var iconPath: String? = nil
    var isWebContent = false
    /// The team that signed every connection in this row (#364), so a rule
    /// made here records it. Nil when unknown or when the row mixes signers.
    var teamID: String? = nil
}

extension MonitorAppNode {
    /// The process a rule made on this row covers, inside a sentence. For web
    /// content that is every app's pages, also on a row titled after one app.
    var ruleSubject: String { isWebContent ? WebContentProcess.inlineName : name }

    /// What copying the row's name gives: the app a web content row is titled
    /// after, else the process.
    var copyName: String { isWebContent && iconPath != nil ? displayName ?? name : name }

    /// What a rule on one of this row's destinations covers. Under a web
    /// content row the parent's title may be one app, so it says every app.
    func ruleSubject(for destination: MonitorDestinationNode) -> String {
        guard isWebContent else { return destination.decisionSubject }
        return String(localized: "\(ruleSubject) to \(destination.decisionSubject)", comment: "App and destination a rule decision covers, completes \"Remove the rule for …\"")
    }
}

struct MonitorTreeSnapshot: Sendable {
    var apps: [MonitorAppNode] = []
    /// Apps that did not fit `maxApps`.
    var hiddenAppCount: Int = 0
    var connectionCount: Int = 0
    var peakAppTraffic: Int64 = 0
    /// Incremented once per rebuild, so a view can tell two snapshots apart.
    var revision: UInt64 = 0

    var isEmpty: Bool { apps.isEmpty }
    var destinationCount: Int { apps.reduce(0) { $0 + $1.destinationCount } }
}

// MARK: - Filtering

/// Search over an already-built snapshot. Bounded by the snapshot's own caps,
/// and never changes the order rows are in.
enum MonitorTreeFilter {
    struct Result {
        let apps: [MonitorAppNode]
        let hiddenAppCount: Int

        /// Finds a destination row and the app it belongs to. Row ids are
        /// unique across the tree, so one id identifies exactly one row.
        func destinationRow(withID id: String) -> (MonitorAppNode, MonitorDestinationNode)? {
            for app in apps {
                if let destination = app.destinations.first(where: { $0.id == id }) {
                    return (app, destination)
                }
            }
            return nil
        }
    }

    static func apply(query: String,
                      deniedOnly: Bool = false,
                      to snapshot: MonitorTreeSnapshot) -> Result {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || deniedOnly else {
            return Result(apps: snapshot.apps, hiddenAppCount: snapshot.hiddenAppCount)
        }
        let needle = trimmed.lowercased()
        let apps: [MonitorAppNode] = snapshot.apps.compactMap { app in
            // "Denied" narrows to the rows the menu bar badge counted, so the
            // badge lands on the list it promised (#138).
            if deniedOnly && app.deniedCount == 0 { return nil }
            let nameMatches = needle.isEmpty
                || app.name.lowercased().contains(needle)
                || app.displayName?.lowercased().contains(needle) == true
            if nameMatches && !deniedOnly { return app }
            let matches = app.destinations.filter { destination in
                let textMatches = needle.isEmpty
                    || nameMatches
                    || destination.label.lowercased().contains(needle)
                    || destination.remoteIP?.lowercased().contains(needle) == true
                    || destination.remoteHost?.lowercased().contains(needle) == true
                let verdictMatches = !deniedOnly || destination.deniedCount > 0
                return textMatches && verdictMatches
            }
            guard !matches.isEmpty else { return nil }
            // Copied whole, so a filtered row keeps everything a rule made
            // from it needs, like the signing team (#885).
            var row = app
            row.destinations = matches
            return row
        }
        return Result(apps: apps, hiddenAppCount: 0)
    }
}

// MARK: - Ordering

/// The ordering rule for the whole monitor, in one place.
///
/// **Rows are ordered by arrival and never by traffic.** The first time a key
/// (an app, or a destination under an app) is seen it is given the next rank,
/// and it keeps that rank for as long as it stays visible. Traffic counters
/// change several times a second; if they influenced order, a row would move
/// out from under the pointer between press and release and a click meant for
/// one app would land on another. That is a correctness bug, not a cosmetic
/// one, which is why ordering has no access to byte counts at all.
///
/// Keys that arrive in the same rebuild are ranked in sorted key order, so the
/// result does not depend on the order the helper happened to deliver
/// connections in.
struct MonitorRowOrder: Sendable {
    private var ranks: [String: UInt64] = [:]
    private var lastSeen: [String: UInt64] = [:]
    private var nextRank: UInt64 = 0
    private var generation: UInt64 = 0

    var trackedKeyCount: Int { ranks.count }

    func rank(of key: String) -> UInt64? { ranks[key] }

    func hasRank(_ key: String) -> Bool { ranks[key] != nil }

    mutating func beginGeneration() {
        generation &+= 1
    }

    /// Ranks a key the first time it is seen and marks it present in this
    /// generation. Re-ranking an existing key is impossible by construction.
    mutating func admit(_ key: String) {
        if ranks[key] == nil {
            ranks[key] = nextRank
            nextRank &+= 1
        }
        lastSeen[key] = generation
    }

    /// Drops keys that are absent from the current generation, and only once
    /// the ledger is over capacity. A row on screen is never forgotten.
    mutating func prune(capacity: Int = MonitorTreeLimits.orderLedgerCapacity) {
        guard ranks.count > capacity else { return }
        let current = generation
        for (key, seen) in lastSeen where seen != current {
            ranks.removeValue(forKey: key)
            lastSeen.removeValue(forKey: key)
        }
    }
}

// MARK: - Keys

enum MonitorTreeKey {
    /// Identity of an app row. A bundle id is the most stable thing we get; a
    /// path is next; a bare name is the last resort so a process with neither
    /// still groups instead of scattering one row per connection.
    ///
    /// Web content gets a row per app it was loaded for. Those rows share one
    /// rule target, because they are one binary.
    static func app(_ connection: Connection) -> String {
        guard let owner = normalized(connection.webContentApp) else { return process(connection) }
        return process(connection) + "\u{3}" + owner
    }

    private static func process(_ connection: Connection) -> String {
        if let bundle = normalized(connection.processBundleId) { return "bundle\u{1}" + bundle }
        if let path = normalized(connection.processPath) { return "path\u{1}" + path }
        return "name\u{1}" + connection.processName
    }

    /// Identity of a destination row, scoped to its app so the same domain
    /// under two apps is two independent rows with independent decisions.
    static func destination(appKey: String, connection: Connection) -> String {
        appKey + "\u{2}" + host(connection)
    }

    /// The resolved name when the flow has one, else the literal address.
    static func host(_ connection: Connection) -> String {
        let name = connection.remoteHost.trimmingCharacters(in: .whitespacesAndNewlines)
        if !name.isEmpty { return name.lowercased() }
        return connection.remoteIP.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    static func normalized(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

// MARK: - Builder

struct MonitorTreeBuild: Sendable {
    let snapshot: MonitorTreeSnapshot
    let order: MonitorRowOrder
}

/// Apple's shared WebKit networking service, which loads web pages for
/// Safari, Mail and every app with an Apple web view (#159).
///
/// macOS runs one per app, all from the same binary. A connection is named
/// after the app it was made for when `WebContentOwner` can find it (#881). A
/// rule covers the binary and so every app, and is never named after one.
enum WebContentProcess {
    static let title = String(localized: "Web content (Safari and other apps)")
    /// The same name inside a sentence, where the title's capital is wrong.
    static let inlineName = String(localized: "web content from Safari and other apps",
                                   comment: "Names Apple's shared web process inside a sentence, as in: Creates a rule for <this> reaching example.com")
    static let explanation = String(localized: "Safari, Mail and other apps load web pages through this shared macOS process, so FreeFirewall cannot tell which app this is for. A rule for it applies to web pages in all of them.")
    /// In Rules, where no single connection is meant: only what a rule covers.
    static let ruleExplanation = String(localized: "Safari, Mail and other apps load web pages through this shared macOS process. A rule for it applies to web pages in all of them.")

    /// The same for a connection whose app is known. The rule is no narrower
    /// for that, which the app's name alone would suggest.
    static func explanation(forApp app: String) -> String {
        String(localized: "\(app) loads web pages through a shared macOS process. A rule for it applies to web pages in Safari, Mail and every other app that uses it.",
               comment: "Shown on an alert for Apple's shared web process; the value is the app that loads the page")
    }

    /// The app bundle an executable belongs to: the outer app for a helper
    /// inside it, else the app the executable is in. Nil for a plain tool.
    static func appBundle(ofExecutable path: String) -> String? {
        if let outer = MonitorAppPresentation.of(processName: "", path: path)?.iconPath { return outer }
        guard let app = path.range(of: ".app/", options: .backwards) else { return nil }
        return String(path[..<app.upperBound])
    }

    /// What a connection's app is called wherever rows and log lines name it:
    /// the app a page is for, the general title when that is unknown, else the
    /// process. Nil when the process has no name.
    static func appName(for connection: Connection) -> String? {
        if let app = connection.webContentAppName { return app }
        if matches(processName: connection.processName, path: connection.processPath) { return title }
        return connection.processName.isEmpty ? nil : connection.processName
    }

    /// Where macOS keeps WebKit: the system frameworks, the cryptex Safari
    /// and the OS are updated through, and the staged copy older macOS
    /// versions load a newer Safari's WebKit from. A process with the same
    /// name anywhere else is not Apple's shared web process and keeps its own.
    private static let systemWebKitFolders = [
        "/System/Library/Frameworks/WebKit.framework/",
        "/System/Volumes/Preboot/Cryptexes/",
        "/System/Cryptexes/",
        "/Library/Apple/System/Library/StagedFrameworks/Safari/WebKit.framework/",
    ]

    /// Decided by the path whenever there is one. The name alone counts only
    /// when no path is known at all, as for a row the system reported
    /// without one.
    static func matches(processName: String?, path: String?) -> Bool {
        if let path, !path.isEmpty {
            return path.contains("/com.apple.WebKit.Networking.xpc/")
                && systemWebKitFolders.contains(where: { path.hasPrefix($0) })
        }
        return processName?.hasPrefix("com.apple.WebKit.Networking") == true
    }

    /// For a rule, and for an alert whose answer saves one: only a path
    /// counts. A legacy rule naming the process only by name applies to
    /// every app (#157), so it is shown as that and not as web content.
    static func matchesRule(processName: String?, path: String?) -> Bool {
        guard let path, !path.isEmpty else { return false }
        return matches(processName: processName, path: path)
    }
}

/// How a process that does an app's networking for it is shown (#169).
///
/// Browsers and many other apps connect from helper processes: Chromium
/// browsers from "<Name> Helper" deep inside their bundle, and Safari and
/// every app with an Apple web view from the shared WebKit networking
/// service. Rows named after those processes were not where users looked.
enum MonitorAppPresentation {
    static let webContentTitle = WebContentProcess.title

    struct Presentation: Equatable {
        let title: String
        let iconPath: String?
        let isWebContent: Bool
    }

    static func of(processName: String, path: String?, webContentApp: String? = nil) -> Presentation? {
        if WebContentProcess.matches(processName: processName, path: path) {
            if let webContentApp, let name = Connection.appName(ofBundle: webContentApp) {
                return Presentation(title: name, iconPath: webContentApp, isWebContent: true)
            }
            return Presentation(title: webContentTitle, iconPath: nil, isWebContent: true)
        }
        // A helper bundle inside an app (a helper app, an XPC service or an
        // extension) is shown under the outermost app. Only the places apps
        // keep their helpers count: a full app shipped inside another, such
        // as Simulator inside Xcode, keeps its own name.
        guard let path, let outer = path.range(of: ".app/") else { return nil }
        let inside = path[outer.upperBound...]
        let helperFolders = ["Contents/Frameworks/", "Contents/XPCServices/", "Contents/PlugIns/",
                             "Contents/Helpers/", "Contents/Library/LoginItems/"]
        guard helperFolders.contains(where: { inside.hasPrefix($0) }),
              [".app/", ".xpc/", ".appex/"].contains(where: { inside.contains($0) }) else { return nil }
        let bundlePath = String(path[..<outer.upperBound])
        let appName = ((bundlePath as NSString).lastPathComponent as NSString).deletingPathExtension
        guard !appName.isEmpty, appName != processName else { return nil }
        return Presentation(title: appName, iconPath: bundlePath, isWebContent: false)
    }
}

/// Groups a flat connection list into the two-level tree.
///
/// Pure and bounded: one linear pass over the connections, then a sort of the
/// group keys that are new in this rebuild. Never call this on the main
/// thread; `MonitorTreeController` runs it on a background task.
enum MonitorTreeBuilder {
    private struct DestinationAccumulator {
        var label: String
        var labelIsSeenName = false
        var remoteHost: String?
        var remoteIP: String?
        var hasOtherAddresses = false
        var countryCode: String?
        var connectionCount: Int = 0
        var deniedCount: Int = 0
        var traffic = MonitorTrafficTotals()
    }

    private struct AppAccumulator {
        var name: String
        var bundleID: String?
        var path: String?
        var webContentApp: String?
        var teams = Set<String>()
        var unsignedSeen = false
        var connectionCount: Int = 0
        var deniedCount: Int = 0
        var traffic = MonitorTrafficTotals()
        var destinations: [String: DestinationAccumulator] = [:]
        var ungroupedConnectionCount: Int = 0
    }

    static func build(connections: [Connection],
                      order incomingOrder: MonitorRowOrder,
                      revision: UInt64 = 0) -> MonitorTreeBuild {
        var apps: [String: AppAccumulator] = [:]
        apps.reserveCapacity(min(connections.count, MonitorTreeLimits.maxApps * 2))

        for connection in connections {
            let appKey = MonitorTreeKey.app(connection)
            let hostKey = MonitorTreeKey.host(connection)
            let destinationKey = appKey + "\u{2}" + hostKey

            var app = apps.removeValue(forKey: appKey) ?? AppAccumulator(
                name: displayName(for: connection),
                bundleID: MonitorTreeKey.normalized(connection.processBundleId),
                path: MonitorTreeKey.normalized(connection.processPath),
                webContentApp: MonitorTreeKey.normalized(connection.webContentApp)
            )
            app.connectionCount += 1
            if connection.status == .denied { app.deniedCount += 1 }
            app.traffic.add(bytesIn: connection.bytesIn, bytesOut: connection.bytesOut)
            if app.bundleID == nil { app.bundleID = MonitorTreeKey.normalized(connection.processBundleId) }
            if app.path == nil { app.path = MonitorTreeKey.normalized(connection.processPath) }
            if let team = MonitorTreeKey.normalized(connection.processTeamId) { app.teams.insert(team) } else { app.unsignedSeen = true }

            if var destination = app.destinations[destinationKey] {
                destination.connectionCount += 1
                if connection.status == .denied { destination.deniedCount += 1 }
                destination.traffic.add(bytesIn: connection.bytesIn, bytesOut: connection.bytesOut)
                if destination.countryCode == nil {
                    destination.countryCode = MonitorTreeKey.normalized(connection.countryCode)
                }
                let ip = connection.remoteIP.trimmingCharacters(in: .whitespacesAndNewlines)
                if !ip.isEmpty, let first = destination.remoteIP, ip.lowercased() != first.lowercased() {
                    destination.hasOtherAddresses = true
                }
                if !destination.labelIsSeenName, let name = seenName(for: connection) {
                    destination.label = name
                    destination.labelIsSeenName = true
                }
                app.destinations[destinationKey] = destination
            } else if app.destinations.count < MonitorTreeLimits.trackedDestinationsPerApp {
                var destination = newDestination(for: connection, hostKey: hostKey)
                destination.connectionCount = 1
                destination.deniedCount = connection.status == .denied ? 1 : 0
                destination.traffic.add(bytesIn: connection.bytesIn, bytesOut: connection.bytesOut)
                app.destinations[destinationKey] = destination
            } else {
                // Past the tracking cap. The bytes stay in the app rollup,
                // which is the number the user acts on; only the row is
                // dropped, and the count of what was dropped is shown.
                app.ungroupedConnectionCount += 1
            }
            apps[appKey] = app
        }

        var order = incomingOrder
        order.beginGeneration()

        // Rank whatever is new, in sorted key order, so a shuffled input
        // produces the identical tree.
        var newKeys: [String] = []
        for (appKey, app) in apps {
            if !order.hasRank(appKey) { newKeys.append(appKey) }
            for destinationKey in app.destinations.keys where !order.hasRank(destinationKey) {
                newKeys.append(destinationKey)
            }
        }
        newKeys.sort()
        for key in newKeys { order.admit(key) }
        for (appKey, app) in apps {
            order.admit(appKey)
            for destinationKey in app.destinations.keys { order.admit(destinationKey) }
        }

        var appNodes: [MonitorAppNode] = []
        appNodes.reserveCapacity(apps.count)
        for (appKey, app) in apps {
            let ranked = app.destinations
                .map { (key: $0.key, value: $0.value, rank: order.rank(of: $0.key) ?? .max) }
                .sorted { $0.rank < $1.rank }
            let shown = ranked.prefix(MonitorTreeLimits.maxDestinationsPerApp)
            let destinations = shown.map { entry in
                MonitorDestinationNode(id: entry.key,
                                       appID: appKey,
                                       label: entry.value.label,
                                       labelIsSeenName: entry.value.labelIsSeenName,
                                       remoteHost: entry.value.remoteHost,
                                       remoteIP: entry.value.remoteIP,
                                       hasOtherAddresses: entry.value.hasOtherAddresses,
                                       countryCode: entry.value.countryCode,
                                       connectionCount: entry.value.connectionCount,
                                       deniedCount: entry.value.deniedCount,
                                       traffic: entry.value.traffic,
                                       order: entry.rank)
            }
            let presentation = MonitorAppPresentation.of(processName: app.name, path: app.path,
                                                         webContentApp: app.webContentApp)
            appNodes.append(MonitorAppNode(id: appKey,
                                           name: app.name,
                                           bundleID: app.bundleID,
                                           path: app.path,
                                           connectionCount: app.connectionCount,
                                           deniedCount: app.deniedCount,
                                           destinationCount: app.destinations.count,
                                           traffic: app.traffic,
                                           destinations: destinations,
                                           hiddenDestinationCount: ranked.count - destinations.count,
                                           ungroupedConnectionCount: app.ungroupedConnectionCount,
                                           peakDestinationTraffic: destinations.map(\.traffic.total).max() ?? 0,
                                           order: order.rank(of: appKey) ?? .max,
                                           displayName: presentation?.title,
                                           iconPath: presentation?.iconPath,
                                           isWebContent: presentation?.isWebContent ?? false,
                                           teamID: app.teams.count == 1 && !app.unsignedSeen ? app.teams.first : nil))
        }
        appNodes.sort { $0.order < $1.order }
        let hiddenAppCount = max(0, appNodes.count - MonitorTreeLimits.maxApps)
        if hiddenAppCount > 0 { appNodes.removeLast(hiddenAppCount) }

        order.prune()

        let snapshot = MonitorTreeSnapshot(apps: appNodes,
                                           hiddenAppCount: hiddenAppCount,
                                           connectionCount: connections.count,
                                           peakAppTraffic: appNodes.map(\.traffic.total).max() ?? 0,
                                           revision: revision)
        return MonitorTreeBuild(snapshot: snapshot, order: order)
    }

    private static func newDestination(for connection: Connection, hostKey: String) -> DestinationAccumulator {
        let name = connection.remoteHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let ip = connection.remoteIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if let seen = seenName(for: connection) {
            // Only the label changes. The rule target stays what the
            // connection carried, so Allow and Deny still write the address.
            return DestinationAccumulator(label: seen,
                                          labelIsSeenName: true,
                                          remoteHost: name.isEmpty ? nil : name,
                                          remoteIP: ip.isEmpty ? nil : ip,
                                          countryCode: MonitorTreeKey.normalized(connection.countryCode))
        }
        if name.isEmpty {
            return DestinationAccumulator(label: ip.isEmpty ? String(localized: "Unknown destination") : ip,
                                          remoteHost: nil,
                                          remoteIP: ip.isEmpty ? nil : ip,
                                          countryCode: MonitorTreeKey.normalized(connection.countryCode))
        }
        return DestinationAccumulator(label: name,
                                      remoteHost: name,
                                      remoteIP: ip.isEmpty ? nil : ip,
                                      countryCode: MonitorTreeKey.normalized(connection.countryCode))
    }

    /// The name the helper saw this address under, for a connection that
    /// carries only the address.
    private static func seenName(for connection: Connection) -> String? {
        let host = connection.remoteHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let ip = connection.remoteIP.trimmingCharacters(in: .whitespacesAndNewlines)
        guard host.isEmpty || host == ip,
              let name = MonitorTreeKey.normalized(connection.resolvedName) else { return nil }
        return name
    }

    private static func displayName(for connection: Connection) -> String {
        if !connection.processName.isEmpty { return connection.processName }
        if !connection.processPath.isEmpty { return (connection.processPath as NSString).lastPathComponent }
        return connection.processBundleId ?? String(localized: "Unknown process")
    }
}

// MARK: - Rule targets

/// What a row can ask the helper to write a rule about.
///
/// Identity is the process plus the remote endpoint, and nothing else. It
/// deliberately excludes direction, priority and the process display name, so
/// a rule stored earlier for the same app and destination is recognised as
/// this row's decision instead of producing a second, competing rule.
struct MonitorRuleTarget: Hashable, Sendable {
    enum Kind: String, Sendable {
        case app
        case destination
    }

    let kind: Kind
    let processBundleID: String?
    let processPath: String?
    let remoteHost: String?
    let remoteIP: String?
    /// The team that signed the row's connections, when they agree (#364).
    /// Not part of the identity: it only decides whether an allow rule tied
    /// to a team by bundle id alone applies to this row.
    let signerTeamID: String?

    private init(kind: Kind, processBundleID: String?, processPath: String?, remoteHost: String?, remoteIP: String?,
                 signerTeamID: String? = nil) {
        self.kind = kind
        self.processBundleID = processBundleID
        self.processPath = processPath
        self.remoteHost = remoteHost
        self.remoteIP = remoteIP
        self.signerTeamID = signerTeamID
    }

    static func == (lhs: MonitorRuleTarget, rhs: MonitorRuleTarget) -> Bool {
        lhs.kind == rhs.kind && lhs.processBundleID == rhs.processBundleID && lhs.processPath == rhs.processPath
            && lhs.remoteHost == rhs.remoteHost && lhs.remoteIP == rhs.remoteIP
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(kind)
        hasher.combine(processBundleID)
        hasher.combine(processPath)
        hasher.combine(remoteHost)
        hasher.combine(remoteIP)
    }

    /// Every app connection, wherever it goes.
    static func app(_ node: MonitorAppNode) -> MonitorRuleTarget? {
        guard node.bundleID != nil || node.path != nil else { return nil }
        return MonitorRuleTarget(kind: .app,
                                 processBundleID: node.bundleID,
                                 processPath: node.path,
                                 remoteHost: nil,
                                 remoteIP: nil,
                                 signerTeamID: node.teamID)
    }

    /// One destination of one app.
    ///
    /// A row always gets an identity, even when the endpoint is something the
    /// helper would refuse, such as a reverse-DNS name. `isAddressable` then
    /// reports false and the row shows its controls as unavailable, which is
    /// more honest than silently deciding about a different endpoint than the
    /// one the row displays.
    static func destination(_ node: MonitorDestinationNode, in app: MonitorAppNode) -> MonitorRuleTarget? {
        guard app.bundleID != nil || app.path != nil else { return nil }
        if let host = MonitorTreeKey.normalized(node.remoteHost)?.lowercased() {
            let isAddress = PFHostValidator.kind(for: host) == .ip
            return MonitorRuleTarget(kind: .destination,
                                     processBundleID: app.bundleID,
                                     processPath: app.path,
                                     remoteHost: isAddress ? nil : host,
                                     remoteIP: isAddress ? host : nil,
                                     signerTeamID: app.teamID)
        }
        guard let ip = MonitorTreeKey.normalized(node.remoteIP)?.lowercased() else { return nil }
        return MonitorRuleTarget(kind: .destination,
                                 processBundleID: app.bundleID,
                                 processPath: app.path,
                                 remoteHost: nil,
                                 remoteIP: ip,
                                 signerTeamID: app.teamID)
    }

    /// The target an existing rule speaks about, when it speaks about a row of
    /// this tree at all. Port-specific rules, wildcard patterns and rules with
    /// no process identity address something else and are left alone.
    static func of(_ rule: Rule) -> MonitorRuleTarget? {
        if rule.restrictsPort { return nil }
        let bundle = MonitorTreeKey.normalized(rule.processBundleId)
        let path = MonitorTreeKey.normalized(rule.processPath)
        guard bundle != nil || path != nil else { return nil }
        switch remoteEndpoint(host: rule.remoteHost, ip: rule.remoteIP) {
        case .none?:
            return MonitorRuleTarget(kind: .app,
                                     processBundleID: bundle,
                                     processPath: path,
                                     remoteHost: nil,
                                     remoteIP: nil)
        case .host(let host)?:
            return MonitorRuleTarget(kind: .destination,
                                     processBundleID: bundle,
                                     processPath: path,
                                     remoteHost: host,
                                     remoteIP: nil)
        case .address(let ip)?:
            return MonitorRuleTarget(kind: .destination,
                                     processBundleID: bundle,
                                     processPath: path,
                                     remoteHost: nil,
                                     remoteIP: ip)
        case nil:
            // A wildcard, a CIDR or an endpoint we cannot read is broader, or
            // simply other, than any single row. It stays unclaimed.
            return nil
        }
    }

    private enum RemoteEndpoint {
        case none
        case host(String)
        case address(String)
    }

    /// A remote endpoint always lands in exactly one slot, so a row and a rule
    /// that mean the same destination hash the same way. An address written
    /// into `remoteHost` by an older path is recognised as an address. `nil`
    /// means the endpoint is not one row's business.
    private static func remoteEndpoint(host: String?, ip: String?) -> RemoteEndpoint? {
        let rawHost = MonitorTreeKey.normalized(host)?.lowercased()
        let rawIP = MonitorTreeKey.normalized(ip)?.lowercased()
        if let rawHost {
            if rawHost.hasPrefix("*") || rawHost.hasPrefix(".") { return nil }
            switch PFHostValidator.kind(for: rawHost) {
            case .hostname?: return .host(rawHost)
            case .ip?: return .address(rawHost)
            case .cidr?, .none: return nil
            }
        }
        guard let rawIP else { return RemoteEndpoint.none }
        return PFHostValidator.kind(for: rawIP) == nil ? nil : .address(rawIP)
    }

    /// Every process identity a rule can carry and still be about exactly
    /// this row's process: the row's bundle id, its path, or both.
    var ownerIdentities: [MonitorRuleTarget] {
        var bundles: [String?] = [nil]
        if let processBundleID { bundles.append(processBundleID) }
        var paths: [String?] = [nil]
        if let processPath { paths.append(processPath) }
        var identities: [MonitorRuleTarget] = []
        for bundle in bundles {
            for path in paths where bundle != nil || path != nil {
                identities.append(replacingProcess(bundleID: bundle, path: path))
            }
        }
        return identities
    }

    func replacingProcess(bundleID: String?, path: String?) -> MonitorRuleTarget {
        MonitorRuleTarget(kind: kind, processBundleID: bundleID, processPath: path,
                          remoteHost: remoteHost, remoteIP: remoteIP, signerTeamID: signerTeamID)
    }

    /// `/Applications/Foo.app` for a rule path of `/Applications/Foo.app` or
    /// `/Applications/Foo.app/`, the form the Rules editor saves.
    static func appBundlePath(_ path: String) -> String? {
        let trimmed = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard trimmed.hasSuffix(".app"), trimmed.hasPrefix("/"), trimmed.count > "/.app".count else { return nil }
        return trimmed
    }

    /// Can the helper be asked about this endpoint at all. Validation itself
    /// still happens in the helper; this only avoids offering a control that
    /// could not possibly succeed.
    var isAddressable: Bool {
        switch kind {
        case .app:
            return processBundleID != nil || processPath != nil
        case .destination:
            if let remoteHost { return PFHostValidator.kind(for: remoteHost) != nil }
            if let remoteIP { return PFHostValidator.kind(for: remoteIP) != nil }
            return false
        }
    }
}

/// Builds the rule a row would ask for. Nothing here is enforced: the value is
/// handed to `HelperClient.addRule`, and the helper validates and stores it.
enum MonitorRuleDraft {
    static let noteApp = "Created from the monitor, app row"
    static let noteDestination = "Created from the monitor, destination row"

    static func rule(for target: MonitorRuleTarget,
                     processName: String?,
                     teamID: String? = nil,
                     action: RuleAction,
                     profile: String,
                     existing: Rule?) -> Rule? {
        guard target.isAddressable else { return nil }
        if var rule = existing {
            // Same row, different answer: change the rule the user already
            // made here instead of stacking a second one beside it.
            rule.action = action
            rule.enabled = true
            return rule
        }
        return Rule(processBundleId: target.processBundleID,
                    processTeamId: target.processBundleID == nil ? nil : teamID,
                    processPath: target.processPath,
                    processName: MonitorTreeKey.normalized(processName),
                    remoteHost: target.remoteHost,
                    remoteIP: target.remoteIP,
                    remotePort: nil,
                    direction: .any,
                    action: action,
                    scope: scope(for: target),
                    priority: target.kind == .destination ? 110 : 100,
                    profile: profile,
                    groupName: nil,
                    notes: target.kind == .destination ? noteDestination : noteApp)
    }

    private static func scope(for target: MonitorRuleTarget) -> RuleScope {
        switch target.kind {
        case .app: return .process
        case .destination: return target.remoteHost != nil ? .domain : .ip
        }
    }
}

/// What the decision index is built from. Equal inputs build an equal index,
/// so the monitor rebuilds the index only when this changes.
///
/// It compares whole rules, not a few fields of them: moving a rule to another
/// profile keeps its id, action and switch (#227), and editing a rule in Rules
/// can change any field. The row's buttons save the copy the index holds, so a
/// stale copy would write the old profile or the old fields back. Only the hit
/// count and last-used time are left out: they change as traffic flows, are
/// never shown or saved by the row, and would rebuild the index on every hit.
struct MonitorDecisionInputs: Equatable {
    let profile: String
    private let rules: [Rule]

    init(rules: [Rule], profile: String) {
        self.profile = profile
        self.rules = rules.map { rule in
            var policy = rule
            policy.hitCount = 0
            policy.lastUsedAt = nil
            return policy
        }
    }
}

/// The rules that already exist for rows of this tree, keyed by row.
///
/// Built once per helper snapshot rather than searched per row, so a few
/// hundred rows and a few thousand rules do not multiply on the render path.
/// This is a display of stored policy, never a substitute for it: what is
/// enforced is whatever the helper and the extension hold.
struct MonitorDecisionIndex: Sendable {
    private var byTarget: [MonitorRuleTarget: Rule] = [:]
    private var teamBound: [MonitorRuleTarget: [Rule]] = [:]

    init() {}

    /// `mainExecutable` names the program an app bundle launches, its
    /// `CFBundleExecutable`. A rule for a whole app bundle, which is what the
    /// Rules editor saves (#226), is this row's decision only on the row of
    /// that program. Other programs in the bundle, such as a second tool in
    /// `Contents/MacOS` or a helper app, have rows of their own; seen from
    /// there the rule is broader than the row and stays unclaimed like a
    /// wildcard, so a change on such a row never decides for the whole app.
    init(rules: [Rule], profile: String,
         mainExecutable: (String) -> String? = MonitorDecisionIndex.bundleExecutable) {
        var executables: [String: String?] = [:]
        for rule in rules {
            // Two layers can be in force at once: the always layer and the
            // selected profile. Rules of another profile are not in force and
            // must not be shown as this row's decision.
            guard rule.profile == profile || rule.profile == Profile.alwaysName else { continue }
            guard let target = MonitorRuleTarget.of(rule) else { continue }
            // An allow rule that names only a bundle id and records a team
            // applies only to code that team signed (#364). It is this row's
            // decision only when the row was signed by that team.
            if target.processPath == nil, rule.action == .allow,
               let team = rule.processTeamId, !team.isEmpty {
                teamBound[target, default: []].append(rule)
                continue
            }
            insert(rule, at: target)
            guard let path = target.processPath,
                  let bundle = MonitorRuleTarget.appBundlePath(path) else { continue }
            let executable: String?
            if let known = executables[bundle] {
                executable = known
            } else {
                executable = mainExecutable(bundle)
                executables[bundle] = executable
            }
            guard let name = executable, !name.isEmpty, !name.contains("/") else { continue }
            insert(rule, at: target.replacingProcess(bundleID: target.processBundleID,
                                                     path: bundle + "/Contents/MacOS/" + name))
        }
    }

    private mutating func insert(_ rule: Rule, at target: MonitorRuleTarget) {
        if let current = byTarget[target], !wins(rule, over: current) { return }
        byTarget[target] = rule
    }

    /// The program an app bundle on this Mac launches, from its Info.plist.
    static func bundleExecutable(_ bundlePath: String) -> String? {
        Bundle(path: bundlePath)?.object(forInfoDictionaryKey: "CFBundleExecutable") as? String
    }

    var count: Int { byTarget.count + teamBound.count }

    /// The rule that speaks for this row. Besides a rule that names the row's
    /// exact process, that is a rule naming only its bundle id, only its
    /// path, or the app bundle whose main program the row is (#226). The
    /// matcher applies those to this process too, so the row shows them and
    /// Allow, Deny and Remove change that rule instead of adding another.
    func rule(for target: MonitorRuleTarget?) -> Rule? {
        guard let target else { return nil }
        var best: Rule?
        var found: [Rule] = []
        for candidate in target.ownerIdentities {
            if let rule = byTarget[candidate] { found.append(rule) }
            if let team = target.signerTeamID, let bound = teamBound[candidate] {
                found.append(contentsOf: bound.filter { $0.processTeamId == team })
            }
        }
        for rule in found {
            if let current = best, !wins(rule, over: current) { continue }
            best = rule
        }
        return best
    }

    /// Same order the matcher uses: priority first, then the always layer
    /// before the profile (the helper hands the extension the always rules
    /// first), then the newer rule, with the id as a last tiebreak so the
    /// display never flickers between two equally ranked rules.
    private func wins(_ candidate: Rule, over current: Rule) -> Bool {
        if candidate.enabled != current.enabled { return candidate.enabled }
        if candidate.priority != current.priority { return candidate.priority > current.priority }
        let candidateAlways = candidate.profile == Profile.alwaysName
        if candidateAlways != (current.profile == Profile.alwaysName) { return candidateAlways }
        if candidate.createdAt != current.createdAt { return candidate.createdAt > current.createdAt }
        return candidate.id.uuidString > current.id.uuidString
    }
}
