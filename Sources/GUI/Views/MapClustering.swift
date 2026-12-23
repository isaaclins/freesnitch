import Foundation

/// How much detail the current camera earns. Everything the clusterer needs is
/// derived from one integer, so panning never changes the tier and a zoom only
/// changes it in discrete steps. That is what keeps nodes from sliding out from
/// under the pointer while the user is reaching for one.
struct MapDetailTier: Equatable, Sendable {
    /// 0 is the whole world. Each level halves the cluster cell.
    let level: Int

    static let widest = MapDetailTier(level: 1)

    /// Cluster cell edge in degrees.
    var cellDegrees: Double { 90 / pow(2, Double(level)) }

    /// Roughly how many degrees one point on screen covers at this tier. The
    /// clusterer sizes labels with it.
    var degreesPerPoint: Double { cellDegrees / Double(pointsPerCell) }

    /// Far out, a grid cell is bigger than most countries, so grouping by
    /// country reads better than grouping by an arbitrary square.
    var groupsByCountry: Bool { level <= 2 }

    private var pointsPerCell: Int { 64 }

    /// Picks the tier for a camera, with hysteresis: a tier only changes once
    /// the camera is clearly past the boundary, so a slow pinch cannot make the
    /// map flicker between two clusterings.
    static func tier(longitudeDelta: Double, viewWidth: Double, previous: MapDetailTier) -> MapDetailTier {
        let width = max(120, viewWidth)
        let delta = max(1e-6, min(360, longitudeDelta))
        let target = max(1e-6, delta / width * 64)
        let raw = log2(90 / target)
        guard raw.isFinite else { return previous }
        let clamped = min(14, max(0, raw))
        if abs(clamped - Double(previous.level)) <= 0.6 { return previous }
        return MapDetailTier(level: min(14, max(0, Int(clamped.rounded()))))
    }
}

struct MapClusterRequest: Sendable {
    var tier: MapDetailTier
    var home: MapPoint
    var maxNodes: Int = 64
    var maxLabels: Int = 22
    /// The moment the pass is for. Whether a place still counts as talking
    /// right now is measured against this, not read off the wall clock inside
    /// the pass, so the result says exactly when it goes stale.
    var now: Date = Date()
}

struct MapNode: Identifiable, Hashable, Sendable {
    let id: String
    let point: MapPoint
    let title: String
    /// Secondary line, present when the node folds several estimated locations
    /// together or when the title is a city inside a named country.
    let detail: String?
    let connectionCount: Int
    let locationCount: Int
    let bytes: Int64
    /// 0...1 activity weight, used for pin and arc emphasis.
    let intensity: Double
    let showsLabel: Bool
    /// A bounded sample of the apps that reached this place, so a pin can say
    /// who went there. A dot in Singapore with no way to learn which app made
    /// it is a picture, not an interface (#138).
    let appNames: [String]
    let appCount: Int
}

struct MapArc: Identifiable, Sendable {
    let id: String
    let points: [MapPoint]
    let intensity: Double
}

struct MapClusterResult: Sendable {
    var nodes: [MapNode] = []
    var arcs: [MapArc] = []
    /// Endpoints that exist but did not earn a node even after aggregation.
    /// Surfaced in the UI so traffic never disappears silently.
    var hiddenNodeCount: Int = 0
    var connectionCount: Int = 0
    /// True when the endpoints were folded coarser than the camera asked for,
    /// because drawing one arc each would have meant thousands of them.
    var isAggregated: Bool = false
    /// The earliest moment a node's "talking right now" emphasis runs out and
    /// its drawing would change. The map reclusters once at that moment, so a
    /// place that went quiet fades even when no connection changes (#571).
    /// Nil when no node is held up by that emphasis.
    var nextIntensityChange: Date?
}

/// Pure, synchronous, and deliberately free of SwiftUI and CoreLocation so it
/// can run off the render path on a background task.
enum MapClusterEngine {
    /// A hard ceiling on the work one pass can do. The live monitor can hold
    /// thousands of connections; beyond this the busiest ones are the ones
    /// worth drawing.
    static let maxInputConnections = 6000

    /// How long after its newest connection a place keeps the "talking right
    /// now" emphasis.
    static let activeWindow: TimeInterval = 15

    /// The least intensity a place talking right now is drawn with.
    static let activeIntensity = 0.35

    /// A value that changes whenever anything `build` reads from the
    /// connections changes, so the view knows when to ask for a new pass
    /// without keeping and comparing the whole array. It used to cover only
    /// the count and the byte total, so one endpoint replaced by another with
    /// the same traffic left the old pin and arc on the map (#230). Every
    /// field below feeds a node's place, title, detail, apps or intensity;
    /// order is hashed too because it breaks ties when input is bounded.
    static func inputFingerprint(_ connections: [Connection]) -> Int {
        var hasher = Hasher()
        hasher.combine(connections.count)
        for connection in connections {
            hasher.combine(connection.latitude)
            hasher.combine(connection.longitude)
            hasher.combine(connection.countryCode)
            hasher.combine(connection.country)
            hasher.combine(connection.city)
            hasher.combine(connection.remoteHost)
            hasher.combine(connection.remoteIP)
            hasher.combine(connection.processName)
            hasher.combine(connection.webContentAppName)
            hasher.combine(connection.bytesIn)
            hasher.combine(connection.bytesOut)
            hasher.combine(connection.lastSeen)
        }
        return hasher.finalize()
    }

    static func build(connections: [Connection], request: MapClusterRequest) -> MapClusterResult {
        let input = boundedInput(connections)
        var tier = request.tier
        var buckets = bucketize(input, tier: tier)

        // Too many nodes for the arc budget is a reason to aggregate, not a
        // reason to drop the quiet ones. Step the clustering coarser until the
        // node count fits; only a world already grouped by country can still
        // overflow, and that overflow is reported rather than hidden.
        var attempts = 0
        while buckets.count > request.maxNodes, tier.level > 0, attempts < 8 {
            tier = MapDetailTier(level: max(0, tier.level - 2))
            buckets = bucketize(input, tier: tier)
            attempts += 1
        }

        // Stable order: traffic first, key second. Equal-traffic nodes therefore
        // never swap places between two passes.
        let ranked = buckets.values.sorted { left, right in
            if left.bytes != right.bytes { return left.bytes > right.bytes }
            if left.connectionCount != right.connectionCount { return left.connectionCount > right.connectionCount }
            return left.key < right.key
        }

        let retained = Array(ranked.prefix(request.maxNodes))
        let maxBytes = retained.first(where: { $0.bytes > 0 })?.bytes ?? 0
        let maxCount = retained.map(\.connectionCount).max() ?? 0

        var nodes: [MapNode] = []
        var labelled: [MapPoint] = []
        var nextIntensityChange: Date?
        nodes.reserveCapacity(retained.count)

        for accumulator in retained {
            let point = accumulator.representativePoint
            // Label spacing follows the camera, not the (possibly coarsened)
            // cluster tier: it is a question of pixels on screen.
            let showsLabel = labelled.count < request.maxLabels
                && !collides(point, with: labelled, tier: request.tier)
            if showsLabel { labelled.append(point) }
            // Only a node the emphasis actually lifts changes when it runs
            // out; a busy place already drawn brighter has nothing to fade.
            if isActive(accumulator, now: request.now),
               trafficIntensity(for: accumulator, maxBytes: maxBytes, maxCount: maxCount) < activeIntensity {
                let fade = accumulator.lastSeen.addingTimeInterval(activeWindow)
                nextIntensityChange = min(nextIntensityChange ?? fade, fade)
            }
            nodes.append(accumulator.node(
                intensity: intensity(for: accumulator, maxBytes: maxBytes, maxCount: maxCount, now: request.now),
                showsLabel: showsLabel))
        }

        var arcs: [MapArc] = []
        arcs.reserveCapacity(nodes.count)
        for node in nodes {
            let segments = MapGeometry.arcSegments(from: request.home, to: node.point)
            for (index, segment) in segments.enumerated() {
                arcs.append(MapArc(id: "\(node.id)#\(index)", points: segment, intensity: node.intensity))
            }
        }

        return MapClusterResult(nodes: nodes,
                                arcs: arcs,
                                hiddenNodeCount: max(0, ranked.count - retained.count),
                                connectionCount: input.count,
                                isAggregated: tier != request.tier,
                                nextIntensityChange: nextIntensityChange)
    }

    private static func bucketize(_ connections: [Connection], tier: MapDetailTier) -> [String: Accumulator] {
        var buckets: [String: Accumulator] = [:]
        buckets.reserveCapacity(min(connections.count, 512))
        for connection in connections {
            guard let latitude = connection.latitude, let longitude = connection.longitude,
                  latitude.isFinite, longitude.isFinite,
                  abs(latitude) <= 90, abs(longitude) <= 180 else { continue }
            let key = clusterKey(latitude: latitude, longitude: longitude,
                                 countryCode: connection.countryCode, tier: tier)
            buckets[key, default: Accumulator(key: key)].add(connection, latitude: latitude, longitude: longitude)
        }
        return buckets
    }

    private static func boundedInput(_ connections: [Connection]) -> [Connection] {
        guard connections.count > maxInputConnections else { return connections }
        return Array(connections
            .sorted { ($0.bytesIn &+ $0.bytesOut) > ($1.bytesIn &+ $1.bytesOut) }
            .prefix(maxInputConnections))
    }

    static func clusterKey(latitude: Double, longitude: Double, countryCode: String?, tier: MapDetailTier) -> String {
        if tier.groupsByCountry, let code = countryCode, !code.isEmpty {
            return "cc:\(code)"
        }
        let cell = tier.cellDegrees
        let latitudeIndex = Int((latitude / cell).rounded(.down))
        let longitudeIndex = Int((longitude / cell).rounded(.down))
        return "g\(tier.level):\(latitudeIndex):\(longitudeIndex)"
    }

    private static func collides(_ point: MapPoint, with labelled: [MapPoint], tier: MapDetailTier) -> Bool {
        // A label capsule is roughly 110 by 30 points. In the Mercator
        // projection longitude maps linearly to x, so degrees per point is a
        // fair horizontal measure; vertically it only over-estimates, which
        // errs toward fewer labels rather than a pile.
        let longitudeGap = tier.degreesPerPoint * 110
        let latitudeGap = tier.degreesPerPoint * 30
        return labelled.contains { other in
            abs(other.latitude - point.latitude) < latitudeGap
                && abs(MapGeometry.wrapLongitude(other.longitude - point.longitude)) < longitudeGap
        }
    }

    private static func intensity(for accumulator: Accumulator, maxBytes: Int64, maxCount: Int, now: Date) -> Double {
        let value = trafficIntensity(for: accumulator, maxBytes: maxBytes, maxCount: maxCount)
        // Something talking right now should not read as idle just because it
        // has moved few bytes so far.
        if isActive(accumulator, now: now) { return min(1, max(value, activeIntensity)) }
        return min(1, max(0, value))
    }

    private static func isActive(_ accumulator: Accumulator, now: Date) -> Bool {
        accumulator.lastSeen.timeIntervalSince(now) > -activeWindow
    }

    private static func trafficIntensity(for accumulator: Accumulator, maxBytes: Int64, maxCount: Int) -> Double {
        var value: Double
        if maxBytes > 0 {
            value = log1p(Double(accumulator.bytes)) / log1p(Double(maxBytes))
        } else if maxCount > 0 {
            value = Double(accumulator.connectionCount) / Double(maxCount)
        } else {
            value = 0
        }
        return value
    }

    private struct Accumulator {
        let key: String
        var bytes: Int64 = 0
        var connectionCount = 0
        var lastSeen = Date.distantPast
        var locations: Set<Int> = []
        private var apps: [String: Int64] = [:]
        private var representative: Connection?
        private var representativeBytes: Int64 = -1
        var representativePoint = MapPoint(latitude: 0, longitude: 0)
        /// The city every connection so far shares, nil when none is known.
        /// A cluster is only named after a city when all of it is in that city:
        /// a country-wide node at world zoom is not "Zurich" just because Zurich
        /// is its busiest address (#604).
        private var sharedCity: String?
        private var citiesDiffer = false
        /// The known countries in this node and the traffic to each, keyed by
        /// country code (or "name:" and the name when the code is missing). At grid zoom one
        /// cell can straddle a border, and Basel plus Mulhouse is not
        /// "Switzerland" just because Basel is busier (#749).
        private var countries: [String: (name: String, bytes: Int64)] = [:]

        init(key: String) { self.key = key }

        mutating func add(_ connection: Connection, latitude: Double, longitude: Double) {
            let traffic = connection.bytesIn &+ connection.bytesOut
            bytes &+= traffic
            let city = Self.named(connection.city)
            if connectionCount == 0 {
                sharedCity = city
            } else if city != sharedCity {
                citiesDiffer = true
            }
            if let country = Self.named(connection.country) {
                addCountry(country, code: Self.named(connection.countryCode)?.uppercased(), traffic: traffic)
            }
            connectionCount += 1
            lastSeen = max(lastSeen, connection.lastSeen)
            var hasher = Hasher()
            hasher.combine(Int((latitude * 1000).rounded()))
            hasher.combine(Int((longitude * 1000).rounded()))
            locations.insert(hasher.finalize())
            let app = connection.webContentAppName
                ?? (connection.processName.isEmpty ? String(localized: "Unknown app") : connection.processName)
            apps[app, default: 0] &+= traffic

            // The node sits on a real endpoint estimate, not on a moving
            // centroid, so adding a connection cannot shift a pin the user is
            // about to click. Ties break on the address for determinism.
            let isBetter: Bool
            if traffic != representativeBytes {
                isBetter = traffic > representativeBytes
            } else {
                isBetter = connection.remoteIP < (representative?.remoteIP ?? "\u{10FFFF}")
            }
            if isBetter {
                representative = connection
                representativeBytes = traffic
                representativePoint = MapPoint(latitude: latitude, longitude: longitude)
            }
        }

        /// Counts traffic to a country. A connection without a code joins the
        /// coded entry with the same name, and a coded one takes in an entry
        /// that only had the name, so one country seen with and without a code
        /// (older history next to new) is never counted as two.
        private mutating func addCountry(_ name: String, code: String?, traffic: Int64) {
            let nameKey = "name:" + name.lowercased()
            guard let code else {
                let coded = countries.first {
                    !$0.key.hasPrefix("name:") && $0.value.name.caseInsensitiveCompare(name) == .orderedSame
                }?.key
                countries[coded ?? nameKey, default: (name, 0)].bytes &+= traffic
                return
            }
            var total = traffic
            if let nameOnly = countries.removeValue(forKey: nameKey) { total &+= nameOnly.bytes }
            countries[code, default: (name, 0)].bytes &+= total
        }

        func node(intensity: Double, showsLabel: Bool) -> MapNode {
            MapNode(id: key,
                    point: representativePoint,
                    title: title,
                    detail: detail,
                    connectionCount: connectionCount,
                    locationCount: locations.count,
                    bytes: bytes,
                    intensity: intensity,
                    showsLabel: showsLabel,
                    appNames: apps.sorted { $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value }
                        .prefix(5).map(\.key),
                    appCount: apps.count)
        }

        private var title: String {
            guard let representative else { return String(localized: "Unknown", comment: "Map location whose place is not known") }
            if let countries = borderCrossing { return countries }
            if let city = commonCity { return city }
            if let country = Self.named(representative.country) { return country }
            if let city = Self.named(representative.city) { return city }
            if let host = Self.named(representative.remoteHost) { return host }
            if let address = Self.named(representative.remoteIP) { return address }
            return String(localized: "Unknown", comment: "Map location whose place is not known")
        }

        private var detail: String? {
            if locations.count > 1 { return String(localized: "\(locations.count) locations") }
            guard commonCity != nil, let representative else { return nil }
            return Self.named(representative.country)
        }

        /// A city name only stands for the node when it is one city in one
        /// country.
        private var commonCity: String? { citiesDiffer || countries.count > 1 ? nil : sharedCity }

        /// The title for a node whose connections are in more than one known
        /// country: both names, busiest first, or how many countries there are.
        /// Nil when the node is in at most one country.
        private var borderCrossing: String? {
            guard countries.count > 1 else { return nil }
            guard countries.count == 2 else {
                return String(localized: "\(countries.count) countries",
                              comment: "Map location whose connections are in several countries")
            }
            let names = countries.values
                .sorted { $0.bytes == $1.bytes ? $0.name < $1.name : $0.bytes > $1.bytes }
                .map(\.name)
            return String(localized: "\(names[0]) and \(names[1])",
                          comment: "The end of a list of names: profiles, as in Home, Work and Cafe, or the countries a map location spans, as in Switzerland and France")
        }

        /// A name worth showing: blank and whitespace-only values count as
        /// unknown, so a label is never empty.
        private static func named(_ value: String?) -> String? {
            guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
            return trimmed
        }
    }
}
