#!/usr/bin/env bash
# Connection map node labels (issue #604).
#
# Every place on the map is drawn with a title and an optional detail line.
# Nothing tested which name the map picks, so this harness builds connections
# with and without a city, clusters them with the shipping
# Sources/GUI/Views/MapClustering.swift, MapGeometry.swift and Sources/Shared
# (never a copy), and checks what the map shows:
#   * a city name when every connection in the node shares that city, with
#     the country (or the number of locations) underneath
#   * the country when the node's connections are in different cities, or
#     when the city is unknown or blank
#   * the host, then the address, when not even the country is known
#   * never an empty title or an empty detail line
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-map-labels.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

ENGINE="$ROOT/Sources/GUI/Views/MapClustering.swift"
GEOMETRY="$ROOT/Sources/GUI/Views/MapGeometry.swift"

for file in "$ENGINE" "$GEOMETRY"; do
  [[ -f "$file" ]] || { printf 'connection map labels verification: FAIL: missing %s\n' "$file" >&2; exit 1; }
done

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func check(_ condition: Bool, _ message: String) {
    if !condition {
        FileHandle.standardError.write("connection map labels verification: FAIL: \(message)\n".data(using: .utf8)!)
        exit(1)
    }
}
func pass(_ message: String) { print("connection map labels verification: PASS: \(message)") }

let now = Date(timeIntervalSince1970: 1_800_000_000)
func connection(ip: String, host: String = "", country: String?, code: String?, city: String?,
                latitude: Double, longitude: Double, bytes: Int64 = 100) -> Connection {
    Connection(pid: 42, processName: "curl", processPath: "/usr/bin/curl",
               remoteHost: host, remoteIP: ip, status: .established, bytesIn: bytes, bytesOut: 0,
               country: country, countryCode: code, city: city,
               latitude: latitude, longitude: longitude, firstSeen: now, lastSeen: now)
}

var shown: [MapNode] = []
/// Clusters `connections` at `level` and returns the single node they form.
func only(_ connections: [Connection], level: Int, _ what: String) -> MapNode {
    let map = MapClusterEngine.build(connections: connections, request: MapClusterRequest(
        tier: MapDetailTier(level: level), home: MapPoint(latitude: 47.37, longitude: 8.54), now: now))
    check(map.nodes.count == 1, "\(what): expected one node, got \(map.nodes.map(\.title))")
    shown.append(map.nodes[0])
    return map.nodes[0]
}
func expect(_ node: MapNode, title: String, detail: String?, _ what: String) {
    check(node.title == title, "\(what): title should be \"\(title)\", got \"\(node.title)\"")
    check(node.detail == detail, "\(what): detail should be \(detail.map { "\"\($0)\"" } ?? "none"), got \(node.detail.map { "\"\($0)\"" } ?? "none")")
    pass("\(what): \"\(node.title)\"\(node.detail.map { " / \"\($0)\"" } ?? "")")
}

let zurich = connection(ip: "1.1.1.1", country: "Switzerland", code: "CH", city: "Zurich",
                        latitude: 47.3769, longitude: 8.5417, bytes: 5_000)
let zurichOther = connection(ip: "1.1.1.2", country: "Switzerland", code: "CH", city: "Zurich",
                             latitude: 47.3900, longitude: 8.5100)
let geneva = connection(ip: "2.2.2.2", country: "Switzerland", code: "CH", city: "Geneva",
                        latitude: 46.2044, longitude: 6.1432)
let switzerlandOnly = connection(ip: "3.3.3.3", country: "Switzerland", code: "CH", city: nil,
                                 latitude: 46.8182, longitude: 8.2275)

// One city, one place: the city, with its country underneath.
expect(only([zurich], level: 8, "one connection in Zurich"),
       title: "Zurich", detail: "Switzerland", "one connection with a city")

// One city, two addresses in it: still the city, and how many places it folds.
expect(only([zurich, zurichOther], level: 6, "two Zurich connections"),
       title: "Zurich", detail: "2 locations", "two connections sharing a city")

// Zoomed out, the whole country is one node: its busiest city must not name it.
expect(only([zurich, geneva], level: 1, "Zurich and Geneva at world zoom"),
       title: "Switzerland", detail: "2 locations", "connections in different cities")

// A connection known only to the country makes the cities disagree too.
expect(only([zurich, switzerlandOnly], level: 1, "Zurich and a country-only connection"),
       title: "Switzerland", detail: "2 locations", "a city and a country-only connection")

// No city at all: the country, and no detail line repeating it.
expect(only([switzerlandOnly], level: 8, "a country-only connection"),
       title: "Switzerland", detail: nil, "a connection without a city")

// A blank city is no city.
for blank in ["", "   "] {
    let blankCity = connection(ip: "4.4.4.4", country: "Switzerland", code: "CH", city: blank,
                               latitude: 47.0, longitude: 8.0)
    expect(only([blankCity], level: 8, "a connection with city \"\(blank)\""),
           title: "Switzerland", detail: nil, "a connection whose city is \"\(blank)\"")
}

// Nothing geographic but a name or an address: those, never an empty label.
expect(only([connection(ip: "5.5.5.5", host: "example.org", country: nil, code: nil, city: nil,
                        latitude: 10, longitude: 10)], level: 8, "host only"),
       title: "example.org", detail: nil, "no city or country, but a host name")
expect(only([connection(ip: "5.5.5.6", country: " ", code: nil, city: nil,
                        latitude: 10, longitude: 10)], level: 8, "address only"),
       title: "5.5.5.6", detail: nil, "no city, country or host, only an address")
expect(only([connection(ip: "", country: nil, code: nil, city: nil,
                        latitude: 10, longitude: 10)], level: 8, "nothing known"),
       title: "Unknown", detail: nil, "nothing known about the place")

// Every label the map drew in this run has text in it.
for node in shown {
    check(!node.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "a node has an empty title: \(node)")
    if let detail = node.detail {
        check(!detail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "\(node.title) has an empty detail line")
    }
}
pass("none of the \(shown.count) nodes has an empty title or detail line")
SWIFT

swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  "$ROOT"/Sources/Shared/*.swift \
  "$ENGINE" \
  "$GEOMETRY" \
  "$TMP/main.swift" \
  -lsqlite3 \
  -o "$TMP/map_labels_harness"

"$TMP/map_labels_harness"
