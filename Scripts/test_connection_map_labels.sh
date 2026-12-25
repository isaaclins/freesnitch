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
#   * both countries, or how many, when the node crosses a border (#749)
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

// A grid cell that straddles a border (#749): Basel and Mulhouse share a
// cell at mid zoom. The busier Swiss side must not name the whole node.
let basel = connection(ip: "6.6.6.1", country: "Switzerland", code: "CH", city: "Basel",
                       latitude: 47.5596, longitude: 7.5886, bytes: 9_000)
let mulhouse = connection(ip: "6.6.6.2", country: "France", code: "FR", city: "Mulhouse",
                          latitude: 47.7508, longitude: 7.3359)
expect(only([basel, mulhouse], level: 4, "Basel and Mulhouse in one grid cell"),
       title: "Switzerland and France", detail: "2 locations", "a node in two countries, busiest first")
expect(only([mulhouse, basel], level: 4, "Mulhouse and Basel, other order"),
       title: "Switzerland and France", detail: "2 locations", "the order of arrival doesn't change the name")

// Even when both sides report the same city name, two countries aren't one city.
let saintLouisFR = connection(ip: "6.6.6.3", country: "France", code: "FR", city: "Saint-Louis",
                              latitude: 47.5900, longitude: 7.5600)
let saintLouisCH = connection(ip: "6.6.6.4", country: "Switzerland", code: "CH", city: "Saint-Louis",
                              latitude: 47.5600, longitude: 7.5800, bytes: 50)
expect(only([saintLouisFR, saintLouisCH], level: 4, "one city name in two countries"),
       title: "France and Switzerland", detail: "2 locations", "a shared city name across a border")

// Three countries in one cell: how many, not a pick of one.
let weil = connection(ip: "6.6.6.5", country: "Germany", code: "DE", city: "Weil am Rhein",
                      latitude: 47.5947, longitude: 7.6108)
expect(only([basel, mulhouse, weil], level: 4, "the tri-border cell"),
       title: "3 countries", detail: "3 locations", "a node in three countries")

// One country written two ways with the same code is still one country, and
// a connection without a country doesn't make a second one.
let baselAgain = connection(ip: "6.6.6.6", country: "Schweiz", code: "ch", city: "Basel",
                            latitude: 47.5500, longitude: 7.5900)
let nowhere = connection(ip: "6.6.6.7", country: nil, code: nil, city: nil,
                         latitude: 47.5700, longitude: 7.6000)
expect(only([basel, baselAgain, nowhere], level: 4, "one country, a variant name and an unknown"),
       title: "Switzerland", detail: "3 locations", "one country code is one country")

// Older history may carry a country without its code. Seen next to the same
// country with a code, in either order, it is still one country.
let baselNoCode = connection(ip: "6.6.6.8", country: "Switzerland", code: nil, city: "Basel",
                             latitude: 47.5450, longitude: 7.5950)
expect(only([baselNoCode, basel], level: 4, "a country first without, then with its code"),
       title: "Basel", detail: "2 locations", "a country without a code joins the coded one")
expect(only([basel, baselNoCode], level: 4, "a country first with, then without its code"),
       title: "Basel", detail: "2 locations", "a country without a code joins the coded one, other order")
expect(only([baselNoCode, mulhouse], level: 4, "a code-less country next to another country"),
       title: "France and Switzerland", detail: "2 locations", "a country without a code still counts as its own")

// At world zoom the node is a country by code, so its name stays.
expect(only([zurich, geneva], level: 1, "Zurich and Geneva grouped by country"),
       title: "Switzerland", detail: "2 locations", "a country node is still named after its country")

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
  "$ROOT/Sources/GUI/Views/MonitorTree.swift" \
  "$GEOMETRY" \
  "$TMP/main.swift" \
  -lsqlite3 \
  -o "$TMP/map_labels_harness"

"$TMP/map_labels_harness"
