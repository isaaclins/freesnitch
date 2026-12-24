#!/usr/bin/env bash
# Connection map "talking right now" fade verification (issue #571).
#
# A place whose newest connection was seen in the last 15 seconds is drawn at
# least at the active-now emphasis. The map only reclustered when its input
# changed, so once the connection list stopped changing a quiet place kept the
# bright arc forever. The pass now measures "right now" against the request's
# clock and reports when the earliest emphasis runs out; the view reclusters
# once at that moment. The harness is compiled from the shipping
# Sources/GUI/Views/MapClustering.swift, MapGeometry.swift and Sources/Shared,
# never from a copy.
#
# What is proven here, with an injected clock (no sleeps):
#   * the issue's steps: a small place seen a moment ago is emphasised, the
#     pass says when that ends, and a pass at that moment with the very same
#     connections draws it at its plain traffic weight
#   * a place already brighter than the emphasis asks for no extra pass
#   * nothing active means no scheduled pass, so an idle map stays idle
#   * the earliest of several fades is the one reported
#
# Static check: the view reclusters on the pass's reported fade time.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-map-fade.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

ENGINE="$ROOT/Sources/GUI/Views/MapClustering.swift"
GEOMETRY="$ROOT/Sources/GUI/Views/MapGeometry.swift"
VIEW="$ROOT/Sources/GUI/Views/ConnectionMap.swift"

fail() {
  printf 'connection map active fade verification: FAIL: %s\n' "$*" >&2
  exit 1
}

for file in "$ENGINE" "$GEOMETRY" "$VIEW"; do
  [[ -f "$file" ]] || fail "missing $file"
done

grep -q '\.task(id: model.result.nextIntensityChange)' "$VIEW" \
  || fail "ConnectionMap.swift no longer reclusters when the active-now emphasis runs out"
grep -q 'refresh(at: max(Date(), fade))' "$VIEW" \
  || fail "the fade pass can run before the fade and keep the arc bright again"
grep -q 'timeIntervalSinceNow' "$ENGINE" \
  && fail "MapClustering.swift reads the wall clock inside the pass again; use request.now"
printf 'connection map active fade verification: PASS: the view reclusters on the reported fade time and the pass uses its own clock\n'

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func check(_ condition: Bool, _ message: String) {
    if !condition {
        FileHandle.standardError.write("connection map active fade verification: FAIL: \(message)\n".data(using: .utf8)!)
        exit(1)
    }
}

let t0 = Date(timeIntervalSince1970: 1_800_000_000)
func connection(ip: String, city: String, latitude: Double, longitude: Double,
                bytes: Int64, lastSeen: Date) -> Connection {
    Connection(pid: 42, processName: "curl", processPath: "/usr/bin/curl",
               remoteIP: ip, status: .established, bytesIn: bytes, bytesOut: 0,
               country: "Somewhere", countryCode: "XX", city: city,
               latitude: latitude, longitude: longitude,
               firstSeen: lastSeen, lastSeen: lastSeen)
}
func request(at now: Date) -> MapClusterRequest {
    MapClusterRequest(tier: MapDetailTier(level: 6), home: MapPoint(latitude: 47.37, longitude: 8.54), now: now)
}
func node(_ map: MapClusterResult, _ title: String) -> MapNode {
    guard let node = map.nodes.first(where: { $0.title == title }) else {
        check(false, "no node titled \(title) in \(map.nodes.map(\.title))"); fatalError()
    }
    return node
}

// A busy place that has been quiet a while, and a small place seen at t0.
let busy = connection(ip: "8.8.8.8", city: "Mountain View", latitude: 37.39, longitude: -122.08,
                      bytes: 1_000_000, lastSeen: t0.addingTimeInterval(-600))
let small = connection(ip: "1.1.1.1", city: "Sydney", latitude: -33.87, longitude: 151.21,
                       bytes: 10, lastSeen: t0)
let input = [busy, small]

// Step 1: a moment after it was seen, Sydney is drawn at the active emphasis.
let fresh = MapClusterEngine.build(connections: input, request: request(at: t0.addingTimeInterval(1)))
check(node(fresh, "Sydney").intensity >= MapClusterEngine.activeIntensity,
      "a place seen a second ago should be drawn as active, got \(node(fresh, "Sydney").intensity)")
check(fresh.nextIntensityChange == t0.addingTimeInterval(MapClusterEngine.activeWindow),
      "the pass should say Sydney's emphasis ends at t0+15s, got \(String(describing: fresh.nextIntensityChange))")
print("connection map active fade verification: PASS: a place seen a second ago is active and the pass reports when that ends (t0+15s)")

// Steps 2-3: same connections, the reported moment arrives. The pass the view
// runs then draws Sydney at its traffic weight, not as active.
let faded = MapClusterEngine.build(connections: input, request: request(at: fresh.nextIntensityChange!))
let fadedSydney = node(faded, "Sydney").intensity
check(fadedSydney < MapClusterEngine.activeIntensity,
      "with unchanged connections Sydney is still drawn as active (\(fadedSydney)) after it went quiet")
check(faded.nextIntensityChange == nil, "nothing is active any more, yet a further pass is scheduled")
check(abs(node(faded, "Mountain View").intensity - node(fresh, "Mountain View").intensity) < 1e-9,
      "the busy place's weight should not move when only Sydney fades")
print("connection map active fade verification: PASS: with the same connections, the pass at that moment draws Sydney at \(String(format: "%.2f", fadedSydney)) instead of the active \(MapClusterEngine.activeIntensity), and schedules nothing more")

// One second before, it is still active: the fade is not early either.
let justBefore = MapClusterEngine.build(connections: input, request: request(at: t0.addingTimeInterval(14)))
check(node(justBefore, "Sydney").intensity >= MapClusterEngine.activeIntensity, "Sydney faded before 15 s")
print("connection map active fade verification: PASS: at 14 s the place is still active")

// A busy place that is active is already brighter than the emphasis: no pass.
let busyNow = connection(ip: "8.8.8.8", city: "Mountain View", latitude: 37.39, longitude: -122.08,
                         bytes: 1_000_000, lastSeen: t0)
let onlyBusy = MapClusterEngine.build(connections: [busyNow], request: request(at: t0.addingTimeInterval(1)))
check(onlyBusy.nextIntensityChange == nil,
      "a place already drawn brighter than the emphasis schedules a pass for nothing")
print("connection map active fade verification: PASS: a place already brighter than the emphasis schedules no extra pass")

// Two small places seen at different times: the earliest fade is reported.
let older = connection(ip: "9.9.9.9", city: "Zurich", latitude: 47.37, longitude: 8.54 + 20,
                       bytes: 10, lastSeen: t0.addingTimeInterval(-5))
let both = MapClusterEngine.build(connections: [busy, small, older], request: request(at: t0.addingTimeInterval(1)))
check(both.nextIntensityChange == t0.addingTimeInterval(10),
      "the earliest fade (t0+10s) should be reported, got \(String(describing: both.nextIntensityChange))")
print("connection map active fade verification: PASS: with two quietening places the earliest fade is the one scheduled")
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
  -o "$TMP/map_fade_harness"

"$TMP/map_fade_harness"
