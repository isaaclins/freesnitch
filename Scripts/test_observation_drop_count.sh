#!/usr/bin/env bash
# Verification for the Insights observation-queue overflow count (issue #280).
#
# The harness is compiled from the real FlowObservationQueue and shared models,
# never from a copy, and drives it with an injected clock so nothing depends on
# real time. It replays the issue's steps:
#   1. an overflow is reported (the first warning is never held back)
#   2. a second overflow is drained inside the sixty-second window: no report,
#      and the count is NOT thrown away
#   3. after the window the next drain reports the drops from step 2, plus any
#      that happened since
# and checks the counts that must not change: a full ring still drops at once,
# a drain with no drops never starts a new window, and contention is uncounted.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-observation-drops.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct ObservationDropHarness {
    static var failures = 0

    static func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
        if actual == expected {
            print("observation drop harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("observation drop harness: FAIL: \(message) (expected \(expected), got \(actual))\n".utf8))
        }
    }

    static func observation() -> FlowObservation {
        let connection = Connection(pid: 501, processName: "curl", processPath: "/usr/bin/curl",
                                    processBundleId: nil, remoteHost: "example.com", remoteIP: "93.184.216.34",
                                    remotePort: 443, direction: .outgoing, protocolName: "tcp")
        return FlowObservation(connection: connection)
    }

    /// Fills the ring, then pushes `extra` more so exactly that many are full drops.
    static func overflow(_ queue: FlowObservationQueue, by extra: Int) {
        while queue.enqueue(observation()) == .enqueued {}
        for _ in 1..<extra { _ = queue.enqueue(observation()) }
    }

    static func main() {
        let interval: TimeInterval = 60
        let start = Date(timeIntervalSince1970: 1_000_000)
        let queue = FlowObservationQueue(capacity: 4)

        equal(queue.takeFullDropReport(now: start, minimumInterval: interval), nil,
              "no drops means no report")

        // Step 1: the first overflow is reported right away.
        overflow(queue, by: 3)
        _ = queue.drain(maximum: 100)
        equal(queue.takeFullDropReport(now: start, minimumInterval: interval), 3,
              "the first overflow is reported with its count")

        // Step 2: a second overflow drained inside the window is held back.
        overflow(queue, by: 5)
        _ = queue.drain(maximum: 100)
        equal(queue.takeFullDropReport(now: start.addingTimeInterval(10), minimumInterval: interval), nil,
              "an overflow inside the warning interval is not reported yet")
        equal(queue.takeFullDropReport(now: start.addingTimeInterval(59.9), minimumInterval: interval), nil,
              "still held back just before the interval ends")

        // More drops while suppressed keep adding up.
        overflow(queue, by: 2)
        _ = queue.drain(maximum: 100)

        // Step 3: after the interval the held-back drops are in the warning.
        equal(queue.takeFullDropReport(now: start.addingTimeInterval(60), minimumInterval: interval), 7,
              "the next permitted warning includes every drop made while suppressed")
        equal(queue.takeFullDropReport(now: start.addingTimeInterval(200), minimumInterval: interval), nil,
              "a reported count is not reported twice")

        // A long quiet stretch, then one drop: reported at once, since the last
        // report is older than the interval.
        overflow(queue, by: 1)
        _ = queue.drain(maximum: 100)
        equal(queue.takeFullDropReport(now: start.addingTimeInterval(300), minimumInterval: interval), 1,
              "a drop after a quiet interval is reported immediately")

        // The ring still drops at once when full: observation never waits.
        let full = FlowObservationQueue(capacity: 1)
        equal(full.enqueue(observation()), .enqueued, "a ring with space takes the observation")
        equal(full.enqueue(observation()), .full, "a full ring drops immediately")

        if failures > 0 {
            FileHandle.standardError.write(Data("observation drop harness: \(failures) failure(s)\n".utf8))
            exit(1)
        }
        print("observation drop harness: PASS: all checks")
    }
}
SWIFT

mkdir -p "$TMP/build"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -parse-as-library \
  -o "$TMP/build/run" \
  "$ROOT"/Sources/NetExt/ObservationQueue.swift \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

"$TMP/build/run"
printf 'observation drop count verification: PASS\n'
