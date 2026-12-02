#!/usr/bin/env bash
# Checks that the traffic monitor says when nettop or lsof is not running
# (issue #254).
#
# NetMonitor.start set isRunning whatever happened to its two data sources: a
# nettop that could not start was only logged, a nettop that exited later was
# not noticed at all, and an lsof that could not start returned without a log
# line. Status kept saying running while per-app usage or the connection list
# stayed empty. Compiled from the real NetMonitor, pointed at a tool that is
# missing, one that exits at once, and one that keeps running.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-monitor-sources.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# Stands in for a nettop that starts and keeps running. lsof's stand-in is
# /usr/bin/true: a poll reads lsof to its end, so it has to exit.
printf '#!/bin/sh\nexec sleep 30\n' > "$TMP/stays-up"
chmod +x "$TMP/stays-up"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("monitor sources harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    /// Waits for the monitor's own timers and handlers, up to `seconds`.
    static func waitFor(_ seconds: Double, _ done: () -> Bool) -> Bool {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            if done() { return true }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return done()
    }

    static func main() {
        let dir = CommandLine.arguments[1]
        let up = dir + "/stays-up"
        let lsofOK = "/usr/bin/true"
        let missing = dir + "/no-such-tool"
        // Waits for an lsof poll to finish, so a "nothing reported" check
        // can't pass just because the poll hadn't run yet.
        func polled(_ m: NetMonitor, after count: Int) -> Bool {
            waitFor(10) { m.lsofPollCount > count }
        }

        // nettop missing: the start reply and the status both name it.
        let a = NetMonitor(nettopPath: missing, lsofPath: lsofOK)
        let started = a.start()
        check("a nettop that can't start is in the start reply",
              started.map(\.source) == ["nettop"] && started.first?.reason.hasPrefix("could not start") == true)
        check("and in the status", a.sourceFailures.map(\.source) == ["nettop"])
        check("lsof polls", polled(a, after: 0))
        check("a working lsof is not reported", a.sourceFailures.map(\.source) == ["nettop"])
        a.stop()
        check("stopping clears the failures", a.sourceFailures.isEmpty)

        // lsof missing: used to return without a word, and only showed up a
        // poll later.
        let b = NetMonitor(nettopPath: up, lsofPath: missing)
        let bStarted = b.start()
        check("a missing lsof is in the start reply",
              bStarted.map(\.source) == ["lsof"] && bStarted.first?.reason.hasPrefix("could not start") == true)
        check("lsof's failed poll runs", polled(b, after: 0))
        check("and it is still reported after its poll", b.sourceFailures.map(\.source) == ["lsof"])
        b.stop()

        // nettop exits after starting: used to leave the status untouched.
        let c = NetMonitor(nettopPath: "/usr/bin/false", lsofPath: lsofOK)
        check("a nettop that starts is not reported at once", c.start().isEmpty)
        check("a nettop that exits is reported",
              waitFor(10) { c.sourceFailures.first?.reason == "exited with status 1" })
        // Restart Monitor: the failure stays until the source runs again, so
        // the card doesn't vanish and come back while it is still down.
        _ = c.start()
        check("a restart keeps a source that is still failing",
              waitFor(10) { c.sourceFailures.first?.reason == "exited with status 1" })
        c.stop()

        // Both up, then stopped: the stop's own termination is not a failure.
        let d = NetMonitor(nettopPath: up, lsofPath: lsofOK)
        check("both sources running reports nothing", d.start().isEmpty)
        check("lsof polls", polled(d, after: 0))
        check("still nothing after lsof's poll", d.sourceFailures.isEmpty)
        // Restarting replaces the old nettop without reporting its exit. The
        // old one's exit arrives on the monitor queue before the next poll.
        _ = d.start()
        let polls = d.lsofPollCount
        check("lsof polls after a restart", polled(d, after: polls))
        check("a nettop replaced by a restart is not reported", d.sourceFailures.isEmpty)
        d.stop()

        // The status carries it and says what is missing.
        let down = [MonitorSourceFailure(source: "nettop", reason: "exited with status 1")]
        func status(running: Bool, _ failed: [MonitorSourceFailure]?) -> HelperStatus {
            HelperStatus(version: "1", running: running, pfctlActive: false, dnsProxyActive: false,
                         dnsProxyPort: 53, activeRules: 0, blockedToday: 0, monitorSourceFailures: failed)
        }
        check("a healthy monitor reads running", status(running: true, []).monitorSummary == "running")
        check("an older helper with no list reads running", status(running: true, nil).monitorSummary == "running")
        check("a stopped monitor reads stopped", status(running: false, down).monitorSummary == "stopped")
        check("a missing source says which and what is missing",
              status(running: true, down).monitorSummary
                == "running, but nettop exited with status 1, so per-app usage and byte counts are missing")
        if let data = try? JSONEncoder().encode(status(running: true, down)),
           let decoded = try? JSONDecoder().decode(HelperStatus.self, from: data) {
            check("the failures survive the status payload", decoded.monitorSourceFailures == down)
            var old = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            old.removeValue(forKey: "monitorSourceFailures")
            let legacy = try? JSONDecoder().decode(HelperStatus.self,
                                                   from: JSONSerialization.data(withJSONObject: old))
            check("a status from an older helper still decodes", legacy != nil && legacy?.monitorSourceFailures == nil)
        } else {
            check("the status encodes and decodes", false)
        }

        if failures > 0 { print("monitor sources harness: \(failures) failed"); exit(1) }
        print("monitor sources harness: all passed")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT/Sources/Helper/NetMonitor.swift" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift"
"$TMP/run" "$TMP"
