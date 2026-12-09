#!/usr/bin/env bash
# Insights byte counts (#467), compiled from the real helper and shared
# sources. Replays what happens on a Mac: the extension records a flow when it
# lets it through, before any data has moved (0 bytes), and macOS then reports
# the flow's running totals every few seconds and once at close. Asserts that
# the app, the destination and the long-range rollups end up with the flow's
# real bytes, that repeated or out-of-order reports never count twice, that a
# report for a flow with no record changes nothing, and that the extension's
# tally, its drain (no retry loop while the app is away) and the batch the counts
# travel in stay bounded and backward compatible. A flow ID that arrives twice
# counts once in every range, the rollups too (#793).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-flow-bytes.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import SQLite3

@main
struct FlowBytesHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("flow bytes harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("flow bytes harness: FAIL: \(message)\n".utf8))
        }
    }

    static func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
        check(actual == expected, "\(message) (expected \(expected), got \(actual))")
    }

    /// A flow as the extension records it at verdict time: no bytes yet.
    static func flow(id: UUID = UUID(), app: String, bundle: String, host: String, ip: String, port: Int = 443,
                     at date: Date, decision: FlowDecision = .allowed) -> FlowObservation {
        let connection = Connection(id: id, pid: 501, processName: app, processPath: "/Applications/\(app).app",
                                    processBundleId: bundle, remoteHost: host, remoteIP: ip, remotePort: port,
                                    direction: .outgoing, protocolName: "tcp")
        return FlowObservation(connection: connection, observedAt: date, decision: decision)
    }

    static func rollupBytes(_ path: String, app: String, destination: String) -> (Int64, Int64)? {
        var db: OpaquePointer?
        guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_close(db) }
        var statement: OpaquePointer?
        let sql = "SELECT SUM(bytes_in),SUM(bytes_out) FROM daily_rollups WHERE app_identity=? AND destination_key=?;"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(statement) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        sqlite3_bind_text(statement, 1, app, -1, transient)
        sqlite3_bind_text(statement, 2, destination, -1, transient)
        guard sqlite3_step(statement) == SQLITE_ROW, sqlite3_column_type(statement, 0) != SQLITE_NULL else { return nil }
        return (sqlite3_column_int64(statement, 0), sqlite3_column_int64(statement, 1))
    }

    static func main() {
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("freesnitch-flow-bytes-\(UUID().uuidString)")
        let support = root.appendingPathComponent("Application Support")
        try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(at: root) }
        let path = support.appendingPathComponent("Insights/insights.sqlite").path
        let store = try! InsightsStore(path: path, expectedUID: getuid())
        let now = Date()
        let day: TimeInterval = 24 * 60 * 60

        // MARK: the issue's case: a minute of streaming audio
        let stream = UUID()
        let streamHost = "radio.example.com"
        let streamIP = "203.0.113.40"
        let lookup = UUID()
        try! store.record([
            flow(id: stream, app: "Radioplayer", bundle: "com.example.radioplayer", host: streamHost, ip: streamIP,
                 at: now.addingTimeInterval(-60)),
            flow(id: lookup, app: "Radioplayer", bundle: "com.example.radioplayer", host: "", ip: "192.0.2.53",
                 port: 53, at: now.addingTimeInterval(-61), decision: .unfiltered)
        ])
        let before = try! store.report(for: InsightsQuery(kind: .apps, since: now.addingTimeInterval(-day), limit: 50))
        equal(before.apps.first?.bytesIn, 0, "a flow recorded at verdict time has moved nothing yet")

        // About 128 kbit/s for a minute, reported as running totals every 5 s,
        // then once more at close.
        let perReport: Int64 = 80_000
        for tick in 1...12 {
            try! store.recordByteCounts([FlowByteCount(flowID: stream, bytesIn: perReport * Int64(tick),
                                                       bytesOut: 300 * Int64(tick))])
        }
        try! store.recordByteCounts([FlowByteCount(flowID: stream, bytesIn: 960_512, bytesOut: 3_700)])
        // A report that arrives twice, and one that arrives late with an older
        // total, must not count again or take anything away.
        try! store.recordByteCounts([FlowByteCount(flowID: stream, bytesIn: 960_512, bytesOut: 3_700)])
        try! store.recordByteCounts([FlowByteCount(flowID: stream, bytesIn: 400_000, bytesOut: 1_000)])

        let apps = try! store.report(for: InsightsQuery(kind: .apps, since: now.addingTimeInterval(-day), limit: 50))
        let radio = apps.apps.first { $0.appIdentity == "com.example.radioplayer" }
        equal(radio?.bytesIn, 960_512, "the app shows the bytes the stream received")
        equal(radio?.bytesOut, 3_700, "the app shows the bytes the stream sent")

        let destinations = try! store.report(for: InsightsQuery(kind: .destinations,
                                                                appIdentity: "com.example.radioplayer",
                                                                since: now.addingTimeInterval(-day), limit: 50))
        let streamRow = destinations.destinations.first { $0.destinationKey == streamHost }
        equal(streamRow?.bytesIn, 960_512, "the destination shows the stream's bytes")
        equal(streamRow?.connectionCount, 1, "byte reports never add connections")

        let rollup = rollupBytes(path, app: "com.example.radioplayer", destination: streamHost)
        check(rollup?.0 == 960_512 && rollup?.1 == 3_700,
              "the daily rollup carries the same bytes (got \(String(describing: rollup)))")
        let longRange = try! store.report(for: InsightsQuery(kind: .apps, since: now.addingTimeInterval(-30 * day),
                                                             limit: 50))
        equal(longRange.source, .dailyRollups, "a range past 14 days is answered from the rollups")
        equal(longRange.apps.first { $0.appIdentity == "com.example.radioplayer" }?.bytesIn, 960_512,
              "the rollups show the stream's bytes too")

        // MARK: lookups stay out of the rollups
        try! store.recordByteCounts([FlowByteCount(flowID: lookup, bytesIn: 120, bytesOut: 40)])
        check(rollupBytes(path, app: "com.example.radioplayer", destination: "192.0.2.53") == nil,
              "a DNS lookup's bytes do not create a rollup row")

        // MARK: counts with nothing to land on
        try! store.recordByteCounts([FlowByteCount(flowID: UUID(), bytesIn: 9_999, bytesOut: 9_999)])
        let unchanged = try! store.report(for: InsightsQuery(kind: .apps, since: now.addingTimeInterval(-day), limit: 50))
        equal(unchanged.apps.count, 1, "a count for a flow with no record adds no app")
        equal(unchanged.apps.first?.bytesIn, 960_512 + 120, "and changes no bytes")

        // MARK: recording off
        let quiet = UUID()
        try! store.record([flow(id: quiet, app: "Mail", bundle: "com.apple.mail", host: "imap.example.com",
                                ip: "203.0.113.9", at: now.addingTimeInterval(-10))])
        try! store.setRecordingEnabled(false)
        try! store.recordByteCounts([FlowByteCount(flowID: quiet, bytesIn: 5_000, bytesOut: 5_000)])
        try! store.setRecordingEnabled(true)
        let mail = try! store.report(for: InsightsQuery(kind: .apps, since: now.addingTimeInterval(-day), limit: 50))
            .apps.first { $0.appIdentity == "com.apple.mail" }
        equal(mail?.bytesIn, 0, "with recording off, byte counts are not stored")

        // MARK: a flow sent twice (#793)
        // The same flow ID arrives again, in a later batch and twice in one
        // batch. The raw table keeps one row, so every range must count it once.
        let twice = UUID()
        let again = flow(id: twice, app: "Notes", bundle: "com.apple.notes", host: "notes.example.com",
                         ip: "203.0.113.77", at: now.addingTimeInterval(-30))
        try! store.record([again])
        try! store.record([again])
        try! store.record([again, again])
        for (label, range) in [("24 hours", day), ("7 days", 7 * day), ("30 days", 30 * day), ("a year", 365 * day)] {
            let report = try! store.report(for: InsightsQuery(kind: .destinations, appIdentity: "com.apple.notes",
                                                              since: now.addingTimeInterval(-range), limit: 50))
            equal(report.destinations.first { $0.destinationKey == "notes.example.com" }?.connectionCount, 1,
                  "a flow sent twice counts once over \(label)")
        }

        // MARK: the extension's tally
        let tally = FlowByteTally(capacity: 2)
        let a = UUID(), b = UUID(), c = UUID()
        check(tally.record(FlowByteCount(flowID: a, bytesIn: 10, bytesOut: 1)), "the tally keeps a flow's count")
        check(tally.record(FlowByteCount(flowID: a, bytesIn: 5, bytesOut: 7)), "and a later report of it")
        check(!tally.record(FlowByteCount(flowID: b, bytesIn: 0, bytesOut: 0)), "a report of nothing moved is skipped")
        check(tally.record(FlowByteCount(flowID: b, bytesIn: 3, bytesOut: 0)), "a second flow fits")
        check(!tally.record(FlowByteCount(flowID: c, bytesIn: 3, bytesOut: 0)), "a full tally takes no new flow")
        check(!tally.record(FlowByteCount(flowID: c, bytesIn: -1, bytesOut: 3)), "a negative count is refused")
        let first = tally.drain(maximum: 1)
        check(first == [FlowByteCount(flowID: a, bytesIn: 10, bytesOut: 7)],
              "the tally keeps the larger total per direction and drains oldest first")
        tally.restore(first)
        check(tally.record(FlowByteCount(flowID: a, bytesIn: 12, bytesOut: 7)), "a restored flow still takes reports")
        let rest = tally.drain(maximum: 10)
        check(Set(rest) == Set([FlowByteCount(flowID: a, bytesIn: 12, bytesOut: 7),
                                FlowByteCount(flowID: b, bytesIn: 3, bytesOut: 0)]) && tally.isEmpty,
              "drain empties the tally")

        // MARK: the batch
        let counts = (0..<InsightsLimits.maxBatchCount).map {
            FlowByteCount(flowID: UUID(), bytesIn: FlowByteCount.maxBytes, bytesOut: Int64($0 + 1))
        }
        let full = try! FreeSnitchWireCodec.encode(FlowObservationBatch(observations: [], byteCounts: counts))
        check(full.count < InsightsLimits.maxBatchBytes / 4,
              "a full batch of byte counts stays far under the batch size limit (\(full.count) bytes)")
        let decoded = try! FreeSnitchWireCodec.decode(FlowObservationBatch.self, from: full)
        equal(decoded.validByteCounts().count, InsightsLimits.maxBatchCount, "byte counts survive the wire")

        let dup = UUID()
        let mixed = FlowObservationBatch(observations: [], byteCounts: [
            FlowByteCount(flowID: dup, bytesIn: 4, bytesOut: 9),
            FlowByteCount(flowID: dup, bytesIn: 8, bytesOut: 2),
            FlowByteCount(flowID: UUID(), bytesIn: FlowByteCount.maxBytes + 1, bytesOut: 0)
        ])
        equal(mixed.validByteCounts(), [FlowByteCount(flowID: dup, bytesIn: 8, bytesOut: 9)],
              "invalid counts are dropped and a flow's counts merge")

        let old = try! FreeSnitchWireCodec.encode(FlowObservationBatch(observations: [
            flow(app: "Old", bundle: "com.example.old", host: "old.example.com", ip: "203.0.113.1", at: now)
        ]))
        check(!String(decoding: old, as: UTF8.self).contains("byteCounts"),
              "a batch without counts is sent exactly as before")
        check((try? FreeSnitchWireCodec.decode(FlowObservationBatch.self, from: old))?.byteCounts == nil,
              "a batch from an older extension still decodes")

        // An alert nobody answered is relabelled on the way through the app;
        // the byte counts in that batch must survive it.
        let unanswered = flow(app: "Radioplayer", bundle: "com.example.radioplayer", host: streamHost, ip: streamIP,
                              at: now)
        var ledger = UnansweredAlertLedger()
        ledger.note(unanswered.id)
        let relabelled = ledger.relabel(FlowObservationBatch(observations: [unanswered],
                                                             byteCounts: [FlowByteCount(flowID: stream, bytesIn: 1,
                                                                                        bytesOut: 1)]))
        equal(relabelled?.byteCounts?.count, 1, "relabelling an unanswered alert keeps the batch's byte counts")

        // MARK: the extension's drain (the code the extension runs)
        // The app is away: every send fails at once. The counts must be put
        // back and the drain must not ask to run again by itself, or it spins.
        do {
            let queue = FlowObservationQueue(capacity: 8)
            let byteTally = FlowByteTally()
            var sends = 0
            let away = ObservationBatchDrain(observations: queue, hits: RuleHitTally(), bytes: byteTally,
                                             send: { _ in sends += 1; return false })
            byteTally.record(FlowByteCount(flowID: stream, bytesIn: 1_000, bytesOut: 10))
            equal(away.run(isStopped: { false }), .sendFailed, "a failed send ends the drain")
            equal(sends, 1, "the drain tries once, not in a loop")
            check(!byteTally.isEmpty, "the counts of a failed send are kept")
            check(!away.needsAnotherDrain(after: .sendFailed), "kept counts alone never reschedule the drain")
        }
        // The app is there: observations go first, the counts that add to
        // them only once every queued observation is in a batch.
        do {
            let queue = FlowObservationQueue(capacity: 8)
            let byteTally = FlowByteTally()
            var batches: [FlowObservationBatch] = []
            let drain = ObservationBatchDrain(observations: queue, hits: RuleHitTally(), bytes: byteTally,
                                              send: { data in
                                                  batches.append(try! FreeSnitchWireCodec.decode(FlowObservationBatch.self,
                                                                                                 from: data))
                                                  return true
                                              }, maxCount: 2)
            let flows = (0..<3).map { _ in flow(app: "Radioplayer", bundle: "com.example.radioplayer",
                                                host: streamHost, ip: streamIP, at: now) }
            for observation in flows { _ = queue.enqueue(observation) }
            byteTally.record(FlowByteCount(flowID: flows[2].id, bytesIn: 500, bytesOut: 5))
            equal(drain.run(isStopped: { false }), .idle, "a drain with the app there sends everything")
            equal(batches.map { $0.observations.count }, [2, 1], "observations go in batches of the limit")
            check(batches.first?.byteCounts == nil, "no counts go while observations are still queued")
            equal(batches.last?.byteCounts?.first?.flowID, flows[2].id,
                  "counts go in the batch that empties the queue, after their flow's record")
            check(byteTally.isEmpty && !drain.needsAnotherDrain(after: .idle), "nothing is left over")
            // A flow closes just as the drain finishes: its signal finds the
            // drain still scheduled, so the drain must go again for it.
            byteTally.record(FlowByteCount(flowID: flows[0].id, bytesIn: 70, bytesOut: 7))
            check(drain.needsAnotherDrain(after: .idle), "a count that arrives as the drain finishes is sent right away")
            equal(drain.run(isStopped: { true }), .stopped, "a stopped provider sends nothing")
        }

        if failures > 0 {
            FileHandle.standardError.write(Data("flow bytes harness: \(failures) failure(s)\n".utf8))
            exit(1)
        }
        print("flow bytes harness: PASS: all checks")
    }
}
SWIFT

mkdir -p "$TMP/build"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -parse-as-library \
  -o "$TMP/build/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT"/Sources/NetExt/ObservationQueue.swift \
  "$TMP/verify.swift"

"$TMP/build/run"
printf 'insights flow bytes verification: PASS\n'
