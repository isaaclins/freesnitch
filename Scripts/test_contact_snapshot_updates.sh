#!/usr/bin/env bash
# The known-destination list after a batch is updated from that batch, not read
# from the whole history again (#622), and is still exactly what a full read
# gives.
#
# Alert mode skips the question for a destination on that list, so a contact
# the history does not show must never be on it. This runs the shipping
# InsightsStore through thousands of seeded random steps (batches with every
# decision, lookups on port 53, repeated flow IDs, new and competing signing
# teams, bursts, prunes, trims at the size ceiling, purges, purges and records
# that fail, recording switched off, clock changes, helper restarts) and
# compares the updated list with a full read after them. It also checks that
# plain batches never cause a full read.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-contact-updates.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf 'contact updates: FAIL: %s\n' "$*" >&2
  exit 1
}

SERVICE="$ROOT/Sources/Helper/HelperService.swift"
refresh_body="$(awk '/private func refreshInsightsContactSnapshot\(\)/{on=1} on{print} on&&/^    }$/{exit}' "$SERVICE")"
grep -q 'insights.updatedContactSnapshot()' <<<"$refresh_body" || fail "the helper reads the whole history after every batch"
if grep -q 'insights.contactSnapshot()' "$SERVICE"; then
  fail "the helper still reads the whole history somewhere"
fi
printf 'contact updates: PASS: the helper updates the list from the batch\n'

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

@main
struct ContactUpdatesHarness {
    static let day: TimeInterval = 24 * 60 * 60
    static var failures = 0
    /// How often each case really came up, so a run that never reached one
    /// fails instead of passing.
    static var seen: [String: Int] = [:]

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("contact updates harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("contact updates harness: FAIL: \(message)\n".utf8))
        }
    }

    static func flow(app: String, bundle: String?, team: String?, host: String, ip: String, port: Int,
                     decision: FlowDecision?, at date: Date) -> FlowObservation {
        let connection = Connection(pid: 501, processName: app, processPath: "/Applications/\(app)",
                                    processBundleId: bundle, processTeamId: team, remoteHost: host, remoteIP: ip,
                                    remotePort: port, direction: .outgoing)
        return FlowObservation(connection: connection, observedAt: date, decision: decision)
    }

    /// What a list says, or the error it gave.
    static func describe(_ read: () throws -> InsightsContactSnapshot) -> String {
        do {
            let list = try read()
            if list.truncated { seen["truncated list", default: 0] += 1 }
            let contacts = list.contacts.map { "\($0.appIdentity) > \($0.destination)" }
            let teams = list.appTeams.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
            return "at \(list.preparedAt.timeIntervalSince1970) truncated \(list.truncated)\n"
                + (contacts + teams).joined(separator: "\n")
        } catch {
            seen["list error", default: 0] += 1
            return "error \(error.localizedDescription)"
        }
    }

    static func open(_ path: String, bytes: Int64, contacts: Int) throws -> InsightsStore {
        try InsightsStore(path: path, expectedUID: getuid(), maxDatabaseBytes: bytes, maxContactCount: contacts)
    }

    static func run(seed: UInt64, support: URL, bytes: Int64, contacts: Int, steps: Int) throws {
        var random = SeededGenerator(state: seed)
        func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &random) < percent }
        func pick(_ range: Range<Int>) -> Int { Int.random(in: range, using: &random) }
        let path = support.appendingPathComponent("Insights-\(seed)/insights.sqlite").path
        var store = try open(path, bytes: bytes, contacts: contacts)
        var purged = false
        var sent: [FlowObservation] = []
        // The store checks a flow's time against the real clock, so flows are
        // stamped around it and only the reader's clock moves.
        var ahead: TimeInterval = 0

        func randomFlow() -> FlowObservation {
            if chance(8), let again = sent.randomElement(using: &random) {
                seen["repeated flow ID", default: 0] += 1
                return again
            }
            let app = pick(0..<14)
            // Two spellings of one letter are equal to Swift, not to SQLite.
            let name = app == 0 ? "caf\u{E9}" : app == 1 ? "cafe\u{301}" : "app\(app)"
            let bundle: String? = app % 5 == 4 ? (chance(50) ? "" : nil) : "com.example.\(name)"
            let ip = "203.0.113.\(pick(1..<30))"
            let host: String
            switch pick(0..<10) {
            case 0: host = ""
            case 1: host = ip
            case 2: host = "198.51.100.\(pick(1..<9))"
            case 3: host = "Host\(pick(0..<20)).Example.com"
            default: host = "host\(pick(0..<20)).example.com"
            }
            let decisions: [FlowDecision?] = [.allowed, .allowed, .blocked, .unfiltered, nil]
            let now = Date()
            let date = purged ? now.addingTimeInterval(Double(pick(1..<200)))
                              : now.addingTimeInterval(-Double(pick(0..<13 * 86_400)))
            let team: String? = chance(app < 3 ? 40 : 4) ? "TEAM\(pick(0..<3))" : nil
            return flow(app: name, bundle: bundle, team: team, host: host, ip: ip,
                        port: chance(30) ? 53 : 443, decision: decisions[pick(0..<decisions.count)], at: date)
        }

        for step in 0..<steps {
            switch pick(0..<100) {
            case 0..<70:
                // Mostly a flow or two, sometimes a burst nobody reads between.
                for _ in 0..<(chance(5) ? 12 : 1) {
                    let batch = (0..<(chance(10) ? pick(20..<200) : pick(1..<4))).map { _ in randomFlow() }
                    try store.record(batch)
                    if let one = batch.randomElement(using: &random) { sent.append(one) }
                }
                if sent.count > 400 { sent.removeFirst(200) }
            case 70..<74:
                let bad = flow(app: "app3", bundle: "com.example.app3", team: nil, host: "bad.example.com",
                               ip: "203.0.113.1", port: 443, decision: .allowed, at: Date().addingTimeInterval(-20 * day))
                if (try? store.record([randomFlow(), bad])) == nil { seen["refused batch", default: 0] += 1 }
            case 74..<77:
                // The file check after the commit fails: the rows are saved
                // and the call still throws.
                chmod(path, 0o644)
                if (try? store.record([randomFlow(), randomFlow()])) == nil { seen["failed after saving", default: 0] += 1 }
                chmod(path, 0o600)
            case 77..<80:
                try store.setRecordingEnabled(false)
                try store.record([randomFlow()])
                seen["recording off", default: 0] += 1
                if chance(50) { compare("while recording is off", step) }
                try store.setRecordingEnabled(true)
            case 80..<84:
                // These can trim too, without a batch of flows.
                let time = Date().addingTimeInterval(purged ? 100 : 0)
                try store.recordDNSMappings((0..<60).map {
                    DNSMapping(domain: "name\(step)-\($0).example.com", ip: "203.0.113.7", observedAt: time)
                })
            case 84..<87:
                try store.recordByteCounts(sent.suffix(20).map { FlowByteCount(flowID: $0.id, bytesIn: 900, bytesOut: 40) })
            case 87..<92:
                ahead = min(ahead + Double(pick(1..<3 * 86_400)), 16 * day)
                seen["clock forward", default: 0] += 1
            case 92..<94:
                ahead = 0
                seen["clock back", default: 0] += 1
            case 94..<96:
                try store.prune(now: Date().addingTimeInterval(chance(20) ? ahead + 366 * day : ahead))
                seen["prune", default: 0] += 1
            case 96..<98:
                store = try open(path, bytes: bytes, contacts: contacts)
                seen["restart", default: 0] += 1
            case 98:
                try store.purge()
                purged = true
                sent = []
                seen["purge", default: 0] += 1
            default:
                chmod(path, 0o644)
                if (try? store.purge()) == nil { seen["failed purge", default: 0] += 1 }
                chmod(path, 0o600)
                compare("after a failed purge", step)
                store = try open(path, bytes: bytes, contacts: contacts)
            }
            if chance(80) { compare("after", step) }
        }

        func compare(_ what: String, _ step: Int) {
            let now = Date().addingTimeInterval(ahead)
            let rebuilds = store.contactRebuildCount
            let updated = describe { try store.updatedContactSnapshot(now: now) }
            if store.contactRebuildCount == rebuilds { seen["updated without a full read", default: 0] += 1 }
            let full = describe { try store.contactSnapshot(now: now) }
            if updated != full {
                failures += 1
                let extra = Set(updated.split(separator: "\n")).subtracting(full.split(separator: "\n"))
                let missing = Set(full.split(separator: "\n")).subtracting(updated.split(separator: "\n"))
                FileHandle.standardError.write(Data("""
                    contact updates harness: FAIL: seed \(seed) step \(step) \(what): the updated list differs \
                    from a full read; only in it: \(extra.sorted().prefix(3).joined(separator: "; ")), \
                    missing: \(missing.sorted().prefix(3).joined(separator: "; "))\n
                    """.utf8))
            }
        }
    }

    static func main() throws {
        let support = URL(fileURLWithPath: CommandLine.arguments[1])
        let roomy = InsightsLimits.maxDatabaseBytes
        // Few enough contacts to cut the list short, enough for the 11
        // bundle ids' teams, and once too few for those.
        for (seed, bytes, contacts) in [(1, roomy, 10_000), (2, roomy, 60), (3, roomy, 60), (4, roomy, 6),
                                        (5, 700_000, 10_000), (6, 700_000, 60)] as [(UInt64, Int64, Int)] {
            let before = failures
            try run(seed: seed, support: support, bytes: bytes, contacts: contacts, steps: 1_500)
            check(failures == before, "seed \(seed): every updated list equals a full read")
        }
        for name in ["updated without a full read", "truncated list", "list error", "repeated flow ID", "refused batch",
                     "failed after saving", "recording off", "clock forward", "clock back", "prune", "restart",
                     "purge", "failed purge"] {
            check(seen[name, default: 0] > 0, "\(name) came up \(seen[name, default: 0]) times")
        }

        // Plain batches: the history is read once, however many there are.
        let store = try open(support.appendingPathComponent("Insights-plain/insights.sqlite").path,
                             bytes: roomy, contacts: 10_000)
        let now = Date()
        for index in 0..<300 {
            try store.record([flow(app: "app", bundle: "com.example.app\(index % 40)", team: "TEAM", host: "h\(index).example.com",
                                   ip: "203.0.113.1", port: 443, decision: .allowed, at: now)])
            _ = try store.updatedContactSnapshot(now: now)
        }
        check(try store.updatedContactSnapshot(now: now).contacts.count == 300, "each of 300 batches adds its contact")
        check(store.contactRebuildCount == 1, "300 batches read the whole history once (full reads: \(store.contactRebuildCount))")

        // A lookup is kept as a raw event only, so its contact ends with it,
        // also when nothing was pruned.
        try store.record([flow(app: "app", bundle: "com.example.lookup", team: nil, host: "name.example.com",
                               ip: "203.0.113.53", port: 53, decision: .unfiltered, at: now)])
        func knowsLookup(_ date: Date) throws -> Bool {
            try store.updatedContactSnapshot(now: date).contacts.contains { $0.appIdentity == "com.example.lookup" }
        }
        check(try knowsLookup(now.addingTimeInterval(13 * day)), "a lookup's server is known for 14 days")
        check(try !knowsLookup(now.addingTimeInterval(15 * day)), "after 14 days it is not, without a prune")

        if failures > 0 { exit(1) }
        print("contact updates harness: PASS: all checks")
    }
}
SWIFT

mkdir -p "$TMP/build" "$TMP/support"
chmod 755 "$TMP/support"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -parse-as-library \
  -o "$TMP/build/run" \
  "$ROOT/Sources/Helper/InsightsStore.swift" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift" \
  -lsqlite3
"$TMP/build/run" "$TMP/support"
printf 'contact updates: PASS\n'
