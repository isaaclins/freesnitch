#!/usr/bin/env bash
# Checks the byte totals of `freefirewall summary` (#469).
#
# The helper saves every open socket again on each poll, with the bytes it
# had moved by then, and nettop reports a total per process that already
# covers that process's sockets. #466 counted saved rows once per poll and
# added the process total on top of its connections. This compiles the
# shipping summary (Sources/CLI/SummaryAggregate.swift) with the shared
# models, feeds it saved rows and process totals, and checks each table.
# It also opens a policy database from before #469 with the shipping
# RuleStore, to check that the local address is saved and read back.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cli-summary.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0
    static func check(_ what: String, _ ok: Bool) {
        print("cli summary: \(ok ? "PASS" : "FAIL"): \(what)")
        if !ok { failures += 1 }
    }

    static func row(_ pid: Int32, _ name: String, local: String? = nil, port: Int, host: String,
                    ip: String, country: String? = nil, bytesIn: Int64, bytesOut: Int64,
                    at second: Double) -> Connection {
        Connection(pid: pid, processName: name, processPath: "/Applications/\(name).app/Contents/MacOS/\(name)",
                   processBundleId: "com.example.\(name.lowercased())", localAddress: local, localPort: port,
                   remoteHost: host, remoteIP: ip, remotePort: 443, status: .established,
                   bytesIn: bytesIn, bytesOut: bytesOut, country: country, countryCode: country,
                   lastSeen: Date(timeIntervalSince1970: second))
    }

    static func main() throws {
        // Radioplayer (pid 1905): one socket saved on three polls, one saved once.
        // nettop's total for the process is 1,000 in and 40 out.
        // Mail (pid 300): no nettop total; two sockets that share both ports
        // and the server and differ only in the local address (Wi-Fi and
        // Ethernet), plus a row saved before #469 for the Wi-Fi one.
        let saved: [Connection] = [
            row(1905, "Radioplayer", local: "192.168.1.5", port: 50123, host: "stream.example.com", ip: "178.248.48.9",
                country: "CH", bytesIn: 100, bytesOut: 1, at: 1_000),
            row(1905, "Radioplayer", local: "192.168.1.5", port: 50123, host: "stream.example.com", ip: "178.248.48.9",
                country: "CH", bytesIn: 200, bytesOut: 2, at: 1_002),
            row(1905, "Radioplayer", local: "192.168.1.5", port: 50123, host: "stream.example.com", ip: "178.248.48.9",
                country: "CH", bytesIn: 300, bytesOut: 3, at: 1_004),
            row(1905, "Radioplayer", local: "192.168.1.5", port: 57686, host: "cdn.example.org", ip: "52.85.185.61",
                country: "DE", bytesIn: 50, bytesOut: 5, at: 1_002),
            row(300, "Mail", local: nil, port: 60000, host: "imap.example.net", ip: "17.42.251.41",
                country: "US", bytesIn: 10, bytesOut: 1, at: 900),
            row(300, "Mail", local: "192.168.1.5", port: 60000, host: "imap.example.net", ip: "17.42.251.41",
                country: "US", bytesIn: 70, bytesOut: 7, at: 1_004),
            row(300, "Mail", local: "10.0.0.8", port: 60000, host: "imap.example.net", ip: "17.42.251.41",
                country: "US", bytesIn: 30, bytesOut: 3, at: 1_004),
        ]
        let usage = [ProcessUsage(processName: "Radioplayer", pid: 1905, bytesIn: 1_000, bytesOut: 40)]
        let summary = AggregateSummary(connections: saved, usage: usage, limit: 10)

        func domain(_ name: String) -> AggregateDomain? { summary.topDomains.first { $0.domain == name } }
        func country(_ code: String) -> AggregateCountry? { summary.topCountries.first { $0.countryCode == code } }
        func process(_ name: String) -> AggregateProcess? { summary.topProcesses.first { $0.name == name } }

        // Each socket counts once, at its latest saved total.
        check("a socket saved on three polls counts once in Top Domains (300, not 600)",
              domain("stream.example.com").map { $0.bytesIn == 300 && $0.bytesOut == 3 } == true)
        check("a socket saved on three polls counts once in Top Countries",
              country("CH").map { $0.bytesIn == 300 && $0.bytesOut == 3 && $0.totalBytes == 303 } == true)
        check("a socket saved once counts once", domain("cdn.example.org").map { $0.bytesIn == 50 } == true
              && country("DE").map { $0.bytesIn == 50 } == true)

        // Two sockets that differ only in the local address are two sockets;
        // the row from before #469 is an older snapshot of one of them.
        check("two sockets that differ only in the local address both count (70 + 30)",
              domain("imap.example.net").map { $0.bytesIn == 100 && $0.bytesOut == 10 } == true)
        check("…in Top Countries too", country("US").map { $0.bytesIn == 100 && $0.bytesOut == 10 } == true)

        // Top Processes: the process total when there is one, else the sum.
        check("Top Processes shows nettop's total for a process that has one",
              process("Radioplayer").map { $0.bytesIn == 1_000 && $0.bytesOut == 40 && $0.totalBytes == 1_040 } == true)
        check("the process total replaces its connections, it is never added (not 1,350)",
              process("Radioplayer").map { $0.bytesIn != 1_000 + 350 } == true)
        check("Top Processes sums the latest row of each socket when there is no process total",
              process("Mail").map { $0.bytesIn == 100 && $0.bytesOut == 10 } == true)
        check("one entry per process", summary.topProcesses.count == 2)
        check("ordered by total", summary.topProcesses.first?.name == "Radioplayer"
              && summary.topDomains.first?.domain == "stream.example.com")

        // A total that nettop gives without a pid is matched by process name.
        let byName = AggregateSummary(connections: saved,
                                      usage: [ProcessUsage(processName: "Mail", pid: nil, bytesIn: 5_000, bytesOut: 500)],
                                      limit: 10)
        check("a process total without a pid is matched by name and replaces the sum",
              byName.topProcesses.first { $0.name == "Mail" }.map { $0.bytesIn == 5_000 && $0.bytesOut == 500 } == true)
        check("a process without a total keeps its connection sum",
              byName.topProcesses.first { $0.name == "Radioplayer" }.map { $0.bytesIn == 350 && $0.bytesOut == 8 } == true)
        check("a process total never changes Top Domains",
              byName.topDomains.first { $0.domain == "imap.example.net" }?.bytesIn == 100)

        let limited = AggregateSummary(connections: saved, usage: usage, limit: 1)
        check("the limit applies to every table", limited.topProcesses.count == 1
              && limited.topDomains.count == 1 && limited.topCountries.count == 1)

        // The policy database keeps the local address (#469), and a database
        // from before it opens, reads its old rows without one, and saves new
        // rows with it.
        let path = CommandLine.arguments[1]
        let store = try RuleStore(path: path)
        let old = store.recentConnections().first { $0.localPort == 60000 }
        check("a row saved before #469 reads back without a local address",
              old != nil && old?.localAddress == nil && old?.bytesIn == 10)
        // Dated now: the store prunes rows past its retention.
        try store.recordConnection(row(300, "Mail", local: "10.0.0.8", port: 60000, host: "imap.example.net",
                                       ip: "17.42.251.41", bytesIn: 30, bytesOut: 3,
                                       at: Date().timeIntervalSince1970))
        let rows = store.recentConnections()
        check("a new row is saved with its local address", rows.contains { $0.localAddress == "10.0.0.8" })
        check("the old row and the new one read back as two rows of one socket", rows.count == 2
              && Connection.latestPerSocket(rows).map(\.bytesIn) == [30])

        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT

# A policy database as versions before #469 wrote it: no local_address column.
mkdir -p "$TMP/db" && chmod 700 "$TMP/db"
sqlite3 "$TMP/db/rules.sqlite" <<'SQL'
CREATE TABLE connections (
    id TEXT PRIMARY KEY, pid INTEGER, process_name TEXT, process_path TEXT, process_bundle_id TEXT,
    local_port INTEGER, remote_host TEXT, remote_ip TEXT, remote_port INTEGER, direction TEXT,
    status TEXT, protocol_name TEXT, bytes_in INTEGER, bytes_out INTEGER, country TEXT,
    country_code TEXT, latitude REAL, longitude REAL, first_seen REAL, last_seen REAL
);
INSERT INTO connections VALUES ('6F1C2A3E-0000-4000-8000-000000000001', 300, 'Mail', '/Applications/Mail.app/Contents/MacOS/Mail',
    'com.example.mail', 60000, 'imap.example.net', '17.42.251.41', 443, 'outgoing', 'established', 'tcp', 10, 1,
    NULL, NULL, NULL, NULL, CAST(strftime('%s','now') AS REAL) - 60, CAST(strftime('%s','now') AS REAL) - 60);
SQL
chmod 600 "$TMP/db/rules.sqlite"

mkdir -p "$TMP/build"
xcrun swiftc \
  -sdk "$(xcrun --show-sdk-path)" \
  -parse-as-library \
  -o "$TMP/build/run" \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/CLI/SummaryAggregate.swift" \
  "$TMP/verify.swift" \
  -lsqlite3
"$TMP/build/run" "$TMP/db/rules.sqlite"
printf 'cli summary verification: PASS\n'
