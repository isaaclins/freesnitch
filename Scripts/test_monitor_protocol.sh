#!/usr/bin/env bash
# Checks that the Network Monitor keeps each connection's protocol from lsof
# (issue #253).
#
# Connected UDP sockets used to show as TCP: lsof was asked for fields without
# `P`, and every parsed address was hard-coded to protocolName "tcp". Compiled
# from the real NetMonitor: a fixture in lsof's -F pcnTP form is parsed, and
# TCP and UDP lines must keep the protocol lsof reported.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-monitor-protocol.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("monitor protocol harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static func main() {
        // Shape of `lsof -i -n -P -F pcnTP`: one P per file, before that
        // file's n address. Two descriptors of the same socket are listed
        // twice; the monitor keeps the first.
        let dump = """
        p1905
        cRadioplayer
        f23
        PTCP
        n192.168.1.144:50123->178.248.48.9:443
        TST=ESTABLISHED
        TQR=0
        TQS=0
        f24
        PUDP
        n192.168.1.144:57686->52.85.185.61:443
        p2681
        ccurl
        f5
        PUDP
        n10.0.0.2:5353->8.8.8.8:53
        f6
        PTCP
        n10.0.0.2:54321->1.1.1.1:443
        TST=ESTABLISHED
        TQR=0
        TQS=0
        f7
        PUDP
        n10.0.0.2:5353->8.8.8.8:53
        p99
        clistener
        f3
        PTCP
        n*:445
        TST=LISTEN
        TQR=0
        TQS=0
        f4
        PUDP
        n*:53
        """
        let monitor = NetMonitor()
        let conns = monitor.parseLsofOutput(dump)

        check("connected TCP stays tcp",
              conns.contains { $0.pid == 1905 && $0.localPort == 50123 && $0.protocolName == "tcp" })
        check("connected UDP is udp, not tcp",
              conns.contains { $0.pid == 1905 && $0.localPort == 57686
                && $0.remotePort == 443 && $0.protocolName == "udp" })
        check("a later process keeps its own UDP protocol",
              conns.contains { $0.pid == 2681 && $0.localPort == 5353
                && $0.remoteIP == "8.8.8.8" && $0.protocolName == "udp" })
        check("TCP after UDP in the same process is still tcp",
              conns.contains { $0.pid == 2681 && $0.localPort == 54321 && $0.protocolName == "tcp" })
        check("a socket listed twice is kept once",
              conns.filter { $0.pid == 2681 && $0.localPort == 5353 && $0.remotePort == 53 }.count == 1)
        check("listening sockets without a remote end are skipped",
              !conns.contains { $0.pid == 99 })
        check("exactly the four distinct connected sockets",
              conns.count == 4)

        // Without a P field the previous hard-coded default still applies, so
        // a truncated dump does not invent a blank protocol.
        let noP = monitor.parseLsofOutput("""
        p1
        capp
        n127.0.0.1:40000->127.0.0.1:80
        """)
        check("missing P falls back to tcp",
              noP.count == 1 && noP[0].protocolName == "tcp")

        // A file without its own P does not inherit the socket before it.
        let noPAfterUDP = monitor.parseLsofOutput("""
        p7
        capp
        f3
        PUDP
        n10.0.0.2:6000->9.9.9.9:443
        f4
        n10.0.0.2:6001->9.9.9.9:443
        """)
        check("a file without P after a UDP file falls back to tcp",
              noPAfterUDP.contains { $0.localPort == 6001 && $0.protocolName == "tcp" })

        // TCP and UDP sockets of one process with identical endpoints are two
        // connections, not one dropped as a duplicate.
        let same = monitor.parseLsofOutput("""
        p5
        capp
        f3
        PTCP
        n10.0.0.2:50000->1.2.3.4:443
        TST=ESTABLISHED
        f4
        PUDP
        n10.0.0.2:50000->1.2.3.4:443
        f5
        PUDP
        n10.0.0.2:50000->1.2.3.4:443
        """)
        check("a TCP and a UDP socket with the same endpoints stay two connections",
              same.count == 2 && Set(same.map(\.protocolName)) == ["tcp", "udp"])

        if failures > 0 {
            print("monitor protocol harness: \(failures) FAILURES")
            exit(1)
        }
        print("monitor protocol harness: PASS (all checks)")
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT/Sources/Helper/NetMonitor.swift" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift"
"$TMP/run"
