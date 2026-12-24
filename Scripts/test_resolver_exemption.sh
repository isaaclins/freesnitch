#!/usr/bin/env bash
# Harness for the DNS servers no IP feed may block (issue #902).
#
# The harness is compiled from the real helper and shared sources, never from a
# copy. It checks that:
#
#   1. While enforcement is on, changing a DNS server given as an address
#      writes and loads the anchor right away: the new address is exempt ahead
#      of the feed's block, the old one no longer is, and rules and feed stay.
#   2. A second (backup) server is exempt the same way.
#   3. With enforcement off nothing is loaded, and turning it on later uses the
#      newest address.
#   4. Nothing is reloaded when the anchor would not change: no feed, or
#      servers given by name before and after.
#   5. The addresses are read under the lock that orders anchor writes, so a
#      feed update cannot put the previous server back.
#   6. A failed load is thrown, and saving the server again tries once more.
#   7. Every place in HelperService that changes a DNS server publishes the
#      exemption afterwards.
#
# Nothing here touches the real pf or /etc: PFManager is pointed at a scratch
# anchor file, a scratch pf.conf that already names the anchor, and a stub
# pfctl that only logs its arguments.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-resolver-exemption.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/pfctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PF_STUB_LOG"
[[ -e "$PF_STUB_FAIL" ]] && { printf 'stub failure\n' >&2; exit 1; }
exit 0
STUB
chmod +x "$TMP/pfctl"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

final class Checks {
    private var failures: [String] = []
    private var passed = 0

    func expect(_ condition: Bool, _ message: String) {
        if condition { passed += 1 } else { failures.append(message) }
    }

    func finish() {
        guard failures.isEmpty else {
            for failure in failures {
                FileHandle.standardError.write(Data(("resolver exemption harness: FAIL: " + failure + "\n").utf8))
            }
            exit(1)
        }
        print("resolver exemption harness: real sources: \(passed) assertions PASS")
    }
}

@main
struct Verify {
    static func main() throws {
        let checks = Checks()
        let env = ProcessInfo.processInfo.environment
        let work = env["PF_WORK"]!
        let stub = env["PF_STUB"]!
        let log = env["PF_STUB_LOG"]!
        let fail = env["PF_STUB_FAIL"]!
        let anchor = (work as NSString).appendingPathComponent("puresnitch")
        let conf = (work as NSString).appendingPathComponent("pf.conf")
        try "anchor \"puresnitch\"\nload anchor \"puresnitch\" from \"\(anchor)\"\n"
            .write(toFile: conf, atomically: true, encoding: .utf8)

        func manager() throws -> PFManager {
            try? FileManager.default.removeItem(atPath: anchor)
            return PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: conf)
        }
        func clearLog() throws { try "".write(toFile: log, atomically: true, encoding: .utf8) }
        func loads() -> Int {
            ((try? String(contentsOfFile: log, encoding: .utf8)) ?? "")
                .split(separator: "\n").filter { $0 == "-a puresnitch -f \(anchor)" }.count
        }
        func lines() -> [String] {
            ((try? String(contentsOfFile: anchor, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
        }
        func exempt(_ address: String) -> Bool {
            let all = lines()
            guard let pass = all.firstIndex(of: "pass out quick to \(address)"),
                  let block = all.firstIndex(where: { $0.hasPrefix("block out") && $0.contains("<\(PFManager.ipBlocklistTable)>") })
            else { return false }
            return pass < block
        }

        let feed = IPBlocklistSet(entries: ["203.0.113.0/24", "2001:db8:53::/48"])
        let deny = Rule(remoteIP: "198.51.100.50", action: .deny, scope: .ip)

        // 1. and 2. Enforcement on.
        let on = try manager()
        try on.setIPBlocklist(feed, resolverAddresses: ["203.0.113.1"])
        try on.install(rules: [deny])
        checks.expect(exempt("203.0.113.1"), "turning enforcement on did not exempt the first server")
        try clearLog()
        checks.expect(try on.setResolverAddresses(["203.0.113.2"]), "a changed server did not write the anchor")
        checks.expect(loads() == 1, "a changed server must load the anchor once, got \(loads())")
        checks.expect(exempt("203.0.113.2"), "the new server is not exempt right away")
        checks.expect(!exempt("203.0.113.1"), "the replaced server is still exempt")
        checks.expect(lines().contains { $0.hasPrefix("block") && $0.contains("198.51.100.50") },
                      "changing the server dropped the user's rule")
        checks.expect(lines().contains { $0.hasPrefix("table") && $0.contains("203.0.113.0/24") },
                      "changing the server dropped the feed")
        try on.setResolverAddresses(["203.0.113.2", "2001:db8:53::53"])
        checks.expect(exempt("203.0.113.2") && exempt("2001:db8:53::53"),
                      "a backup server is not exempt next to the first one")
        try clearLog()
        try on.setResolverAddresses([])
        checks.expect(loads() == 1 && !exempt("203.0.113.2") && !exempt("2001:db8:53::53"),
                      "servers replaced by one given by name are still exempt")

        // 4. Nothing to change, nothing loaded.
        try clearLog()
        checks.expect(try !on.setResolverAddresses([]) && loads() == 0,
                      "a change between servers given by name reloaded the anchor")
        let noFeed = try manager()
        try noFeed.install(rules: [deny])
        try clearLog()
        checks.expect(try !noFeed.setResolverAddresses(["203.0.113.2"]) && loads() == 0,
                      "a changed server reloaded an anchor without a feed")
        try noFeed.uninstall()

        // 3. Enforcement off.
        let off = try manager()
        try off.setIPBlocklist(feed, resolverAddresses: ["203.0.113.1"])
        try clearLog()
        checks.expect(try !off.setResolverAddresses(["203.0.113.2"]), "with enforcement off the anchor was written")
        checks.expect(((try? String(contentsOfFile: log, encoding: .utf8)) ?? "").isEmpty,
                      "with enforcement off a changed server ran pfctl")
        checks.expect(!FileManager.default.fileExists(atPath: anchor),
                      "with enforcement off a changed server wrote the anchor file")
        try off.install(rules: [deny])
        checks.expect(exempt("203.0.113.2") && !exempt("203.0.113.1"),
                      "turning enforcement on did not use the newest server")

        // 6. A failed load.
        try "".write(toFile: fail, atomically: true, encoding: .utf8)
        var loadError: Error?
        do { try off.setResolverAddresses(["203.0.113.3"]) } catch { loadError = error }
        try FileManager.default.removeItem(atPath: fail)
        checks.expect(loadError != nil, "a failed load after a changed server went unreported")
        try clearLog()
        checks.expect(try off.setResolverAddresses(["203.0.113.3"]) && loads() == 1 && exempt("203.0.113.3"),
                      "saving the same server again after a failed load did not try again")

        // 5. A feed update that is waiting while the server changes must read
        // the address in use once it has the lock. The change holds the lock
        // until the feed update has started, and "in use" changes inside it.
        let race = try manager()
        try race.setIPBlocklist(feed, resolverAddresses: ["203.0.113.1"])
        try race.install(rules: [])
        let inUse = Box("203.0.113.1")
        let started = DispatchSemaphore(value: 0)
        let done = DispatchSemaphore(value: 0)
        let events = Box("")
        func change() -> [String] {
            DispatchQueue.global().async {
                started.signal()
                try? race.setIPBlocklist(feed, resolverAddresses: {
                    events.value += "feed read;"
                    return [inUse.value]
                }())
                done.signal()
            }
            started.wait()
            inUse.value = "203.0.113.4"
            events.value += "change read;"
            return [inUse.value]
        }
        try race.setResolverAddresses(change())
        done.wait()
        checks.expect(events.value == "change read;feed read;",
                      "a feed update read the server outside the anchor lock: \(events.value)")
        checks.expect(exempt("203.0.113.4") && !exempt("203.0.113.1"),
                      "a feed update put the replaced server back")

        checks.finish()
    }
}

final class Box: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: String
    init(_ value: String) { stored = value }
    var value: String {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}
SWIFT

# 7. Every function that changes a DNS server the proxy asks (dns.dohURL, or
# any other dns.…DoHURL) must publish the exemption after the change. Only the
# initializer may not: the feeds are published with the restored server later.
service="$ROOT/Sources/Helper/HelperService.swift"
problems="$(awk '
  /^    [A-Za-z@ ]*(func|init)[ (]/ {
    if (changed) print name " changes a DNS server without publishResolverAddresses()"
    changed = 0; name = $0; starting = ($0 ~ /^    [A-Za-z ]*init\(/)
  }
  !starting && /(^|[^A-Za-z])dns\.[A-Za-z]*(doh|DoH)URL = / { changed = 1; seen = 1 }
  /^ *publishResolverAddresses\(\)/ { changed = 0 }
  END {
    if (changed) print name " changes a DNS server without publishResolverAddresses()"
    if (!seen) print "no function changes dns.dohURL any more; update this check"
  }' "$service")"
if [[ -n "$problems" ]]; then
  printf 'resolver exemption harness: FAIL: %s\n' "$problems" >&2
  exit 1
fi

printf 'resolver exemption harness: building from the real helper and shared sources\n'
# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

mkdir -p "$TMP/work"
PF_WORK="$TMP/work" PF_STUB="$TMP/pfctl" PF_STUB_LOG="$TMP/pfctl.log" PF_STUB_FAIL="$TMP/pfctl.fail" "$TMP/run"

printf 'resolver exemption verification: PASS\n'
