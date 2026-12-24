#!/usr/bin/env bash
# Harness for what the app says when the DNS proxy loses a 127.0.0.1 listener
# while pf still holds the rules (#500).
#
# Compiled from the real shared status model and the real enforcement toggle,
# never from a copy. It checks that:
#
#   1. pf loaded with the proxy stopped by a failed 127.0.0.1 listener reports
#      the lost listeners, for a TCP-only failure as well as for all four.
#   2. Nothing is reported when pf is unloaded (also after `freefirewall
#      enforcement off` from the command line), when the proxy runs again,
#      when the proxy was stopped on purpose (a turn-off that could not empty
#      the anchor, #211), when pf only holds rules left over from an earlier
#      helper (#510), or from a helper that predates the list.
#   3. The switch keeps showing on and keeps the user's saved choice while it
#      happens, and follows the helper off once pf is unloaded.
#   4. A partial failure reads as "not fully running" everywhere, and the DNS
#      pane says the proxy is partly in use when the Mac's DNS server is this
#      Mac, never that names cannot be looked up. With all four listeners
#      down it reads as not running and says names cannot be looked up. The
#      restart advice is always off and on again, and this answer comes
#      before the pane's one for a proxy that was stopped.
#   5. Settings, the DNS pane, the switch on Profiles and the notice on Rules
#      read the state, and every message is in the String Catalog with a translation.
#
# Nothing here starts a helper, binds a port or touches pf or DNS.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-dns-lost.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func main() {
        var failures: [String] = []
        var passed = 0
        func expect(_ condition: Bool, _ message: String) {
            if condition { passed += 1 } else { failures.append(message) }
        }

        let tcp = DNSListenerFailure(transport: "tcp", address: "127.0.0.1", reason: "Address already in use")
        let all = ["127.0.0.1", "::1"].flatMap { address in
            ["udp", "tcp"].map { DNSListenerFailure(transport: $0, address: address, reason: "Address already in use") }
        }
        func status(pf: Bool, proxy: Bool, failed: [DNSListenerFailure]?, leftover: Bool? = nil) -> HelperStatus {
            HelperStatus(version: "1", running: true, pfctlActive: pf, dnsProxyActive: proxy, dnsProxyPort: 53,
                         activeRules: 0, blockedToday: 0, dnsProxyFailedListeners: failed, pfctlLeftover: leftover)
        }

        // 1. The listener is lost while pf holds the rules.
        let tcpLost = status(pf: true, proxy: false, failed: [tcp])
        expect(tcpLost.dnsProxyLostListeners == [tcp], "a lost TCP listener on 127.0.0.1 is not reported")
        expect(tcpLost.enforcementActive, "pf loaded with a lost listener reads as enforcement off")
        expect(status(pf: true, proxy: false, failed: all).dnsProxyLostListeners == all,
               "four lost listeners are not all reported")

        // 2. Every state the warning must clear in.
        expect(status(pf: false, proxy: false, failed: [tcp]).dnsProxyLostListeners.isEmpty,
               "the warning stays after pf was unloaded")
        expect(status(pf: false, proxy: false, failed: []).dnsProxyLostListeners.isEmpty,
               "the warning shows with enforcement off")
        expect(status(pf: true, proxy: true, failed: []).dnsProxyLostListeners.isEmpty,
               "the warning stays once the proxy runs again")
        let ipv6Only = DNSListenerFailure(transport: "udp", address: "::1", reason: "Address already in use")
        expect(status(pf: true, proxy: true, failed: [ipv6Only]).dnsProxyLostListeners.isEmpty,
               "a ::1-only failure, which keeps the proxy running, shows the warning")
        expect(status(pf: true, proxy: false, failed: []).dnsProxyLostListeners.isEmpty,
               "a proxy stopped on purpose (#211) shows the warning")
        expect(status(pf: true, proxy: false, failed: [tcp], leftover: true).dnsProxyLostListeners.isEmpty,
               "left-over pf rules (#510) show the lost-listener warning")
        expect(status(pf: true, proxy: false, failed: nil).dnsProxyLostListeners.isEmpty,
               "a helper that predates the list shows the warning")

        // 3. The switch keeps showing on and keeps the saved choice.
        var toggle = EnforcementToggle(saved: true)
        toggle.statusArrived(active: tcpLost.enforcementActive, onlyLeftover: tcpLost.enforcementIsOnlyLeftover,
                             changePending: false)
        expect(toggle.shown && toggle.saved && toggle.reconnectTurnsOn,
               "a lost listener turned the switch off or saved it as off")
        let cliOff = status(pf: false, proxy: false, failed: [])
        toggle.statusArrived(active: cliOff.enforcementActive, onlyLeftover: cliOff.enforcementIsOnlyLeftover,
                             changePending: false)
        expect(!toggle.shown && !toggle.saved, "the switch did not follow a turn-off from the command line")

        // 4. The wording, partial and complete, for both resolver setups.
        expect(!DNSProxyLostMessage.isComplete([tcp]), "a TCP-only failure reads as complete")
        expect(DNSProxyLostMessage.isComplete(all), "all four failed listeners do not read as complete")
        expect(!DNSProxyLostMessage.isComplete(Array(all.dropLast())), "three failed listeners read as complete")
        expect(DNSProxyLostMessage.warning([tcp]).contains("not fully running")
               && DNSProxyLostMessage.caption([tcp]).contains("not fully running")
               && DNSProxyLostMessage.status([tcp]) == "Not fully running",
               "a partial failure does not read as not fully running")
        expect(!DNSProxyLostMessage.warning(all).contains("fully") && !DNSProxyLostMessage.caption(all).contains("fully")
               && DNSProxyLostMessage.status(all) == "Not running",
               "all four failed listeners read as only partly down")
        for failures in [[tcp], all] {
            expect(DNSProxyLostMessage.warning(failures).contains("off and on again")
                   && DNSProxyLostMessage.caption(failures).contains("off and on again"),
                   "the warning does not say how to restart the proxy")
        }
        let routed = DNSProxyLostMessage.usage(routesThroughProxy: true, failures: [tcp])
        expect(routed.status == "Partly", "with DNS set to this Mac the pane does not say the proxy is partly used")
        expect(routed.detail.contains("not fully running") && routed.detail.contains("off and on again"),
               "with DNS set to this Mac the pane does not say how to restart the proxy")
        expect(!routed.detail.contains("cannot be looked up"),
               "with DNS set to this Mac the pane says names cannot be looked up while a listener still answers")
        let routedAll = DNSProxyLostMessage.usage(routesThroughProxy: true, failures: all)
        expect(routedAll.status == "No" && routedAll.detail.contains("cannot be looked up"),
               "with DNS set to this Mac and every listener down the pane does not say names cannot be looked up")
        expect(routedAll.detail.contains("off and on again") && !routedAll.detail.contains("Turn enforcement on,"),
               "with every listener down the pane tells the user to turn on enforcement that is already on")
        for failures in [[tcp], all] {
            let direct = DNSProxyLostMessage.usage(routesThroughProxy: false, failures: failures)
            expect(direct.status == "No" && direct.detail.contains("off and on again"),
                   "with DNS elsewhere the pane does not say how to restart the proxy")
        }
        expect(DNSProxyLostMessage.usage(routesThroughProxy: false, failures: [tcp]).detail.contains("not fully running")
               && !DNSProxyLostMessage.usage(routesThroughProxy: false, failures: all).detail.contains("fully"),
               "with DNS elsewhere the pane does not tell a partial failure from a complete one")

        if failures.isEmpty {
            print("dns proxy lost listener: \(passed) assertions PASS")
        } else {
            for f in failures { print("dns proxy lost listener: FAIL: \(f)") }
            exit(1)
        }
    }
}
SWIFT
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library -o "$TMP/check" \
  "$ROOT/Sources/Shared/Models.swift" "$ROOT/Sources/Shared/ConnectionHistoryHealth.swift" \
  "$ROOT/Sources/GUI/ViewModels/EnforcementToggle.swift" "$ROOT/Sources/GUI/Views/DNSProxyLostMessage.swift" \
  "$TMP/check.swift"
"$TMP/check"

fail() { printf 'dns proxy lost listener: FAIL: %s\n' "$1" >&2; exit 1; }

# 4. The lost-listener answer wins over "nothing is listening" in the DNS pane.
awk '/showsDNSProxyLost\(state\), routesThroughProxy/ { lost = NR }
     /if !state.dnsProxyEnabled, routesThroughProxy/ { down = NR }
     END { exit !(lost && down && lost < down) }' "$ROOT/Sources/GUI/Views/SettingsView.swift" \
  || fail "the DNS pane checks for a fully stopped proxy before a lost listener"

# 5. The app reads the state from every status, and each place says it.
grep -qF 'let lostListeners = status.dnsProxyLostListeners' "$ROOT/Sources/GUI/ViewModels/AppState.swift" \
  || fail "AppState no longer takes the lost listeners from the helper status"
grep -qF 'dnsProxyActive: dnsState.running,' "$ROOT/Sources/Helper/HelperService.swift" \
  && grep -qF 'dnsProxyFailedListeners: dnsState.failed,' "$ROOT/Sources/Helper/HelperService.swift" \
  || fail "the helper status no longer reports the proxy's running flag and failures together"
[ "$(grep -c 'EnforcementControl.showsDNSProxyLost(state)' "$ROOT/Sources/GUI/Views/SettingsView.swift")" -ge 4 ] \
  || fail "Settings no longer shows the lost listener in General, the DNS status and the DNS usage"
[ "$(grep -c 'EnforcementControl.showsDNSProxyLost(state)' "$ROOT/Sources/GUI/Views/EnforcementRow.swift")" -ge 2 ] \
  && grep -qF 'EnforcementRow(' "$ROOT/Sources/GUI/Views/ProfilesSettings.swift" \
  && grep -qF 'EnforcementNotice {' "$ROOT/Sources/GUI/Views/RulesManager.swift" \
  || fail "the switch on Profiles or the notice on Rules no longer shows the lost listener"

python3 - "$ROOT/Resources/Localizable.xcstrings" <<'PY'
import json, sys
strings = json.load(open(sys.argv[1]))["strings"]
keys = [
    "The DNS proxy is not fully running, so some lookups aren't filtered. Turn this off and on again to restart it.",
    "On, but the DNS proxy is not fully running. Turn this off and on again to restart it.",
    "This Mac's DNS server is FreeFirewall, but the DNS proxy is not fully running, so some lookups may fail or go unfiltered. Turn enforcement off and on again in General to restart it.",
    "The DNS proxy is not fully running. Turn enforcement off and on again in General to restart it.",
    "Partly",
    "The DNS proxy is not running, so lookups aren't filtered. Turn this off and on again to restart it.",
    "On, but the DNS proxy is not running. Turn this off and on again to restart it.",
    "This Mac's DNS server is set to this Mac, but the FreeFirewall DNS proxy is not running. Unless another DNS app answers there, names cannot be looked up. Turn enforcement off and on again in General to restart it, or set the DNS server back in System Settings > Network.",
    "The DNS proxy is not running. Turn enforcement off and on again in General to restart it.",
    "Not fully running",
    "%@ on %@ failed: %@",
]
missing = [k for k in keys if not strings.get(k, {}).get("localizations", {}).get("ru", {}).get("stringUnit", {}).get("value")]
if missing:
    sys.exit("dns proxy lost listener: FAIL: not in the String Catalog with a translation: " + "; ".join(missing))
PY

printf 'dns proxy lost listener verification: PASS\n'
