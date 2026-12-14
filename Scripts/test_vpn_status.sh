#!/usr/bin/env bash
# Checks how FreeFirewall reads a connected VPN and what it says about it
# (issue #424). The store contents are the ones macOS writes for real VPNs:
# the Tailscale case was copied from `scutil` on a Mac with Tailscale
# connected (MagicDNS on), the others follow the same keys. Case 2c covers
# Tailscale in front of a Mac whose own DNS server is FreeFirewall (#437).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-vpn-status.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func check(_ name: String, _ condition: Bool) {
        print("vpn status harness: \(condition ? "PASS" : "FAIL"): \(name)")
        if !condition { failures += 1 }
    }

    static let wifi = "D62172FE-1024-4EA8-A33E-D8A2AE3C4F37"
    static let tailscale = "1C35F5E4-93CC-4B46-877B-3200FC3107A7"

    /// Wi-Fi with the router as resolver, as every case starts from.
    static func base() -> [String: Any] {
        [
            "State:/Network/Service/\(wifi)/IPv4": ["InterfaceName": "en1", "Addresses": ["192.168.1.20"]],
            "State:/Network/Service/\(wifi)/DNS": ["ServerAddresses": ["192.168.1.1"]],
            "Setup:/Network/Service/\(wifi)": ["UserDefinedName": "Wi-Fi"],
        ]
    }

    static func main() {
        // 1. Nothing connected: Wi-Fi alone is not a VPN.
        var store = base()
        store[VPNStatus.globalDNSKey] = ["ServerAddresses": ["192.168.1.1"], "__CONFIGURATION_ID__": "Default: 0"]
        check("Wi-Fi alone is not a VPN", VPNStatus.connectedVPNs(in: store).isEmpty)
        check("no VPN, nothing to say about rules", VPNStatus.rulesSummary([]) == nil)
        check("no VPN, nothing to say about DNS", VPNStatus.dnsSummary([], routesThroughProxy: false) == nil)

        // 2. Tailscale with MagicDNS, exactly as scutil showed it.
        store[VPNStatus.globalDNSKey] = [
            "ServerAddresses": ["100.100.100.100", "fd7a:115c:a1e0::53"],
            "SearchDomains": ["tailad5fc2.ts.net", "fritz.box"],
            "__CONFIGURATION_ID__": "Supplemental: \(tailscale) 0",
        ]
        store["State:/Network/Service/\(tailscale)/VPN"] = ["Status": 7]
        store["State:/Network/Service/\(tailscale)/IPv4"] = [
            "InterfaceName": "utun4", "Addresses": ["100.90.249.60"], "Router": "100.90.249.60", "ServerAddress": "127.0.0.1",
        ]
        store["State:/Network/Service/\(tailscale)/DNS"] = [
            "ServerAddresses": ["100.100.100.100", "fd7a:115c:a1e0::53"],
            "SearchDomains": ["tailad5fc2.ts.net"],
            "SupplementalMatchDomains": ["", "tailad5fc2.ts.net."],
        ]
        store["Setup:/Network/Service/\(tailscale)"] = ["UserDefinedName": "Tailscale"]
        let ts = VPNStatus.connectedVPNs(in: store)
        check("Tailscale is found", ts.count == 1)
        check("its name and tunnel are read", ts.first?.displayName == "Tailscale" && ts.first?.interface == "utun4")
        check("it handles every lookup", ts.first?.handlesAllLookups == true)
        check("it is recognised as Tailscale", ts.first.map(VPNStatus.isTailscale) == true)
        let tsDNS = VPNStatus.dnsSummary(ts, routesThroughProxy: false) ?? ""
        check("the DNS line says Tailscale is handling DNS and blocking doesn't apply",
              tsDNS.hasPrefix("Tailscale is handling DNS right now (100.100.100.100, fd7a:115c:a1e0::53), so FreeFirewall's DNS blocking"))
        check("the DNS line names the Tailscale switch that gives DNS back", tsDNS.contains("Use Tailscale DNS Settings"))
        check("the rules line says rules still apply in the tunnel",
              VPNStatus.rulesSummary(ts)?.hasPrefix("Tailscale is connected. Your rules still apply") == true)

        // 2b. The same, with a global configuration id that doesn't name the
        //     service: the empty match domain and the servers still say it
        //     takes every lookup.
        var unnamedSource = store
        unnamedSource[VPNStatus.globalDNSKey] = [
            "ServerAddresses": ["100.100.100.100", "fd7a:115c:a1e0::53"], "__CONFIGURATION_ID__": "Default: 0",
        ]
        check("Tailscale owns DNS without the service id in the global entry",
              VPNStatus.dnsOwner(VPNStatus.connectedVPNs(in: unnamedSource))?.displayName == "Tailscale")

        // 2c. Tailscale with MagicDNS while the Wi-Fi's own DNS server is
        //     FreeFirewall (#437). Tailscale's resolver forwards names outside
        //     the tailnet to the default route interface's DNS servers, so
        //     those still reach the proxy. The store keeps a server typed in
        //     System Settings under Setup, the network's one under State.
        var onProxy = store
        onProxy[VPNStatus.globalIPv4Key] = ["PrimaryInterface": "en1", "PrimaryService": wifi, "Router": "192.168.1.1"]
        check("the network's own DNS server is read under Tailscale",
              VPNStatus.networkResolvers(in: onProxy) == ["192.168.1.1"])
        check("Tailscale over a router resolver doesn't pass lookups to FreeFirewall",
              !VPNStatus.forwardsToProxy(ts, networkResolvers: VPNStatus.networkResolvers(in: onProxy)))
        check("so the DNS line still says blocking doesn't apply",
              VPNStatus.dnsSummary(ts, routesThroughProxy: false, networkResolvers: VPNStatus.networkResolvers(in: onProxy)) == tsDNS)
        onProxy["Setup:/Network/Service/\(wifi)/DNS"] = ["ServerAddresses": ["127.0.0.1"]]
        let underTS = VPNStatus.networkResolvers(in: onProxy)
        check("a DNS server typed in System Settings wins over the network's", underTS == ["127.0.0.1"])
        check("Tailscale over 127.0.0.1 passes lookups on to FreeFirewall",
              VPNStatus.forwardsToProxy(VPNStatus.connectedVPNs(in: onProxy), networkResolvers: underTS))
        let tsOnProxy = VPNStatus.connectedVPNs(in: onProxy)
        let viaTS = VPNStatus.dnsSummary(tsOnProxy, routesThroughProxy: false, networkResolvers: underTS, lookupsArrive: true) ?? ""
        check("with lookups arriving, the DNS line says it looks to be working, without claiming blocking applies",
              viaTS.hasPrefix("Tailscale is handling DNS right now (100.100.100.100, fd7a:115c:a1e0::53). It answers names in your tailnet itself")
                && viaTS.contains("Lookups are reaching FreeFirewall, so that looks to be working") && viaTS.contains("Insights shows which names arrive") && !viaTS.contains("still apply"))
        check("and no longer says blocking doesn't apply at all", !viaTS.contains("don't apply while it is connected"))
        let notArriving = VPNStatus.dnsSummary(tsOnProxy, routesThroughProxy: false, networkResolvers: underTS, lookupsArrive: false) ?? ""
        check("with no lookups arriving, nothing is claimed as protected",
              !notArriving.contains("looks to be working") && notArriving.contains("no lookups have reached it")
                && notArriving.contains("doesn't apply"))
        check("and it names what sends them elsewhere", notArriving.contains("exit node in the Tailscale menu") && notArriving.contains("Override DNS servers in the Tailscale admin console"))
        let checking = VPNStatus.dnsSummary(tsOnProxy, routesThroughProxy: false, networkResolvers: underTS, lookupsArrive: nil) ?? ""
        check("before FreeFirewall has watched the count, it says it is still checking (#729)",
              checking.contains("still checking whether lookups reach it"))
        check("and claims neither that nothing arrived nor that it works",
              !checking.contains("no lookups have reached it") && !checking.contains("doesn't apply") && !checking.contains("looks to be working"))
        check("a second, outside resolver next to FreeFirewall is not passing lookups to it",
              !VPNStatus.forwardsToProxy(ts, networkResolvers: ["127.0.0.1", "1.1.1.1"]))
        check("so the old line stays for it",
              VPNStatus.dnsSummary(ts, routesThroughProxy: false, networkResolvers: ["127.0.0.1", "1.1.1.1"], lookupsArrive: true) == tsDNS)
        check("127.0.0.1 and ::1 together are both FreeFirewall",
              VPNStatus.forwardsToProxy(ts, networkResolvers: ["127.0.0.1", "::1"]))
        check("no network DNS servers claim nothing", !VPNStatus.forwardsToProxy(ts, networkResolvers: []))

        // 2d. Arrivals come from the proxy's running lookup count.
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        var arrivals = DNSLookupArrivals()
        check("nothing seen before the first count", !arrivals.arrivedRecently(at: t0))
        check("and nothing claimed either way before it (#729)", arrivals.lookupsArrive(at: t0) == nil)
        arrivals.record(count: 40, at: t0)
        check("a first count is only a baseline", !arrivals.arrivedRecently(at: t0))
        check("so right after launch it is still checking, not \"none arrived\" (#729)", arrivals.lookupsArrive(at: t0 + 2) == nil)
        arrivals.record(count: 40, at: t0 + 3)
        check("the same count is no arrival", !arrivals.arrivedRecently(at: t0 + 3))
        check("one quiet status later it is still checking, not \"none in two minutes\"", arrivals.lookupsArrive(at: t0 + 3) == nil)
        arrivals.record(count: 41, at: t0 + 6)
        check("a higher count is an arrival", arrivals.arrivedRecently(at: t0 + 6))
        check("which reads as arriving", arrivals.lookupsArrive(at: t0 + 6) == true)
        check("which still counts two minutes later", arrivals.arrivedRecently(at: t0 + 6 + DNSLookupArrivals.window))
        check("but not after that", !arrivals.arrivedRecently(at: t0 + 7 + DNSLookupArrivals.window))
        arrivals.record(count: 2, at: t0 + 400)
        check("a restarted proxy's lower count is no arrival", !arrivals.arrivedRecently(at: t0 + 400))
        check("and starts checking again rather than claiming none arrived", arrivals.lookupsArrive(at: t0 + 400) == nil)
        arrivals.record(count: 3, at: t0 + 403)
        check("counting from the new baseline", arrivals.arrivedRecently(at: t0 + 403))
        arrivals.record(count: nil, at: t0 + 406)
        check("an older helper without a count forgets the arrivals", !arrivals.arrivedRecently(at: t0 + 406))
        check("and claims nothing either way", arrivals.lookupsArrive(at: t0 + 406) == nil)
        arrivals.record(count: 5, at: t0 + 409)
        check("and starts again from a baseline", !arrivals.arrivedRecently(at: t0 + 409))
        var stale = DNSLookupArrivals()
        stale.record(count: 10, at: t0)
        stale.record(count: 900, at: t0 + 3 * 3600)
        check("a rise since a reading hours ago is no arrival now", !stale.arrivedRecently(at: t0 + 3 * 3600))
        check("nor a watched \"none arrived\": it is checking again", stale.lookupsArrive(at: t0 + 3 * 3600) == nil)
        var quiet = DNSLookupArrivals()
        for step in 0...11 { quiet.record(count: 7, at: t0 + Double(step) * 10) }
        check("a count watched quiet for under two minutes is still checking", quiet.lookupsArrive(at: t0 + 110) == nil)
        quiet.record(count: 7, at: t0 + 120)
        check("watched quiet for the whole two minutes, none arrived", quiet.lookupsArrive(at: t0 + 120) == false)
        check("but a reading older than the window no longer says so", quiet.lookupsArrive(at: t0 + 121 + DNSLookupArrivals.window) == nil)
        quiet.record(count: 8, at: t0 + 130)
        check("a lookup turns it into arriving", quiet.lookupsArrive(at: t0 + 130) == true)
        for step in 1...13 { quiet.record(count: 8, at: t0 + 130 + Double(step) * 10) }
        check("and once that is two minutes old, watched all along, none arrived again",
              quiet.lookupsArrive(at: t0 + 260) == false)
        var early = DNSLookupArrivals()
        early.record(count: 3, at: t0)
        early.record(count: 4, at: t0 + 10)
        check("a lookup in the first seconds ends the check at once", early.lookupsArrive(at: t0 + 10) == true)
        stale.record(count: 901, at: t0 + 3 * 3600 + 10)
        check("but the next rise ten seconds later is", stale.arrivedRecently(at: t0 + 3 * 3600 + 10))
        check("::1 reaches the proxy too",
              VPNStatus.forwardsToProxy(ts, networkResolvers: ["::1"]))
        check("127.0.0.2 does not: the proxy answers on 127.0.0.1 and ::1 only",
              !VPNStatus.forwardsToProxy(ts, networkResolvers: ["127.0.0.2"]))
        var dhcpProxy = onProxy
        dhcpProxy.removeValue(forKey: "Setup:/Network/Service/\(wifi)/DNS")
        dhcpProxy["State:/Network/Service/\(wifi)/DNS"] = ["ServerAddresses": ["127.0.0.1"]]
        check("without a typed server the network's own is used", VPNStatus.networkResolvers(in: dhcpProxy) == ["127.0.0.1"])
        var v6Only = onProxy
        v6Only.removeValue(forKey: VPNStatus.globalIPv4Key)
        v6Only[VPNStatus.globalIPv6Key] = ["PrimaryInterface": "en1", "PrimaryService": wifi]
        check("an IPv6-only network is read the same way", VPNStatus.networkResolvers(in: v6Only) == ["127.0.0.1"])
        var noPrimary = onProxy
        noPrimary.removeValue(forKey: VPNStatus.globalIPv4Key)
        check("with no primary service nothing is claimed", VPNStatus.networkResolvers(in: noPrimary).isEmpty)
        var tunnelPrimary = onProxy
        tunnelPrimary[VPNStatus.globalIPv4Key] = ["PrimaryInterface": "utun4", "PrimaryService": tailscale]
        tunnelPrimary["Setup:/Network/Service/\(tailscale)/DNS"] = ["ServerAddresses": ["127.0.0.1"]]
        check("a VPN as the primary service is not the network underneath",
              VPNStatus.networkResolvers(in: tunnelPrimary).isEmpty)

        // 3. Tailscale without MagicDNS: connected, but DNS stays with Wi-Fi.
        var noDNS = store
        noDNS.removeValue(forKey: "State:/Network/Service/\(tailscale)/DNS")
        noDNS[VPNStatus.globalDNSKey] = ["ServerAddresses": ["192.168.1.1"], "__CONFIGURATION_ID__": "Default: 0"]
        let plain = VPNStatus.connectedVPNs(in: noDNS)
        check("a VPN without DNS is still listed", plain.count == 1 && plain.first?.handlesAllLookups == false)
        check("and nothing is claimed about DNS", VPNStatus.dnsSummary(plain, routesThroughProxy: false) == nil)

        // 4. Disconnected: macOS removes the address entries, the VPN entry stays.
        var down = store
        down.removeValue(forKey: "State:/Network/Service/\(tailscale)/IPv4")
        down[VPNStatus.globalDNSKey] = ["ServerAddresses": ["192.168.1.1"], "__CONFIGURATION_ID__": "Default: 0"]
        check("a VPN with no tunnel interface is not connected", VPNStatus.connectedVPNs(in: down).isEmpty)

        // 5. Split DNS (a WireGuard work tunnel for one domain), Mac pointed at FreeFirewall.
        var split = base()
        let wg = "A1B2C3D4-0000-4000-8000-00000000AAAA"
        split["State:/Network/Service/\(wg)/VPN"] = ["Status": 1]
        split["State:/Network/Service/\(wg)/IPv6"] = ["InterfaceName": "utun6", "Addresses": ["fd00:1::2"]]
        split["State:/Network/Service/\(wg)/DNS"] = ["ServerAddresses": ["10.8.0.1"], "SupplementalMatchDomains": ["corp.example.", "git.example"]]
        split["Setup:/Network/Service/\(wg)"] = ["UserDefinedName": "Work"]
        split[VPNStatus.globalDNSKey] = ["ServerAddresses": ["127.0.0.1"], "__CONFIGURATION_ID__": "Default: 0"]
        let work = VPNStatus.connectedVPNs(in: split)
        check("an IPv6-only tunnel is found", work.first?.interface == "utun6")
        check("a split-DNS VPN does not take every lookup", work.first?.handlesAllLookups == false)
        check("its match domains are cleaned", work.first?.matchDomains == ["corp.example", "git.example"])
        check("the DNS line names the domains that bypass FreeFirewall",
              VPNStatus.dnsSummary(work, routesThroughProxy: true)
                == "Lookups for corp.example, git.example go to Work, so FreeFirewall's DNS blocking doesn't apply to those names.")
        check("with the Mac not pointed at FreeFirewall a split-DNS VPN owns no DNS, so the general advice stays",
              VPNStatus.dnsOwner(work) == nil)
        check("and the domain sentence is still there to add to it",
              VPNStatus.dnsSummary(work, routesThroughProxy: false)?.hasPrefix("Lookups for corp.example") == true)

        // 5b. A split-DNS VPN that pushes the resolver the user set anyway
        //     doesn't take every lookup, and two split VPNs are both named.
        var sameResolver = split
        sameResolver["State:/Network/Service/\(wg)/DNS"] = ["ServerAddresses": ["1.1.1.1"], "SupplementalMatchDomains": ["corp.example"]]
        sameResolver[VPNStatus.globalDNSKey] = ["ServerAddresses": ["1.1.1.1"], "__CONFIGURATION_ID__": "Default: 0"]
        check("a split-DNS VPN with the user's own resolver does not own DNS",
              VPNStatus.dnsOwner(VPNStatus.connectedVPNs(in: sameResolver)) == nil)
        var twoSplit = split
        let wg2 = "A1B2C3D4-0000-4000-8000-00000000CCCC"
        twoSplit["State:/Network/Service/\(wg2)/VPN"] = ["Status": 1]
        twoSplit["State:/Network/Service/\(wg2)/IPv4"] = ["InterfaceName": "utun8"]
        twoSplit["State:/Network/Service/\(wg2)/DNS"] = ["ServerAddresses": ["10.9.0.1"], "SupplementalMatchDomains": ["lab.example"]]
        twoSplit["Setup:/Network/Service/\(wg2)"] = ["UserDefinedName": "Lab"]
        let twoLine = VPNStatus.dnsSummary(VPNStatus.connectedVPNs(in: twoSplit), routesThroughProxy: true) ?? ""
        check("two split-DNS VPNs are both named", twoLine.contains("go to Work") && twoLine.contains("lab.example go to Lab"))

        // 6. A full-tunnel VPN app with no name set and its own resolver,
        //    while the user had set the Mac's DNS to FreeFirewall: the VPN wins.
        var full = base()
        let app = "B1B2C3D4-0000-4000-8000-00000000BBBB"
        full["State:/Network/Service/\(app)/VPN"] = ["Status": 1]
        full["State:/Network/Service/\(app)/IPv4"] = ["InterfaceName": "utun7", "Addresses": ["10.64.0.5"]]
        full["State:/Network/Service/\(app)/DNS"] = ["ServerAddresses": ["10.64.0.1"]]
        full[VPNStatus.globalDNSKey] = ["ServerAddresses": ["10.64.0.1"], "__CONFIGURATION_ID__": "Default: \(app) 0"]
        let unnamed = VPNStatus.connectedVPNs(in: full)
        check("an unnamed VPN is called A VPN", unnamed.first?.displayName == "A VPN")
        check("a VPN whose service made the global DNS takes every lookup", unnamed.first?.handlesAllLookups == true)
        let unnamedDNS = VPNStatus.dnsSummary(unnamed, routesThroughProxy: false) ?? ""
        check("the generic DNS advice is used for a VPN that isn't Tailscale",
              unnamedDNS.hasPrefix("A VPN is handling DNS right now (10.64.0.1)") && unnamedDNS.contains("in its settings"))
        check("a VPN that isn't Tailscale is not assumed to pass lookups on to FreeFirewall",
              !VPNStatus.forwardsToProxy(unnamed, networkResolvers: ["127.0.0.1"])
                && VPNStatus.dnsSummary(unnamed, routesThroughProxy: false, networkResolvers: ["127.0.0.1"]) == unnamedDNS)
        check("once lookups reach FreeFirewall, a full-DNS VPN gets no DNS warning",
              VPNStatus.dnsSummary(unnamed, routesThroughProxy: true) == nil)

        // 7. Two VPNs.
        var both = store
        both["State:/Network/Service/\(app)/VPN"] = ["Status": 1]
        both["State:/Network/Service/\(app)/IPv4"] = ["InterfaceName": "utun7"]
        check("two connected VPNs are both listed", VPNStatus.connectedVPNs(in: both).count == 2)
        check("and counted in the rules line", VPNStatus.rulesSummary(VPNStatus.connectedVPNs(in: both))?.hasPrefix("2 VPNs are connected.") == true)

        // 8. A client that manages its own service publishes no VPN entry
        //    and no name (captured from a Mac running Cloudflare WARP): it is
        //    still a connected VPN, named by its service id, and since it
        //    takes every lookup the DNS line says so (#424).
        var warp = base()
        warp["State:/Network/Service/CloudflareWARP/IPv4"] = ["Addresses": ["100.96.0.7"], "InterfaceName": "utun0",
                                                             "Router": "100.96.0.7", "ServerAddress": "127.0.0.1"]
        warp["State:/Network/Service/CloudflareWARP/IPv6"] = ["Addresses": ["2606:4700:cf1:1000::3"], "InterfaceName": "utun0"]
        warp["State:/Network/Service/CloudflareWARP/DNS"] = ["ServerAddresses": ["127.0.2.2", "127.0.2.3"]]
        warp[VPNStatus.globalDNSKey] = ["ServerAddresses": ["127.0.2.2", "127.0.2.3"], "__CONFIGURATION_ID__": "Default: \(wifi) 0"]
        let warpVPNs = VPNStatus.connectedVPNs(in: warp)
        check("a VPN with no VPN entry is found by its tunnel interface", warpVPNs.count == 1 && warpVPNs.first?.interface == "utun0")
        check("and named by its service id", warpVPNs.first?.displayName == "CloudflareWARP")
        check("it takes every lookup, so the DNS line says so with the existing wording",
              VPNStatus.dnsSummary(warpVPNs, routesThroughProxy: false)?
                .hasPrefix("CloudflareWARP is handling DNS right now (127.0.2.2, 127.0.2.3), so FreeFirewall's DNS blocking") == true)
        check("and nothing is said once lookups reach FreeFirewall (#437 unchanged)",
              VPNStatus.dnsSummary(warpVPNs, routesThroughProxy: true) == nil)
        var system = base()
        system["State:/Network/Service/4DAA5319-454E-423E-92BE-08397A803896/IPv6"] =
            ["Addresses": ["fe80::fa3c:ff39:8a64:888e%utun1"], "InterfaceName": "utun1", "Router": "fe80::"]
        check("a link-local-only system tunnel is not a VPN", VPNStatus.connectedVPNs(in: system).isEmpty)
        var plainInterface = base()
        plainInterface["State:/Network/Service/ABCD/IPv4"] = ["Addresses": ["10.0.0.5"], "InterfaceName": "en5"]
        check("a service on an ordinary interface is not a VPN", VPNStatus.connectedVPNs(in: plainInterface).isEmpty)
        var uuidNamed = base()
        uuidNamed["State:/Network/Service/4DAA5319-454E-423E-92BE-08397A803896/IPv4"] = ["Addresses": ["10.64.0.2"], "InterfaceName": "utun3"]
        let uuidVPNs = VPNStatus.connectedVPNs(in: uuidNamed)
        check("a nameless tunnel service with a UUID id is listed but not named by the UUID",
              uuidVPNs.count == 1 && uuidVPNs.first?.name == nil)
        var disconnected = base()
        disconnected["State:/Network/Service/CloudflareWARP/DNS"] = ["ServerAddresses": ["127.0.2.2"]]
        check("a service with no address entry (disconnected) is not listed", VPNStatus.connectedVPNs(in: disconnected).isEmpty)

        if failures > 0 {
            print("vpn status harness: \(failures) FAILURES")
            exit(1)
        }
        print("vpn status harness: PASS (all checks)")
    }
}
SWIFT

# The arrival check only sees lookups when the app keeps fetching the helper's
# status: once connected, the helper poll stops asking, so the DNS tab has to.
settings="$ROOT/Sources/GUI/Views/SettingsView.swift"
tab="$(awk '/private var dnsTab: some View/,/static let dnsStatusInterval/' "$settings")"
if ! grep -q 'state.helper.refreshStatus()' <<<"$tab" || ! grep -q 'while !Task.isCancelled' <<<"$tab"; then
  echo "vpn status harness: FAIL the DNS tab no longer refreshes the helper's status while it is open"
  exit 1
fi

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift"
"$TMP/run"
