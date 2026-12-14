import Foundation

/// A VPN that is connected right now, and what it does to name lookups (#424).
///
/// Read from the system's network state rather than guessed from interface
/// names alone: a VPN set up through macOS (Tailscale, WireGuard and the VPN
/// apps built on Network Extension) is a network
/// service with a `VPN` entry and, once connected, an interface. A client
/// that manages its own service (Cloudflare WARP) publishes no `VPN` entry
/// and is found by a routable address on a tunnel interface. An `utun`
/// interface on its own is not a VPN: macOS opens several for iCloud Private
/// Relay, Back to My Mac leftovers and Continuity.
public struct ActiveVPN: Equatable, Sendable {
    /// The name the VPN gave its service ("Tailscale"), or, for a service
    /// with no `VPN` entry and no name, its readable service id
    /// ("CloudflareWARP"). Nil when neither names it.
    public let name: String?
    /// The tunnel interface, for example `utun4`.
    public let interface: String
    /// The DNS servers the VPN asks macOS to use.
    public let dnsServers: [String]
    /// The domains whose lookups the VPN takes, when it takes only some.
    public let matchDomains: [String]
    /// True when the VPN's DNS servers are the ones macOS uses for every
    /// lookup that no more specific domain claims.
    public let handlesAllLookups: Bool

    public init(name: String?, interface: String, dnsServers: [String], matchDomains: [String], handlesAllLookups: Bool) {
        self.name = name
        self.interface = interface
        self.dnsServers = dnsServers
        self.matchDomains = matchDomains
        self.handlesAllLookups = handlesAllLookups
    }

    /// "Tailscale", or "A VPN" when the VPN set no name.
    public var displayName: String {
        guard let name = name?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else { return String(localized: "A VPN") }
        return name
    }

    /// True when some or all lookups go to this VPN's DNS servers.
    public var handlesSomeLookups: Bool {
        !dnsServers.isEmpty && (handlesAllLookups || !matchDomains.isEmpty)
    }
}

public enum VPNStatus {
    /// The keys `connectedVPNs(in:)` reads, as SCDynamicStore patterns.
    public static let storePatterns = [
        "State:/Network/Service/[^/]+/VPN",
        "State:/Network/Service/[^/]+/IPv4",
        "State:/Network/Service/[^/]+/IPv6",
        "State:/Network/Service/[^/]+/DNS",
        "Setup:/Network/Service/[^/]+",
        "Setup:/Network/Service/[^/]+/DNS",
    ]
    public static let globalDNSKey = "State:/Network/Global/DNS"
    /// Name the service the Mac reaches the internet through.
    public static let globalIPv4Key = "State:/Network/Global/IPv4"
    public static let globalIPv6Key = "State:/Network/Global/IPv6"
    /// Every single key `networkResolvers(in:)` and `connectedVPNs(in:)` read.
    public static let globalKeys = [globalDNSKey, globalIPv4Key, globalIPv6Key]

    /// The VPNs connected in a snapshot of the dynamic store, keyed as the
    /// store keys them (`State:/Network/Service/<id>/VPN` and so on), plus
    /// `State:/Network/Global/DNS`. Pure, so it is tested with the store
    /// contents of real VPNs.
    ///
    /// A service counts as a connected VPN when it has a `VPN` entry and an
    /// IPv4 or IPv6 entry naming its interface: macOS writes the address
    /// entries only while the tunnel is up. Some VPN clients (Network
    /// Extension apps that manage their own service) publish no `VPN` entry;
    /// a service whose address entry names a tunnel interface (`utun`,
    /// `ipsec`, `ppp`) with a routable address counts too. Link-local-only
    /// tunnels that macOS keeps for its own services do not. The VPN takes
    /// all lookups when the global DNS configuration came from it, or when
    /// its servers are the global servers.
    public static func connectedVPNs(in store: [String: Any]) -> [ActiveVPN] {
        let globalDNS = store[globalDNSKey] as? [String: Any]
        let globalServers = Set((globalDNS?["ServerAddresses"] as? [String]) ?? [])
        let globalSource = (globalDNS?["__CONFIGURATION_ID__"] as? String) ?? ""

        var result: [ActiveVPN] = []
        let serviceIDs = Set(store.keys.compactMap { serviceID(of: $0, suffix: "/VPN") })
            .union(store.keys.compactMap { key in
                for suffix in ["/IPv4", "/IPv6"] {
                    if let id = serviceID(of: key, suffix: suffix), isTunnelAddressEntry(store[key]) { return id }
                }
                return nil
            })
        for serviceID in serviceIDs.sorted() {
            let base = "State:/Network/Service/\(serviceID)"
            let interface = interfaceName(store["\(base)/IPv4"]) ?? interfaceName(store["\(base)/IPv6"])
            guard let interface else { continue }
            let setup = store["Setup:/Network/Service/\(serviceID)"] as? [String: Any]
            let dns = store["\(base)/DNS"] as? [String: Any]
            let servers = (dns?["ServerAddresses"] as? [String]) ?? []
            let rawMatch = (dns?["SupplementalMatchDomains"] as? [String] ?? [])
                .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: ". ")) }
            // An empty match domain is the VPN claiming the default resolver,
            // as Tailscale does with MagicDNS on.
            let claimsDefault = rawMatch.contains("")
            let match = rawMatch.filter { !$0.isEmpty }
            let fromThisService = !globalSource.isEmpty && globalSource.contains(serviceID)
            // Same servers only counts for a VPN that claims no domains or
            // the default resolver: a split-DNS VPN may push the very
            // resolver the user set anyway.
            let sameServers = (match.isEmpty || claimsDefault) && !servers.isEmpty && !globalServers.isEmpty
                && globalServers.isSubset(of: Set(servers))
            // A client that manages its own service often sets no name; its
            // service id is chosen to be readable, so it names it. A UUID id
            // means nothing to the user, so that one stays unnamed.
            let readableID = UUID(uuidString: serviceID) == nil ? serviceID : nil
            let name = (setup?["UserDefinedName"] as? String) ?? (store["\(base)/VPN"] == nil ? readableID : nil)
            result.append(ActiveVPN(name: name,
                                    interface: interface,
                                    dnsServers: servers,
                                    matchDomains: match,
                                    handlesAllLookups: !servers.isEmpty && (fromThisService || sameServers)))
        }
        return result
    }

    /// The DNS servers of the network the Mac reaches the internet through
    /// (Wi-Fi, Ethernet), as set in System Settings or handed out by the
    /// network, whatever a VPN put in front of them. Empty when that can't be
    /// told, or when the primary service is itself a VPN.
    ///
    /// This is what Tailscale forwards names outside the tailnet to when
    /// MagicDNS takes every lookup (#437): its resolver at 100.100.100.100
    /// reads the default route interface's DNS servers and sends every
    /// lookup it can't answer itself there.
    public static func networkResolvers(in store: [String: Any]) -> [String] {
        for key in [globalIPv4Key, globalIPv6Key] {
            guard let id = (store[key] as? [String: Any])?["PrimaryService"] as? String,
                  !id.isEmpty, !id.contains("/") else { continue }
            if store["State:/Network/Service/\(id)/VPN"] != nil { return [] }
            // A server typed in System Settings is kept in Setup and wins
            // over the one the network hands out, which is kept in State.
            let manual = (store["Setup:/Network/Service/\(id)/DNS"] as? [String: Any])?["ServerAddresses"] as? [String] ?? []
            if !manual.isEmpty { return manual }
            return (store["State:/Network/Service/\(id)/DNS"] as? [String: Any])?["ServerAddresses"] as? [String] ?? []
        }
        return []
    }

    private static func serviceID(of key: String, suffix: String) -> String? {
        let prefix = "State:/Network/Service/"
        guard key.hasPrefix(prefix), key.hasSuffix(suffix) else { return nil }
        let id = key.dropFirst(prefix.count).dropLast(suffix.count)
        return id.isEmpty || id.contains("/") ? nil : String(id)
    }

    /// An address entry naming a tunnel interface with an address that is
    /// not link-local, loopback or unspecified.
    private static func isTunnelAddressEntry(_ value: Any?) -> Bool {
        guard let name = interfaceName(value),
              ["utun", "ipsec", "ppp"].contains(where: { prefix in
                  name.hasPrefix(prefix) && name.count > prefix.count && name.dropFirst(prefix.count).allSatisfy(\.isNumber)
              }),
              let addresses = (value as? [String: Any])?["Addresses"] as? [String] else { return false }
        return addresses.contains { address in
            let bare = address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
            var v4 = in_addr()
            if bare.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                let first = UInt32(bigEndian: v4.s_addr) >> 24
                let second = (UInt32(bigEndian: v4.s_addr) >> 16) & 0xFF
                return first != 0 && first != 127 && !(first == 169 && second == 254)
            }
            var v6 = in6_addr()
            guard bare.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else { return false }
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            let linkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
            let loopbackOrUnspecified = bytes.dropLast().allSatisfy { $0 == 0 }
            return !linkLocal && !loopbackOrUnspecified
        }
    }

    private static func interfaceName(_ value: Any?) -> String? {
        guard let entry = value as? [String: Any],
              let name = entry["InterfaceName"] as? String, !name.isEmpty else { return nil }
        return name
    }

    // MARK: - What it means for FreeFirewall

    /// The VPN whose DNS takes every lookup, if any.
    public static func dnsOwner(_ vpns: [ActiveVPN]) -> ActiveVPN? {
        vpns.first { $0.handlesAllLookups }
    }

    /// One plain sentence on what the connected VPNs mean for FreeFirewall's
    /// rules, or nil when none is connected. Per-app rules are enforced by the
    /// content filter on each app's own connection, before macOS picks the
    /// interface it leaves by, so they hold inside the tunnel too.
    public static func rulesSummary(_ vpns: [ActiveVPN]) -> String? {
        guard let first = vpns.first else { return nil }
        if vpns.count == 1 {
            return String(localized: "\(first.displayName) is connected. Your rules still apply to every app's connections through the tunnel. If the VPN stops connecting while FreeFirewall is on, check that neither the VPN app nor its network extension is denied in Rules.")
        }
        return String(localized: "\(vpns.count) VPNs are connected. Your rules still apply to every app's connections through the tunnel. If the VPN stops connecting while FreeFirewall is on, check that neither the VPN app nor its network extension is denied in Rules.")
    }

    /// True when Tailscale takes every lookup but passes the ones outside
    /// the tailnet on to FreeFirewall's DNS proxy, because the network's own
    /// DNS server (`networkResolvers`) is the proxy (#437). Tailscale's
    /// resolver forwards to the DNS servers the Mac had before it, loopback
    /// included, unless the tailnet's admin console overrides local DNS.
    ///
    /// Every one of the network's servers must be the proxy: Tailscale asks
    /// all of them and takes the first answer, so a second, outside resolver
    /// would answer names FreeFirewall blocks.
    ///
    /// This is only what the settings say. Whether lookups really arrive is
    /// told by `DNSLookupArrivals`: a tailnet whose admin console overrides
    /// local DNS, or an exit node, sends them elsewhere with the same
    /// settings.
    public static func forwardsToProxy(_ vpns: [ActiveVPN], networkResolvers: [String]) -> Bool {
        guard let owner = dnsOwner(vpns), isTailscale(owner), !networkResolvers.isEmpty else { return false }
        return networkResolvers.allSatisfy(DNSProxyAddress.reachesProxy)
    }

    /// What the connected VPNs mean for FreeFirewall's DNS protection, or nil
    /// when no VPN handles any lookups. `routesThroughProxy` is whether the
    /// Mac's lookups reach FreeFirewall's DNS proxy right now; `networkResolvers`
    /// are the DNS servers of the network underneath the VPN.
    /// `lookupsArrive` is whether the proxy has received lookups lately. It is a
    /// sign, not proof, that Tailscale passes them on: a lookup sent straight
    /// to 127.0.0.1 counts too, so the text never claims more than that. nil
    /// means FreeFirewall hasn't watched the count yet (`DNSLookupArrivals`), so
    /// the text says it is still checking rather than that nothing arrived.
    public static func dnsSummary(_ vpns: [ActiveVPN], routesThroughProxy: Bool, networkResolvers: [String] = [],
                                  lookupsArrive: Bool? = false) -> String? {
        if let owner = dnsOwner(vpns), !routesThroughProxy, forwardsToProxy(vpns, networkResolvers: networkResolvers) {
            let servers = owner.dnsServers.joined(separator: ", ")
            guard let lookupsArrive else {
                return String(localized: "\(owner.displayName) is handling DNS right now (\(servers)). It answers names in your tailnet itself and should pass every other lookup on to FreeFirewall, this Mac's DNS server. FreeFirewall is still checking whether lookups reach it. That takes a few seconds when they do and two minutes when they don't.")
            }
            if lookupsArrive {
                return String(localized: "\(owner.displayName) is handling DNS right now (\(servers)). It answers names in your tailnet itself and should pass every other lookup on to FreeFirewall. Lookups are reaching FreeFirewall, so that looks to be working, though FreeFirewall can't tell who sent them. Insights shows which names arrive.")
            }
            return String(localized: "\(owner.displayName) is handling DNS right now (\(servers)). This Mac's DNS server is FreeFirewall, but no lookups have reached it in the last two minutes, so your tailnet's DNS settings or an exit node are probably sending them elsewhere and FreeFirewall's DNS blocking doesn't apply. Check the exit node in the Tailscale menu and Override DNS servers in the Tailscale admin console.")
        }
        if let owner = dnsOwner(vpns), !routesThroughProxy {
            let servers = owner.dnsServers.joined(separator: ", ")
            var text = String(localized: "\(owner.displayName) is handling DNS right now (\(servers)), so FreeFirewall's DNS blocking and upstream don't apply while it is connected.")
            if isTailscale(owner) {
                text += " " + String(localized: "To use FreeFirewall's DNS while it is connected, turn off Use Tailscale DNS Settings in the Tailscale menu, then set this Mac's DNS server to 127.0.0.1 if it isn't already.")
            } else {
                text += " " + String(localized: "To use FreeFirewall's DNS while it is connected, turn off the VPN's own DNS in its settings, if it has that option, then set this Mac's DNS server to 127.0.0.1 if it isn't already.")
            }
            return text
        }
        let split = vpns.filter { !$0.handlesAllLookups && $0.handlesSomeLookups }
        guard !split.isEmpty else { return nil }
        return split.map { vpn in
            let domains = vpn.matchDomains.prefix(3).joined(separator: ", ")
            if vpn.matchDomains.count > 3 {
                let more = vpn.matchDomains.count - 3
                return String(localized: "Lookups for \(domains) and \(more) more go to \(vpn.displayName), so FreeFirewall's DNS blocking doesn't apply to those names.")
            }
            return String(localized: "Lookups for \(domains) go to \(vpn.displayName), so FreeFirewall's DNS blocking doesn't apply to those names.")
        }.joined(separator: " ")
    }

    /// Tailscale names its service "Tailscale" and serves MagicDNS from
    /// 100.100.100.100.
    public static func isTailscale(_ vpn: ActiveVPN) -> Bool {
        vpn.name?.lowercased().contains("tailscale") == true || vpn.dnsServers.contains("100.100.100.100")
    }
}

/// Whether lookups have reached the DNS proxy lately, from the running count
/// the helper reports with every status (#437). The settings only say where
/// Tailscale should send lookups; arriving lookups are a sign that it does.
public struct DNSLookupArrivals: Equatable, Sendable {
    /// How long one arrival counts as "lately".
    public static let window: TimeInterval = 120

    private var lastCount: Int?
    private var lastReading: Date?
    /// When FreeFirewall started watching the count without a break: the first
    /// reading, or the first after a restarted proxy or a gap longer than the
    /// window. Until it has watched for the whole window it can't say that
    /// nothing arrived in it (#729).
    private var watchingSince: Date?
    public private(set) var lastArrival: Date?

    public init() {}

    /// Takes the count from one status. A count that went up means lookups
    /// arrived since the previous status. A lower count is a restarted proxy
    /// and only becomes the new baseline; nil (an older helper) forgets it.
    /// A rise only counts when the previous reading is inside the window:
    /// statuses come rarely while the DNS tab is closed, so a rise since a
    /// reading hours ago says nothing about lookups arriving now.
    public mutating func record(count: Int?, at now: Date) {
        guard let count else {
            lastCount = nil; lastReading = nil; lastArrival = nil; watchingSince = nil; return
        }
        if let lastCount, let lastReading, count >= lastCount,
           now.timeIntervalSince(lastReading) <= Self.window {
            if count > lastCount { lastArrival = now }
        } else {
            // The first reading, a restarted proxy's lower count, or one
            // after a long gap: a new baseline, watched from now on.
            watchingSince = now
        }
        lastCount = count
        lastReading = now
    }

    public func arrivedRecently(at now: Date) -> Bool {
        guard let lastArrival else { return false }
        return now.timeIntervalSince(lastArrival) <= Self.window
    }

    /// True when lookups arrived lately, false when FreeFirewall watched the
    /// count for the whole window and none did, nil while it is still
    /// checking: for the first two minutes after launch, a restarted proxy
    /// or a long gap between statuses, and when the last reading is older
    /// than the window (#729). A lookup arriving ends the check at once.
    public func lookupsArrive(at now: Date) -> Bool? {
        if arrivedRecently(at: now) { return true }
        guard let watchingSince, let lastReading,
              now.timeIntervalSince(lastReading) <= Self.window,
              lastReading.timeIntervalSince(watchingSince) >= Self.window else { return nil }
        return false
    }
}
