import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

fileprivate struct PreparedIPv6Address: Equatable, Sendable {
    let upper: UInt64
    let lower: UInt64
}

fileprivate struct PreparedIPv6Network: Sendable {
    let upper: UInt64
    let lower: UInt64
    let upperMask: UInt64
    let lowerMask: UInt64

    init(address: PreparedIPv6Address, prefix: Int) {
        if prefix == 0 {
            upperMask = 0
            lowerMask = 0
        } else if prefix < 64 {
            upperMask = UInt64.max << (64 - prefix)
            lowerMask = 0
        } else if prefix == 64 {
            upperMask = UInt64.max
            lowerMask = 0
        } else {
            upperMask = UInt64.max
            lowerMask = UInt64.max << (128 - prefix)
        }
        upper = address.upper & upperMask
        lower = address.lower & lowerMask
    }

    func contains(_ address: PreparedIPv6Address) -> Bool {
        address.upper & upperMask == upper && address.lower & lowerMask == lower
    }
}

fileprivate func parsePreparedIPv6Address(_ raw: String) -> PreparedIPv6Address? {
    let literal = raw.prefix { $0 != "%" }
    guard !literal.isEmpty else { return nil }
    var address = in6_addr()
    guard String(literal).withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else { return nil }
    return withUnsafeBytes(of: &address) { bytes in
        var upper: UInt64 = 0
        var lower: UInt64 = 0
        for index in 0..<8 { upper = (upper << 8) | UInt64(bytes[index]) }
        for index in 8..<16 { lower = (lower << 8) | UInt64(bytes[index]) }
        return PreparedIPv6Address(upper: upper, lower: lower)
    }
}

fileprivate func parsePreparedIPv4Address(_ raw: String) -> UInt32? {
    let octets = raw.split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4 else { return nil }
    var address: UInt32 = 0
    for octet in octets {
        guard !octet.isEmpty,
              octet.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
              octet.count == 1 || octet.first != "0",
              let value = UInt32(octet), value < 256 else { return nil }
        address = (address << 8) | value
    }
    return address
}

/// DNS names are case-insensitive (RFC 4343): `API.Example.com` and
/// `api.example.com` are one destination (#198). Rule hosts keep the case
/// they were typed in and the DNS proxy lowercases every query name, so both
/// sides are compared in lower case. A host that is already lower case, the
/// usual one, is returned as is without allocating.
///
/// A final root dot names the same host too: `blocked.example.com.` is the
/// fully qualified spelling of `blocked.example.com`, and the DNS proxy
/// reports query names without it (#284). One final dot is dropped from both
/// the rule and the flow. A lone "." stays as it is, so it never turns into
/// an empty name that matches flows without a hostname.
fileprivate func lowercasedHostName(_ host: String) -> String {
    var name = host
    if name.utf8.count > 1, name.utf8.last == 46 { name.removeLast() }
    return name.utf8.contains(where: { ($0 >= 65 && $0 <= 90) || $0 >= 128 }) ? name.lowercased() : name
}

fileprivate struct PreparedConnectionAddress: Sendable {
    let ipv4: UInt32?
    let ipv6: PreparedIPv6Address?
    /// The flow's hostname in lower case, worked out once per verdict.
    let host: String

    init(_ raw: String, host: String, needsIPv4: Bool, needsIPv6: Bool) {
        ipv4 = needsIPv4 && !raw.contains(":") ? parsePreparedIPv4Address(raw) : nil
        ipv6 = needsIPv6 && raw.contains(":") ? parsePreparedIPv6Address(raw) : nil
        self.host = lowercasedHostName(host)
    }
}

fileprivate enum PreparedHostPattern: Sendable {
    case exact(String)
    case wildcard(base: String, dottedSuffix: String)

    /// `*.example.com` and `.example.com` mean the same thing: the domain and
    /// its subdomains. The suffix must start at a label boundary, so
    /// `notexample.com` never matches (#199).
    init(_ typed: String) {
        let raw = lowercasedHostName(typed)
        if let base = domainPatternBase(raw) {
            self = .wildcard(base: base, dottedSuffix: "." + base)
        } else {
            self = .exact(raw)
        }
    }

    /// `host` must already be lower case (`PreparedConnectionAddress.host`).
    func matches(_ host: String) -> Bool {
        switch self {
        case .exact(let value):
            return host == value
        case .wildcard(let base, let dottedSuffix):
            return host == base || host.hasSuffix(dottedSuffix)
        }
    }
}

/// The domain a `*.example.com` or `.example.com` host pattern covers, or nil
/// for an exact host.
fileprivate func domainPatternBase(_ pattern: String) -> String? {
    if pattern.hasPrefix("*.") { return String(pattern.dropFirst(2)) }
    if pattern.hasPrefix(".") { return String(pattern.dropFirst()) }
    return nil
}

fileprivate struct PreparedIPPattern: Sendable {
    fileprivate enum Comparison: Sendable {
        case exactOnly
        case wildcard(String)
        case ipv6Literal(PreparedIPv6Address)
        case ipv4CIDR(network: UInt32, mask: UInt32)
        case ipv6CIDR(PreparedIPv6Network)
    }

    let raw: String
    let comparison: Comparison

    init(_ raw: String) {
        self.raw = raw

        if raw.contains("/") {
            let parts = raw.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty,
                  parts[1].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else {
                comparison = .exactOnly
                return
            }
            let network = String(parts[0])
            if network.contains(":") {
                guard let bits = Int(parts[1]), (0...128).contains(bits),
                      let address = parsePreparedIPv6Address(network) else {
                    comparison = .exactOnly
                    return
                }
                comparison = .ipv6CIDR(PreparedIPv6Network(address: address, prefix: bits))
            } else {
                guard let bits = Int(parts[1]), (0...32).contains(bits),
                      let address = parsePreparedIPv4Address(network) else {
                    comparison = .exactOnly
                    return
                }
                let mask: UInt32 = bits == 0 ? 0 : UInt32.max << (32 - bits)
                comparison = .ipv4CIDR(network: address & mask, mask: mask)
            }
            return
        }

        if raw.contains(":") {
            comparison = parsePreparedIPv6Address(raw).map(Comparison.ipv6Literal) ?? .exactOnly
        } else if raw.hasSuffix(".*") {
            comparison = .wildcard(String(raw.dropLast(2)) + ".")
        } else {
            comparison = .exactOnly
        }
    }

    var needsIPv4: Bool {
        if case .ipv4CIDR = comparison { return true }
        return false
    }

    var needsIPv6: Bool {
        switch comparison {
        case .ipv6Literal, .ipv6CIDR: return true
        default: return false
        }
    }

    func matches(rawIP: String, parsed: PreparedConnectionAddress) -> Bool {
        if raw == rawIP { return true }
        switch comparison {
        case .exactOnly:
            return false
        case .wildcard(let prefix):
            return rawIP.hasPrefix(prefix)
        case .ipv6Literal(let expected):
            return parsed.ipv6 == expected
        case .ipv4CIDR(let network, let mask):
            guard let address = parsed.ipv4 else { return false }
            return address & mask == network
        case .ipv6CIDR(let network):
            guard let address = parsed.ipv6 else { return false }
            return network.contains(address)
        }
    }
}

/// A rule's path covers the process at that path and everything inside it,
/// such as the helpers in an app bundle. It is compared as a path, not as a
/// string prefix: a rule for /usr/local/bin/node must not also match
/// /usr/local/bin/nodemon, nor /usr/bin/ssh match /usr/bin/ssh-agent (#158).
func processPathCovers(_ rulePath: String, _ processPath: String) -> Bool {
    guard processPath.hasPrefix(rulePath) else { return false }
    if rulePath.hasSuffix("/") { return true }
    let rest = processPath.dropFirst(rulePath.count)
    return rest.isEmpty || rest.first == "/"
}

/// Where an app has to be on disk for a rule to cover it (#291). A rule that
/// names a path covers only what is at that path: a copy of the app in another
/// folder runs from another path and is not covered, so a deny made by
/// choosing an app stops at its folder. A rule with only a bundle id covers
/// the app wherever it is. The Rules page says which one a rule is.
public enum RuleLocationCoverage: Sendable, Equatable {
    /// An app bundle or folder: what is inside it, nothing outside it.
    case insideFolder
    /// Whatever is at one path: a program, or a folder named without its
    /// trailing slash, which the matcher also treats as covering its contents.
    case thisPath
    /// The bundle id, in any folder.
    case anyFolder
}

extension Rule {
    /// An address or CIDR in the hostname field of a rule that has no
    /// address of its own (#307). The rule editor and the CLI accept one
    /// there, and the pf anchor writes it as the address, so the matcher
    /// compares it with the flow's address too. Otherwise a flow to that
    /// address that macOS reports under a name would slip past the rule in
    /// the Network Extension while pf still applied it.
    public var addressInHostField: String? {
        guard (remoteIP ?? "").isEmpty, let host = remoteHost, !host.isEmpty else { return nil }
        switch PFHostValidator.kind(for: host) {
        case .ip, .cidr: return host
        case .hostname, nil: return nil
        }
    }

    /// Where the rule's app has to be for the rule to cover it, or nil for a
    /// rule that names no app.
    public var locationCoverage: RuleLocationCoverage? {
        if let path = processPath, !path.isEmpty {
            return path.hasSuffix("/") || path.hasSuffix(".app") ? .insideFolder : .thisPath
        }
        if let bundleId = processBundleId, !bundleId.isEmpty { return .anyFolder }
        return nil
    }

    /// The matcher knows an app only by its bundle id or path. A rule that
    /// carries nothing but a name reads as "this app" and matches every app
    /// (#157), so ingest refuses it while it is enabled and the Rules list
    /// flags the ones already stored. A rule remembered from a DNS alert is
    /// the exception: its name says where it came from, and covering every
    /// app is what it means.
    public var namesAppOnlyByName: Bool {
        guard (processBundleId ?? "").isEmpty, (processPath ?? "").isEmpty,
              let name = processName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty else { return false }
        return name != Connection.dnsLookupProcessName
    }

    /// Why an enabled name-only rule may not enter the policy. A disabled one
    /// matches nothing, and refusing it would stop the user from turning an
    /// existing one off.
    public var nameOnlyRejectionReason: String? {
        guard enabled, namesAppOnlyByName else { return nil }
        return String(localized: "the rule for \u{201C}\(processName ?? "")\u{201D} names the app only by its name. FreeFirewall matches apps by path or bundle id, so this rule would apply to every app. Add the rule again for the app, or keep this one turned off")
    }
}

/// A rule's bundle id matches the signed one (#351). A deny rule also matches
/// the id an unsigned Info.plist claims: a fake id can get a binary blocked,
/// never let through, so a user's deny keeps blocking an unsigned app. An ask
/// rule matched only by the claimed id can only make a verdict stricter: it
/// turns an allow into an ask, never a deny into one (see
/// `RuleMatcher.explainedDecision`). A rule that also names a path matches the
/// claimed id whatever its action: the path already pins the binary, so it is
/// never broader than the same rule without a bundle id. Rules made from
/// alerts and the Monitor tree carry both, and an unsigned app keeps them.
///
/// An allow rule with no path also needs the same team to have signed the
/// code as the app it was made for (#364): a Developer ID can sign any
/// identifier, so the id alone does not say whose app it is. A rule that has
/// not recorded a team yet matches by id alone. Whenever a claimed id counts
/// (deny, ask, or a path that pins the binary), so does the id from any team:
/// both can only make the verdict stricter or are already pinned by the path.
fileprivate func bundleIdMatches(_ ruleBundleId: String, team ruleTeam: String?, _ connection: Connection,
                                 trustingClaimed: Bool) -> Bool {
    if trustingClaimed {
        return connection.processBundleId == ruleBundleId || connection.claimedBundleId == ruleBundleId
    }
    guard connection.processBundleId == ruleBundleId else { return false }
    guard let ruleTeam else { return true }
    return connection.processTeamId == ruleTeam
}

/// Whether a rule's port covers a connection's port (#218).
///
/// Port 0 is never a real destination: a connection whose port is not known
/// yet is recorded with 0 (a DNS lookup in the proxy, a flow before its
/// destination is set, ICMP). Read as "no port", a deny rule with nothing but
/// port 0 had no condition left and blocked every connection; compared with
/// the connection's 0, it would still catch all of those. So a deny rule's
/// port 0 matches nothing. An allow or ask rule's port 0 keeps meaning any
/// port, as it always did: the alert dialog saved ping rules that way, and
/// narrowing them would block more than the user asked. Both fail open.
func portMatches(_ rulePort: Int, action: RuleAction, _ connectionPort: Int) -> Bool {
    if rulePort == 0 { return action != .deny }
    return rulePort == connectionPort
}

extension Rule {
    /// The rule matches only some ports: a real port, or a deny rule's port 0,
    /// which matches none (see portMatches).
    public var restrictsPort: Bool {
        guard let remotePort else { return false }
        return remotePort != 0 || action == .deny
    }
}

fileprivate struct PreparedRule: Sendable {
    let action: RuleAction
    let expiresAt: Date?
    let direction: RuleDirection?
    let processBundleId: String?
    let processTeamId: String?
    let processPath: String?
    let remotePort: Int?
    let remoteHost: PreparedHostPattern?
    /// An address or CIDR typed into the hostname field, compared with the
    /// flow's address as well as its host (#307).
    let remoteHostAddress: PreparedIPPattern?
    let remoteIP: PreparedIPPattern?

    init(_ rule: Rule) {
        action = rule.action
        expiresAt = rule.expiresAt
        direction = rule.direction == .any ? nil : rule.direction
        processBundleId = rule.processBundleId.flatMap { $0.isEmpty ? nil : $0 }
        processTeamId = rule.processTeamId.flatMap { $0.isEmpty ? nil : $0 }
        processPath = rule.processPath.flatMap { $0.isEmpty ? nil : $0 }
        // Port 0 is kept, never read as "no port": a deny rule with nothing
        // but port 0 then had no condition left and blocked every
        // connection (#218). See portMatches for how it compares.
        remotePort = rule.remotePort
        remoteHost = rule.remoteHost.flatMap { $0.isEmpty ? nil : PreparedHostPattern($0) }
        remoteHostAddress = rule.addressInHostField.map(PreparedIPPattern.init)
        remoteIP = rule.remoteIP.flatMap { $0.isEmpty ? nil : PreparedIPPattern($0) }
    }

    var needsIPv4: Bool { (remoteIP?.needsIPv4 ?? false) || (remoteHostAddress?.needsIPv4 ?? false) }
    var needsIPv6: Bool { (remoteIP?.needsIPv6 ?? false) || (remoteHostAddress?.needsIPv6 ?? false) }

    func matches(connection: Connection, address: PreparedConnectionAddress) -> Bool {
        matches(connection: connection, address: address,
                trustingClaimedBundleId: action == .deny || processPath != nil)
    }

    /// True when the rule would match if the connection's bundle id were
    /// vouched for: an allow or ask rule that misses only because the id is
    /// claimed by an unsigned Info.plist (#351) or signed by another team than
    /// the rule's (#364).
    func matchesOnlyByClaimedBundleId(connection: Connection, address: PreparedConnectionAddress) -> Bool {
        guard action != .deny, let processBundleId,
              connection.claimedBundleId == processBundleId || connection.processBundleId == processBundleId,
              !bundleIdMatches(processBundleId, team: processTeamId, connection, trustingClaimed: false) else { return false }
        return matches(connection: connection, address: address, trustingClaimedBundleId: true)
    }

    /// True when everything but the bundle id matches, so the flow's bundle
    /// identity alone decides whether this rule applies (#197).
    func matchesApartFromBundleId(connection: Connection, address: PreparedConnectionAddress) -> Bool {
        matches(connection: connection, address: address, trustingClaimedBundleId: false, checkingBundleId: false)
    }

    private func matches(connection: Connection, address: PreparedConnectionAddress,
                         trustingClaimedBundleId: Bool, checkingBundleId: Bool = true) -> Bool {
        if let direction, direction != connection.direction { return false }
        if checkingBundleId, let processBundleId,
           !bundleIdMatches(processBundleId, team: processTeamId, connection,
                            trustingClaimed: trustingClaimedBundleId) { return false }
        if let processPath, !processPathCovers(processPath, connection.processPath) { return false }
        if let remotePort, !portMatches(remotePort, action: action, connection.remotePort) { return false }
        if let remoteHost, !remoteHost.matches(address.host),
           !(remoteHostAddress?.matches(rawIP: connection.remoteIP, parsed: address) ?? false) { return false }
        if let remoteIP, !remoteIP.matches(rawIP: connection.remoteIP, parsed: address) { return false }
        return true
    }
}

/// The enabled rules of one policy snapshot, already in the order the matcher
/// consults them.
///
/// Ordering a rule set is O(n log n) and belongs to the moment a snapshot is
/// applied, not to a verdict. Every new socket flow used to pay two filtered
/// array copies and a full sort before the filter could answer, and that cost
/// grew with the rule count, so a burst of new connections was also the most
/// expensive moment.
public struct PreparedRuleSet: Sendable {
    /// Enabled rules, highest priority first.
    public let ordered: [Rule]
    fileprivate let compiled: [PreparedRule]
    fileprivate let needsIPv4: Bool
    fileprivate let needsIPv6: Bool

    public init(rules: [Rule]) {
        // Which rule wins must never depend on a sort algorithm's tie
        // handling, so equal priorities keep the order the snapshot delivered
        // them in.
        ordered = rules.enumerated()
            .filter { $0.element.enabled }
            .sorted { lhs, rhs in
                lhs.element.priority == rhs.element.priority
                    ? lhs.offset < rhs.offset
                    : lhs.element.priority > rhs.element.priority
            }
            .map { $0.element }
        compiled = ordered.map(PreparedRule.init)
        needsIPv4 = compiled.contains(where: \.needsIPv4)
        needsIPv6 = compiled.contains(where: \.needsIPv6)
    }
}

public struct RuleMatcher: Sendable {
    public init() {}

    /// macOS's system DNS resolver. A flow counts as the resolver's only when
    /// the process that sent it (which can differ from the app the flow is
    /// attributed to, when the resolver works on an app's behalf) is at this
    /// path and its running code passes `systemResolverRequirement`. The path
    /// keeps a signed copy elsewhere out; the signature keeps out anything
    /// else at the path. The extension checks both before vouching.
    public static let systemResolverPath = "/usr/sbin/mDNSResponder"
    public static let systemResolverRequirement = "anchor apple and identifier \"com.apple.mDNSResponder\""

    /// Both conditions above, given the sending process's path and whether
    /// its running code passed the requirement.
    public static func isSystemResolver(senderPath: String, passesRequirement: Bool) -> Bool {
        passesRequirement && senderPath == systemResolverPath
    }

    /// Orders the rule set on every call. A verdict path should hold a
    /// `PreparedRuleSet` and use the overload below instead.
    public func decision(for c: Connection, rules: [Rule], defaultMode: AppMode) -> RuleAction {
        decision(for: c, prepared: PreparedRuleSet(rules: rules), defaultMode: defaultMode)
    }

    public func decision(for c: Connection, prepared: PreparedRuleSet, defaultMode: AppMode) -> RuleAction {
        explainedDecision(for: c, prepared: prepared, defaultMode: defaultMode).action
    }

    /// The decision, plus the allow or ask rule that would have come first had
    /// the connection's bundle id been signed rather than only claimed by its
    /// Info.plist (#351), or signed by the rule's team (#364), so the caller
    /// can say why the user was asked.
    ///
    /// `sentBySystemResolver` is the caller's word that the process that sent
    /// this flow, or the one it arrived for, passed
    /// `isSystemResolver(senderPath:passesRequirement:)`. Only then does the
    /// flow get the resolver's default allow, in either direction.
    ///
    /// `matchedRuleID` is the rule that decided the flow, or nil when no rule
    /// covered it and the default mode did (#434). It is what the rule's hit
    /// count and last-used time are kept for.
    public func explainedDecision(for c: Connection, prepared: PreparedRuleSet, defaultMode: AppMode, sentBySystemResolver: Bool = false) -> (action: RuleAction, skippedUnverified: Rule?, matchedRuleID: UUID?) {
        // Expiry is the one predicate that cannot be precomputed, because it
        // depends on when the flow arrives rather than on the snapshot. It
        // stays a test inside the scan, which allocates nothing.
        let now = Date()
        let address = PreparedConnectionAddress(
            c.remoteIP,
            host: c.remoteHost,
            needsIPv4: prepared.needsIPv4,
            needsIPv6: prepared.needsIPv6
        )
        // A rule that names the bundle id the Info.plist claims, but not the
        // signed one (#351), or one another team signed (#364): an allow is
        // skipped and reported, and an ask is kept as a floor, so the verdict
        // found further down can be raised from allow to ask but never lowered.
        let mayHaveSkipped = c.processBundleId != nil
            || (c.claimedBundleId != nil && c.claimedBundleId != c.processBundleId)
        var skipped: Rule?
        var askFloor = false
        var index = -1
        for r in prepared.compiled {
            index += 1
            if let exp = r.expiresAt, exp < now { continue }
            if r.matches(connection: c, address: address) {
                return (askFloor && r.action == .allow ? .ask : r.action, skipped, prepared.ordered[index].id)
            }
            if mayHaveSkipped, r.matchesOnlyByClaimedBundleId(connection: c, address: address) {
                if r.action == .ask {
                    askFloor = true
                } else if skipped == nil {
                    skipped = prepared.ordered[index]
                }
            }
        }

        // No rule covers this flow. The Mac's own resolver is not one app
        // among many: every app's name lookups leave through it, so asking
        // about it or denying it by default stops DNS for the whole Mac
        // until someone answers (#422). The default for it is allow; a rule
        // the user wrote for it was already honoured above. Every other
        // process, port 53 or not, keeps the default mode (#30).
        // The same holds for what comes back to it: Bonjour answers arrive as
        // incoming multicast on 5353 (#431), and asking about them or dropping
        // them breaks every app's .local names, printers and AirPlay alike.
        //
        // The destination is not checked against the configured resolvers
        // (#432), so an app that hands the resolver its own encrypted DNS
        // server gets this default too. The resolver's own encrypted lookups
        // also reach servers no readable setting lists: a designated resolver
        // DDR finds at another address, a DNS settings profile another app
        // installed. Asking about one of those would stall the Mac's DNS
        // again. A rule for the app the lookup is made for, or for the
        // resolver's name, still decides it above.
        if sentBySystemResolver { return (askFloor ? .ask : .allow, skipped, nil) }
        switch defaultMode {
        case .alert: return (.ask, skipped, nil)
        case .silentAllow: return (askFloor ? .ask : .allow, skipped, nil)
        case .silentDeny: return (.deny, skipped, nil)
        }
    }

    /// Whether a rule that names a bundle id could decide this flow, depending
    /// only on the flow's bundle identity: such a rule matches everything else
    /// about it and comes before any rule without a bundle id that already
    /// matches it (#197). False means the verdict is the same whatever the
    /// flow's bundle identity turns out to be, so there is nothing to wait for.
    public func bundleRuleMightDecide(for c: Connection, prepared: PreparedRuleSet) -> Bool {
        let now = Date()
        let address = PreparedConnectionAddress(
            c.remoteIP,
            host: c.remoteHost,
            needsIPv4: prepared.needsIPv4,
            needsIPv6: prepared.needsIPv6
        )
        for r in prepared.compiled {
            if let exp = r.expiresAt, exp < now { continue }
            if r.processBundleId != nil {
                if r.matchesApartFromBundleId(connection: c, address: address) { return true }
            } else if r.matches(connection: c, address: address) {
                return false
            }
        }
        return false
    }

    public func matches(rule r: Rule, connection c: Connection) -> Bool {
        if r.direction != .any && r.direction != c.direction { return false }
        if let bid = r.processBundleId, !bid.isEmpty {
            // Deny and ask rules count a claimed id (an ask one only ever
            // raises an allow to an ask), and so does any rule that also names
            // a path; an allow with no path needs the signed id.
            let pinnedByPath = !(r.processPath ?? "").isEmpty
            let team = r.processTeamId.flatMap { $0.isEmpty ? nil : $0 }
            if !bundleIdMatches(bid, team: team, c, trustingClaimed: r.action != .allow || pinnedByPath) { return false }
        }
        if let path = r.processPath, !path.isEmpty {
            if !processPathCovers(path, c.processPath) { return false }
        }
        if let port = r.remotePort, !portMatches(port, action: r.action, c.remotePort) { return false }
        if let host = r.remoteHost, !host.isEmpty {
            if !hostMatches(pattern: host, host: c.remoteHost),
               !(r.addressInHostField.map { ipMatches(pattern: $0, ip: c.remoteIP) } ?? false) { return false }
        }
        if let ip = r.remoteIP, !ip.isEmpty {
            if !ipMatches(pattern: ip, ip: c.remoteIP) { return false }
        }
        return true
    }

    public func hostMatches(pattern typedPattern: String, host typedHost: String) -> Bool {
        // Case-insensitive like DNS itself (#198), and a final root dot on
        // either side names the same host (#284).
        let pattern = lowercasedHostName(typedPattern)
        let host = lowercasedHostName(typedHost)
        if pattern == host { return true }
        guard let base = domainPatternBase(pattern) else { return false }
        return host == base || host.hasSuffix("." + base)
    }

    public func ipMatches(pattern: String, ip: String) -> Bool {
        if pattern == ip { return true }
        if pattern.contains("/") { return cidrContains(cidr: pattern, ip: ip) }
        // One IPv6 address has many spellings. A rule written as 2001:db8::1
        // means the same host as the expanded form the flow reports, and a
        // link-local address arrives carrying an interface zone, so an IPv6
        // literal is compared as bytes rather than as text.
        if pattern.contains(":") {
            guard let a = ipv6Bytes(pattern), let b = ipv6Bytes(ip) else { return false }
            return a == b
        }
        if pattern.hasSuffix(".*") {
            let prefix = String(pattern.dropLast(2))
            return ip.hasPrefix(prefix + ".")
        }
        return false
    }

    // A matcher must never widen a rule. Swift's `<<` is the non-trapping
    // smart shift, so an out-of-range prefix silently produced mask 0 here and
    // mask 0 matches every address: a malformed deny rule denied everything and
    // a malformed allow rule was a silent bypass. The prefix is therefore
    // bounded before it is ever turned into a mask, independently of whatever
    // validation the ingest paths perform.
    private func cidrContains(cidr: String, ip: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return false }
        guard parts[1].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return false }
        let net = String(parts[0])
        // The two families are separate address spaces. A colon in the network
        // decides which one this rule speaks about, and neither parser accepts
        // the other's text, so an IPv4 CIDR can never cover an IPv6 flow or the
        // reverse.
        if net.contains(":") { return ipv6CidrContains(network: net, prefix: parts[1], ip: ip) }
        guard let bits = Int(parts[1]), (0...32).contains(bits) else { return false }
        guard let a = ipv4ToUInt32(net), let b = ipv4ToUInt32(ip) else { return false }
        let mask: UInt32 = bits == 0 ? 0 : UInt32.max << (32 - bits)
        return (a & mask) == (b & mask)
    }

    /// Compares the leading `prefix` bits of two 16 byte addresses.
    ///
    /// Ingest accepted IPv6 CIDRs long before anything could match one, so an
    /// enabled `2001:db8::/32` rule was inert. The prefix is bounded to
    /// 0...128 before any mask exists, for the same reason the IPv4 path bounds
    /// its own: a mask of zero matches every address.
    private func ipv6CidrContains(network: String, prefix: Substring, ip: String) -> Bool {
        guard let bits = Int(prefix), (0...128).contains(bits) else { return false }
        guard let net = ipv6Bytes(network), let addr = ipv6Bytes(ip) else { return false }
        let wholeBytes = bits / 8
        for i in 0..<wholeBytes where net[i] != addr[i] { return false }
        let remainingBits = bits % 8
        if remainingBits == 0 { return true }
        let mask = UInt8(0xFF) << (8 - remainingBits)
        return (net[wholeBytes] & mask) == (addr[wholeBytes] & mask)
    }

    /// Parses an IPv6 literal into its 16 bytes, or nil for anything else.
    ///
    /// `inet_pton` is the same parser `PFHostValidator` validates with, so the
    /// matcher accepts exactly what ingest stored. It rejects a zone id, and
    /// the filter sees link-local addresses as fe80::1%en0, so the zone is cut
    /// first: it names an interface, not a different address.
    private func ipv6Bytes(_ raw: String) -> [UInt8]? {
        let literal = raw.prefix { $0 != "%" }
        guard !literal.isEmpty else { return nil }
        var v6 = in6_addr()
        guard String(literal).withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else { return nil }
        return withUnsafeBytes(of: &v6) { Array($0) }
    }

    private func ipv4ToUInt32(_ s: String) -> UInt32? {
        let octs = s.split(separator: ".", omittingEmptySubsequences: false)
        guard octs.count == 4 else { return nil }
        var v: UInt32 = 0
        for o in octs {
            // A leading zero is ambiguous: inet_pton rejects it and other
            // parsers read it as octal. Ingest validation already refuses it,
            // so the matcher agrees rather than inventing a third reading of
            // the same text.
            guard !o.isEmpty, o.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  o.count == 1 || o.first != "0",
                  let n = UInt32(o), n < 256 else { return nil }
            v = (v << 8) | n
        }
        return v
    }
}

/// Validates the address pattern a rule may carry, at every ingest boundary.
///
/// The matcher already refuses to evaluate anything this rejects, so ingest
/// validation exists to fail loudly at the point of entry instead of storing a
/// rule that can never do what its author meant.
public enum RuleAddressValidator {
    public static let remediation = String(localized: "Use a literal IP address such as 1.2.3.4, a CIDR whose prefix length is 0 through 32 for IPv4 or 0 through 128 for IPv6, or an octet wildcard such as 10.1.*.")

    /// Returns nil when the value is usable as a rule address, otherwise a
    /// short reason. An absent or empty value is not an address constraint at
    /// all and stays accepted.
    public static func rejectionReason(forRemoteIP raw: String?) -> String? {
        guard let value = raw, !value.isEmpty else { return nil }
        if value != value.trimmingCharacters(in: .whitespacesAndNewlines) {
            return "the address has leading or trailing whitespace"
        }
        if value.hasSuffix(".*") {
            return isOctetWildcard(value)
                ? nil
                : "an octet wildcard must be one to three numeric octets followed by .*"
        }
        switch PFHostValidator.kind(for: value) {
        case .ip, .cidr:
            return nil
        case .hostname:
            return "a hostname belongs in the host field, not the IP field"
        case .none:
            return PFHostValidator.rejectionReason(for: value)
        }
    }

    private static func isOctetWildcard(_ value: String) -> Bool {
        let octets = value.dropLast(2).split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(octets.count) else { return false }
        return octets.allSatisfy { octet in
            !octet.isEmpty
                && octet.utf8.allSatisfy { $0 >= 48 && $0 <= 57 }
                && (UInt32(octet).map { $0 < 256 } ?? false)
        }
    }
}
