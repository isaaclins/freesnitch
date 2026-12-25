import Foundation
import Network

/// One complete, immutable DNS policy.
///
/// Mode, rules, prepared rules, blocklist and resolver are decided together
/// and published together, so a query that copies this value once can never
/// observe a mixture of two policies: new rules scanned in the old prepared
/// order, or a resolver from one transition paired with a mode from the next.
struct DNSPolicy: Sendable {
    let mode: AppMode
    let rules: [Rule]
    /// Ordering the rule set per query would repeat a filter, a copy and a
    /// sort for every name resolved. The order only changes when the rules do,
    /// so it is prepared once here and merely scanned per query. Building it
    /// inside the value is what makes one prepared set correspond to exactly
    /// one rule snapshot: there is no window in which the two disagree.
    let preparedRules: PreparedRuleSet
    /// The enabled allow rules that name a host, prepared the same way. A
    /// lookup one of them covers passes the blocklist (#217).
    let blocklistOverrides: PreparedRuleSet
    /// The enabled rules that name a host and no app, in their usual order.
    /// They decide what a CNAME target in an answer means (#283).
    let hostRules: PreparedRuleSet
    let blocklist: Set<String>
    let dohURL: String
    /// The optional second DoH server (#899), asked only when the first one
    /// can't be reached. nil without one, or when it is the first one again.
    var backupDoHURL: String? { storedBackup == dohURL ? nil : storedBackup }
    private let storedBackup: String?
    /// DNS rebind protection (#852): a public name that resolves to a private
    /// address gets no address.
    let rebindProtection: Bool

    init(mode: AppMode = .alert,
         rules: [Rule] = [],
         blocklist: Set<String> = [],
         dohURL: String = AppConstants.defaultDoHUpstream,
         backupDoHURL: String? = nil,
         rebindProtection: Bool = false) {
        self.mode = mode
        self.rules = rules
        self.preparedRules = PreparedRuleSet(rules: rules)
        self.blocklistOverrides = DNSPolicy.blocklistOverrides(in: rules)
        self.hostRules = DNSPolicy.hostRules(in: rules)
        self.blocklist = blocklist
        self.dohURL = dohURL
        self.storedBackup = backupDoHURL
        self.rebindProtection = rebindProtection
    }

    /// Carries an already prepared order forward. Only changes that leave the
    /// rules alone may use it, so the pairing cannot be faked.
    private init(mode: AppMode,
                 rules: [Rule],
                 preparedRules: PreparedRuleSet,
                 blocklistOverrides: PreparedRuleSet,
                 hostRules: PreparedRuleSet,
                 blocklist: Set<String>,
                 dohURL: String,
                 backupDoHURL: String?,
                 rebindProtection: Bool) {
        self.mode = mode
        self.rules = rules
        self.preparedRules = preparedRules
        self.blocklistOverrides = blocklistOverrides
        self.hostRules = hostRules
        self.blocklist = blocklist
        self.dohURL = dohURL
        self.storedBackup = backupDoHURL
        self.rebindProtection = rebindProtection
    }

    func replacingMode(_ newMode: AppMode) -> DNSPolicy {
        DNSPolicy(mode: newMode, rules: rules, preparedRules: preparedRules,
                  blocklistOverrides: blocklistOverrides, hostRules: hostRules, blocklist: blocklist, dohURL: dohURL, backupDoHURL: storedBackup, rebindProtection: rebindProtection)
    }

    func replacingBlocklist(_ newBlocklist: Set<String>) -> DNSPolicy {
        DNSPolicy(mode: mode, rules: rules, preparedRules: preparedRules,
                  blocklistOverrides: blocklistOverrides, hostRules: hostRules, blocklist: newBlocklist, dohURL: dohURL, backupDoHURL: storedBackup, rebindProtection: rebindProtection)
    }

    /// This policy for a lookup of `domain`, without the blocklist when that
    /// is a DoH server's own name and the Mac's DNS points at the proxy.
    /// The helper finds the server through this same lookup, so a blocklist
    /// that names it (lists against DoH bypass do) would leave DoH
    /// unreachable and send every other name out unencrypted (#851). A deny
    /// rule the user wrote for it still applies.
    func servingUpstream(_ domain: String, pointedHere: Bool) -> DNSPolicy {
        pointedHere && isUpstreamHost(domain) ? replacingBlocklist([]) : self
    }

    func replacingDoHURL(_ newDoHURL: String) -> DNSPolicy {
        DNSPolicy(mode: mode, rules: rules, preparedRules: preparedRules,
                  blocklistOverrides: blocklistOverrides, hostRules: hostRules, blocklist: blocklist, dohURL: newDoHURL, backupDoHURL: storedBackup, rebindProtection: rebindProtection)
    }

    func replacingBackupDoHURL(_ newBackup: String?) -> DNSPolicy {
        DNSPolicy(mode: mode, rules: rules, preparedRules: preparedRules,
                  blocklistOverrides: blocklistOverrides, hostRules: hostRules, blocklist: blocklist, dohURL: dohURL, backupDoHURL: newBackup, rebindProtection: rebindProtection)
    }

    /// Whether `domain` is the name of a DoH server the proxy may ask.
    func isUpstreamHost(_ domain: String) -> Bool {
        [dohURL, backupDoHURL].contains { $0.map { DNSProxy.isUpstreamHost(domain, dohURL: $0) } ?? false }
    }

    func replacingRebindProtection(_ enabled: Bool) -> DNSPolicy {
        DNSPolicy(mode: mode, rules: rules, preparedRules: preparedRules,
                  blocklistOverrides: blocklistOverrides, hostRules: hostRules, blocklist: blocklist, dohURL: dohURL, backupDoHURL: storedBackup,
                  rebindProtection: enabled)
    }

    func replacingRules(_ newRules: [Rule]) -> DNSPolicy {
        DNSPolicy(mode: mode, rules: newRules, blocklist: blocklist, dohURL: dohURL, backupDoHURL: storedBackup, rebindProtection: rebindProtection)
    }

    func replacing(mode newMode: AppMode, rules newRules: [Rule]) -> DNSPolicy {
        DNSPolicy(mode: newMode, rules: newRules, blocklist: blocklist, dohURL: dohURL, backupDoHURL: storedBackup, rebindProtection: rebindProtection)
    }

    /// What this policy does with a lookup for `domain`: `.deny` answers
    /// NXDOMAIN, `.ask` waits for the user, `.allow` forwards it.
    ///
    /// A deny rule stands. A name on an enabled blocklist is then refused,
    /// even where the rules or Alert mode would ask, unless an enabled allow
    /// rule that names a host covering it exists. That is the rule "Allow
    /// Anyway" writes (#217): the user saying this one name is fine despite
    /// the list. It counts even when a broader allow came first and decided
    /// the lookup, since that one says nothing about the list. An allow with
    /// no host, one that names an app, or the default mode never switches a
    /// list off, so every other name on the list stays blocked.
    func verdict(forName domain: String, matcher: RuleMatcher = RuleMatcher()) -> RuleAction {
        judge(domain, matcher: matcher).action
    }

    /// What decided a lookup, with the rule's host or the list's entry (#888).
    typealias Cause = (kind: DNSLookupCause, detail: String?)

    /// `verdict(forName:)` with the reason for it.
    func judge(_ domain: String, matcher: RuleMatcher = RuleMatcher()) -> (action: RuleAction, cause: Cause?) {
        let stub = Connection(pid: 0, processName: "", processPath: "", remoteHost: domain,
                              direction: .outgoing, status: .pending)
        let decided = matcher.explainedDecision(for: stub, prepared: preparedRules, defaultMode: mode)
        let byRule = ruleCause(decided.matchedRuleID)
        if decided.action == .deny { return (.deny, byRule ?? (.mode, nil)) }
        if let entry = Self.blocklistEntry(for: domain, in: blocklist) {
            let override = matcher.explainedDecision(for: stub, prepared: blocklistOverrides,
                                                     defaultMode: .silentDeny).matchedRuleID
            guard let override else { return (.deny, (.blocklist, entry)) }
            return (decided.action, ruleCause(override))
        }
        return (decided.action, byRule)
    }

    private func ruleCause(_ id: UUID?) -> Cause? {
        guard let id else { return nil }
        let host = rules.first { $0.id == id }?.remoteHost
        return (.rule, host?.isEmpty == false ? host : nil)
    }

    /// Whether a lookup that resolved through the CNAME `target` must be
    /// refused (#283). A tracker hidden behind an unlisted alias of the site
    /// would otherwise get its address through, so each target in an answer
    /// is judged as if it had been looked up by name: it is refused when it
    /// is on an enabled blocklist and no allow rule naming a host covers it
    /// (the rule "Allow Anyway" writes), or when a deny rule that names a
    /// host covers it first. The mode and rules with no host never refuse a
    /// target: the user allowed the name they looked up, and only a list or a
    /// rule that names the target says anything about where it points. An
    /// allow or ask rule for the target ahead of a broader deny shields it,
    /// and the lookup is not asked about a second time.
    ///
    /// Deny rules that name an app are left out on purpose, although a direct
    /// lookup of the target is refused by them today (rules naming an app by
    /// name match any process there). The answer goes to every app, and a
    /// rule for one app must not refuse it for all.
    func refusesAliasTarget(_ target: String, matcher: RuleMatcher = RuleMatcher()) -> Bool {
        aliasRefusal(target, matcher: matcher) != nil
    }

    /// Why `refusesAliasTarget` refuses `target`, nil when it does not.
    func aliasRefusal(_ target: String, matcher: RuleMatcher = RuleMatcher()) -> Cause? {
        let name = target.lowercased()
        let stub = Connection(pid: 0, processName: "", processPath: "", remoteHost: name,
                              direction: .outgoing, status: .pending)
        let decided = matcher.explainedDecision(for: stub, prepared: hostRules, defaultMode: .silentAllow)
        if decided.action == .deny { return ruleCause(decided.matchedRuleID) ?? (.rule, nil) }
        guard let entry = Self.blocklistEntry(for: name, in: blocklist),
              matcher.explainedDecision(for: stub, prepared: blocklistOverrides,
                                        defaultMode: .silentDeny).matchedRuleID == nil else { return nil }
        return (.blocklist, entry)
    }

    /// The first name `answer` points to (a CNAME target, or the target of
    /// an HTTPS or SVCB record, #549) this policy refuses, if any.
    func refusedAliasTarget(in answer: Data, matcher: RuleMatcher = RuleMatcher()) -> String? {
        DNSWire.aliasTargets(answer).first { refusesAliasTarget($0, matcher: matcher) }
    }

    /// The private address DNS rebind protection refuses `answer` for, if any
    /// (#852). A web page whose own name points at 192.168.1.1 can talk to the
    /// router as if it were its own server, so one private address is enough
    /// to refuse the whole answer: a page can mix it with a public one.
    ///
    /// The name that was looked up decides, not the aliases it resolved
    /// through, since that is the name the page runs under. Names no public
    /// DNS server answers for are left alone, and so is every name an allow
    /// rule for a host and no app covers. The DoH server's own name is too:
    /// one on the local network under a public name would otherwise be cut
    /// off, and every lookup with it.
    func refusedPrivateAddress(in answer: Data, for domain: String, matcher: RuleMatcher = RuleMatcher()) -> String? {
        guard rebindProtection, !DNSRebind.isLocalName(domain), !isUpstreamHost(domain),
              let address = DNSWire.addresses(answer).first(where: DNSRebind.isPrivate) else { return nil }
        let stub = Connection(pid: 0, processName: "", processPath: "", remoteHost: domain,
                              direction: .outgoing, status: .pending)
        guard matcher.explainedDecision(for: stub, prepared: blocklistOverrides,
                                        defaultMode: .silentDeny).matchedRuleID == nil else { return nil }
        return DNSRebind.text(address)
    }

    // A rule that names an app speaks for that app only. DNS lookups reach
    // the proxy without one, and a rule naming an app just by its name
    // matches any process, so it must not open or close a name for all.
    private static func namesHostForEveryone(_ rule: Rule) -> Bool {
        func blank(_ value: String?) -> Bool { (value ?? "").isEmpty }
        return rule.enabled && !blank(rule.remoteHost)
            && blank(rule.processName) && blank(rule.processPath) && blank(rule.processBundleId)
    }

    private static func blocklistOverrides(in rules: [Rule]) -> PreparedRuleSet {
        PreparedRuleSet(rules: rules.filter { $0.action == .allow && namesHostForEveryone($0) })
    }

    private static func hostRules(in rules: [Rule]) -> PreparedRuleSet {
        PreparedRuleSet(rules: rules.filter(namesHostForEveryone))
    }

    /// True when `domain`, or a parent domain of it, is on the blocklist. A
    /// `*.example.org` entry covers the names below example.org, never
    /// example.org itself (#866).
    static func isBlocklisted(_ domain: String, in blocklist: Set<String>) -> Bool {
        blocklistEntry(for: domain, in: blocklist) != nil
    }

    /// The blocklist entry that covers `domain`: the name itself or its
    /// nearest listed parent.
    static func blocklistEntry(for domain: String, in blocklist: Set<String>) -> String? {
        if blocklist.contains(domain) { return domain }
        var parts = domain.split(separator: ".")
        while parts.count >= 2 {
            let candidate = parts.joined(separator: ".")
            if blocklist.contains(candidate) { return candidate }
            parts.removeFirst()
            let wildcard = "*." + parts.joined(separator: ".")
            if blocklist.contains(wildcard) { return wildcard }
        }
        return nil
    }

    /// Every entry that would cover `domain`, nearest first.
    static func coveringEntries(of domain: String) -> [String] {
        let parts = domain.split(separator: ".")
        return [domain] + parts.indices.dropFirst().flatMap { start -> [String] in
            let parent = parts[start...].joined(separator: ".")
            return parts.count - start >= 2 ? ["*." + parent, parent] : ["*." + parent]
        }
    }
}

final class DNSProxy: @unchecked Sendable {
    /// Held for the whole of `start()` and `stop()`. Both are called from XPC
    /// handlers that can run on different queues at once (the app and the CLI
    /// turning enforcement on together), and without one lock across the
    /// `running` check, the cancel of the old listeners and the new set, two
    /// starts could both bind and leave one set running that nothing cancels
    /// anymore. `listeners` and `storedPort` are only touched under it.
    private let lifecycleLock = NSLock()
    private var listeners: [Listeners] = []
    /// The UDP and TCP listener on one address.
    private struct Listeners {
        let udp: DNSUDPListener
        let tcp: NWListener
        func cancel() { udp.cancel(); tcp.cancel() }
    }
    private let listenerShutdown = DispatchGroup()
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.dns", qos: .userInitiated)
    private let upstreamQueue = DispatchQueue(label: "io.isaaclins.freesnitch.dns.up")
    /// Backstop timers only. Kept off `queue` so a pending ask can never wait
    /// behind DNS handling, and vice versa.
    private let askQueue = DispatchQueue(label: "io.isaaclins.freesnitch.dns.ask", qos: .utility)
    /// The ask handler owns the 60 second human budget. This slightly longer
    /// backstop only covers a handler that never calls back at all, so that no
    /// query can leave this proxy without a reply.
    private let askBackstopTimeout: TimeInterval = 65
    private var storedPort: UInt16 = 53
    var port: UInt16 {
        lifecycleLock.lock(); defer { lifecycleLock.unlock() }
        return storedPort
    }
    /// Whether the proxy is fully serving 127.0.0.1. Written from XPC queues
    /// by start and stop and from `queue` by a listener that fails, so it
    /// lives behind a lock. Each start or stop begins a new generation, and
    /// a failure only clears `running` for the generation that started the
    /// failed listener, so a late failure can't undo a newer start.
    private let stateLock = NSLock()
    private var isRunning = false
    private var generation: UInt64 = 0
    var running: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return isRunning
    }

    /// Every listener of the current generation that failed, with its
    /// transport and reason, so the status can say which transports are
    /// still serving (#265). Cleared by each start and stop.
    private var failures: [DNSListenerFailure] = []
    var failedListeners: [DNSListenerFailure] { listenerState.failed }
    /// `running` and the failures read together, so a status never pairs
    /// one generation's flag with another's list.
    var listenerState: (running: Bool, failed: [DNSListenerFailure]) {
        stateLock.lock(); defer { stateLock.unlock() }
        return (isRunning, failures)
    }

    /// Starts a new generation with the given running state.
    private func beginGeneration(running: Bool) -> UInt64 {
        stateLock.lock(); defer { stateLock.unlock() }
        generation &+= 1
        isRunning = running
        failures = []
        return generation
    }

    /// Records a failed listener for the generation that started it. Only a
    /// 127.0.0.1 one clears `running`; a late failure from an older start
    /// changes nothing.
    private func listenerFailed(_ failure: DNSListenerFailure, primary: Bool, generation failed: UInt64) {
        stateLock.lock(); defer { stateLock.unlock() }
        guard generation == failed else { return }
        if !failures.contains(failure) { failures.append(failure) }
        if primary { isRunning = false }
    }

    /// The whole policy lives in one value behind one lock. Writers arrive on
    /// XPC and blocklist queues, readers on the DNS queue from `NWConnection`
    /// callbacks, and neither may see a half applied transition.
    private let policyLock = NSLock()
    private var storedPolicy = DNSPolicy()

    /// One coherent copy of the entire policy. A query takes this once and
    /// answers from its own copy, so a policy change during the query cannot
    /// change the decision halfway through it.
    func policySnapshot() -> DNSPolicy {
        policyLock.lock()
        defer { policyLock.unlock() }
        return storedPolicy
    }

    /// Publishes a new policy in a single store.
    ///
    /// The transform runs under the lock so that read, modify and write cannot
    /// interleave with another writer and lose an update. It is always a pure
    /// local computation: no network call, no upstream request and no user
    /// callback ever runs here, so the DNS path cannot deadlock behind it.
    private func updatePolicy(_ transform: (DNSPolicy) -> DNSPolicy) {
        policyLock.lock()
        storedPolicy = transform(storedPolicy)
        policyLock.unlock()
    }

    var blocklist: Set<String> {
        get { policySnapshot().blocklist }
        set { updatePolicy { $0.replacingBlocklist(newValue) } }
    }
    var rules: [Rule] {
        get { policySnapshot().rules }
        set { updatePolicy { $0.replacingRules(newValue) } }
    }
    var mode: AppMode {
        get { policySnapshot().mode }
        set { updatePolicy { $0.replacingMode(newValue) } }
    }
    var dohURL: String {
        get { policySnapshot().dohURL }
        set { updatePolicy { $0.replacingDoHURL(newValue) } }
    }
    var backupDoHURL: String? {
        get { policySnapshot().backupDoHURL }
        set { updatePolicy { $0.replacingBackupDoHURL(newValue) } }
    }
    var rebindProtection: Bool {
        get { policySnapshot().rebindProtection }
        set { updatePolicy { $0.replacingRebindProtection(newValue) } }
    }
    var matcher = RuleMatcher()

    /// Applies a mode and a rule set as one transition.
    ///
    /// Setting the two properties in sequence publishes an intermediate policy
    /// that pairs the new mode with the old rules, which is a state no caller
    /// ever intended. A caller that changes both must use this.
    func applyPolicy(mode newMode: AppMode, rules newRules: [Rule]) {
        updatePolicy { $0.replacing(mode: newMode, rules: newRules) }
    }
    /// The name the system DNS watchdog asks for (#160). `.invalid` is
    /// reserved and never resolves anywhere, and the proxy answers it itself.
    static let probeName = "freesnitch-probe.invalid"

    /// Set while this Mac's network DNS points at the proxy (#160): the plain
    /// DNS servers the proxy may ask when DoH cannot answer. nil otherwise.
    /// Every app's lookups then arrive here through the system resolver, with
    /// no process attached, so the default mode is not applied to them: a
    /// Silent Deny would refuse every name and Alert would ask about each one.
    /// Rules that name a host and the blocklists still apply, and the network
    /// extension applies the default mode per app.
    /// The port plain DNS fallback asks on. Only the harness changes it, so
    /// it can answer with a fake server instead of a real one on port 53.
    var plainDNSPort: UInt16 = 53
    private let systemLock = NSLock()
    private var storedSystemFallback: [String]?
    var systemFallback: [String]? {
        get { systemLock.lock(); defer { systemLock.unlock() }; return storedSystemFallback }
        set { systemLock.lock(); storedSystemFallback = newValue; systemLock.unlock() }
    }

    /// Lookups sent to plain DNS because DoH could not answer them (#806),
    /// so the DNS tab can say when names went out unencrypted. The DoH
    /// server's own name is not counted: it always goes to plain DNS and
    /// says nothing about whether DoH works.
    let plainFallbacks = RecentCount(window: TimeInterval(SystemDNSStatus.unencryptedWindowMinutes * 60))

    /// Lookups the backup DoH server answered because the first one could not
    /// be reached (#899), so the DNS tab can say so.
    let backupAnswers = RecentCount(window: TimeInterval(SystemDNSStatus.unencryptedWindowMinutes * 60))

    /// Says whether the Mac's DNS points at the proxy without the switch
    /// (#819), as the servers to fall back to, nil when it does not. The
    /// switch's own `systemFallback` wins while it is set.
    var handPointed: (() -> [String]?)?
    /// How long a read of the Mac's DNS settings is used before the next
    /// lookup reads them again. Only the harness shortens it.
    var handPointedRefresh: TimeInterval = 5
    /// How long lookups wait for one read, all of them together. A read
    /// takes well under a millisecond; this only bounds a network settings
    /// store that hangs. The lookups that arrive while a read is in flight
    /// share one deadline, so a hanging read delays the proxy by this much
    /// once, and later lookups use the last known value until it returns.
    static let handPointedReadWait: TimeInterval = 0.25
    /// The clock the refresh interval and the DoH server's last answer are
    /// measured on. Only the harness changes it.
    var now: () -> Date = Date.init
    private let handPointedQueue = DispatchQueue(label: "io.isaaclins.freesnitch.dns.pointed", qos: .userInitiated)
    private var handPointedValue: [String]?
    private var handPointedReadAt: Date?
    private var handPointedRead: (group: DispatchGroup, deadline: DispatchTime)?

    /// Where this lookup stands: the servers it may fall back to while the
    /// Mac's DNS points at the proxy, nil when it does not, and whether the
    /// switch pointed it. Only the switch, whose DNS tab says when lookups
    /// went out unencrypted (#806), sends a lookup DoH could not answer to
    /// plain DNS; pointed by hand, only the DoH server's own name goes there.
    func currentFallback() -> (servers: [String], bySwitch: Bool)? {
        systemLock.lock()
        if let stored = storedSystemFallback { systemLock.unlock(); return (stored, true) }
        let stale = handPointedReadAt.map { now().timeIntervalSince($0) >= handPointedRefresh } ?? true
        let read = stale ? startHandPointedReadLocked() : nil
        systemLock.unlock()
        // A stale value would judge the first lookup after the user changed
        // their DNS by the old setting, so the lookup waits for the read.
        if let read { _ = read.group.wait(timeout: read.deadline) }
        systemLock.lock(); defer { systemLock.unlock() }
        return handPointedValue.map { ($0, false) }
    }

    /// Starts a read unless one is in flight; the one in flight.
    private func startHandPointedReadLocked() -> (group: DispatchGroup, deadline: DispatchTime)? {
        if let running = handPointedRead { return running }
        guard let handPointed else { return nil }
        let group = DispatchGroup()
        group.enter()
        let read = (group: group, deadline: DispatchTime.now() + Self.handPointedReadWait)
        handPointedRead = read
        handPointedQueue.async { [weak self] in
            let value = handPointed()
            if let self {
                self.systemLock.lock()
                if value != self.handPointedValue {
                    PSLog.info(PSLog.dns, value == nil
                        ? "the Mac's DNS no longer points at the proxy"
                        : "the Mac's DNS points at the proxy without the switch; lookups are filtered as with the switch on")
                }
                self.handPointedValue = value
                self.handPointedReadAt = self.now()
                self.handPointedRead = nil
                self.systemLock.unlock()
            }
            group.leave()
        }
        return read
    }

    var onBlock: ((String, String?) -> Void)?
    var onResolve: ((String, [String]) -> Void)?
    /// Every lookup once it is settled, for the Insights log (#888). Called on
    /// the DNS path, so it must return at once.
    var onLookup: ((DNSLookup) -> Void)?
    var onAsk: ((String, @escaping (Bool) -> Void) -> Void)?
    /// Told on the proxy's queue when a listener starts accepting (failure
    /// nil) or fails (the reason), with its transport ("udp" or "tcp") and
    /// address. Set it before `start`. The DoH harness waits on it instead of
    /// probing the port, since a probe that binds the port can take it from
    /// the listener that is still starting (#716).
    var onListenerState: ((_ transport: String, _ address: String, _ failure: String?) -> Void)?

    private let stats = DNSStats()

    var statistics: (queries: Int, blocked: Int, allowed: Int) { stats.snapshot() }

    /// The proxy only ever serves this Mac. It binds the loopback addresses
    /// and nothing else, so another device on the same network cannot reach
    /// it through the Mac's LAN, VPN or any other address (#205). A wildcard
    /// bind would turn the Mac into an open DoH forwarder for its network.
    static let loopbackHosts: [NWEndpoint.Host] = [.ipv4(.loopback), .ipv6(.loopback)]

    /// Parameters for one TCP listener pinned to `host`:`port`. Shared with the
    /// loopback harness so the test binds exactly what the helper binds. UDP
    /// has its own listener, see `DNSUDPListener`.
    static func listenerParameters(_ base: NWParameters, host: NWEndpoint.Host, port: NWEndpoint.Port) -> NWParameters {
        base.allowLocalEndpointReuse = true
        base.requiredLocalEndpoint = .hostPort(host: host, port: port)
        return base
    }

    /// Defence in depth behind the loopback bind: a TCP connection whose peer
    /// is not a loopback address is closed before anything is read from it, and
    /// a UDP datagram from one is dropped unanswered.
    static func isLoopbackPeer(_ endpoint: NWEndpoint) -> Bool {
        guard case let .hostPort(host, _) = endpoint else { return false }
        // IPv4Address.isLoopback only answers for 127.0.0.1, while the whole
        // of 127.0.0.0/8 is loopback.
        func isLoopbackV4(_ address: IPv4Address) -> Bool { address.rawValue.first == 127 }
        switch host {
        case .ipv4(let address):
            return isLoopbackV4(address)
        case .ipv6(let address):
            if address.isLoopback { return true }
            // An IPv4 loopback peer can show up as ::ffff:127.x.y.z. asIPv4
            // also unwraps IPv4-compatible ::127.x.y.z, which is not loopback.
            if address.isIPv4Mapped, let mapped = address.asIPv4 { return isLoopbackV4(mapped) }
            return false
        default:
            return false
        }
    }

    deinit {
        cancelListeners()
    }

    func start(port: UInt16 = 53) throws {
        lifecycleLock.lock(); defer { lifecycleLock.unlock() }
        if running { return }   // already listening; avoid re-binding port 53
        storedPort = port
        guard let p = NWEndpoint.Port(rawValue: port) else {
            throw NSError(domain: "DNSProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad port"])
        }
        // A failed IPv4 listener can leave its siblings serving. Cancellation
        // is asynchronous, so wait for the old sockets before rebinding. This
        // also covers a start immediately after stop.
        cancelListeners()
        guard listenerShutdown.wait(timeout: .now() + 2) == .success else {
            throw NSError(domain: "DNSProxy", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Previous DNS listeners did not stop in time. Try again."])
        }
        // Running from before the first listener starts: a bind can fail on
        // `queue` before this function returns, and that failure must stick.
        let gen = beginGeneration(running: true)
        var started: [Listeners] = []
        var hosts: [String] = []
        for host in Self.loopbackHosts {
            // 127.0.0.1 is the address users point their DNS at, ::1 is served
            // as well. A port that is taken or a missing IPv6 loopback does not
            // throw here: NWListener(using:) only rejects parameters it cannot
            // build, and a bind that fails is reported later as `.failed` to
            // the state handler (see listenerStateHandler). So these catches
            // only see malformed parameters, and they keep the same split: a
            // bad 127.0.0.1 listener stops the start, a bad ::1 one is logged.
            let primary = Self.failureStopsProxy(on: host)
            do {
                started.append(try startListeners(on: host, port: p, primary: primary, generation: gen))
                hosts.append("\(host)")
            } catch where !primary {
                PSLog.error(PSLog.dns, "dns proxy could not create its listeners on \(public: host): \(error: error)")
                // Neither listener on this address runs, so the status lists both.
                for proto in ["udp", "tcp"] {
                    listenerFailed(DNSListenerFailure(transport: proto, address: "\(host)", reason: "\(error)"),
                                   primary: false, generation: gen)
                }
            } catch {
                started.forEach { $0.cancel() }
                _ = beginGeneration(running: false)
                throw error
            }
        }
        self.listeners = started
        PSLog.info(PSLog.dns, "dns proxy listening on \(public: hosts.joined(separator: " and ")) port \(public: port) (udp+tcp)")
    }

    func stop() {
        lifecycleLock.lock(); defer { lifecycleLock.unlock() }
        cancelListeners()
        _ = beginGeneration(running: false)
    }

    private func cancelListeners() {
        listeners.forEach { $0.cancel() }
        listeners = []
    }

    /// One UDP and one TCP listener on `host`:`port`. Nothing is started
    /// unless both could be created, so a throw leaves nothing listening.
    private func startListeners(on host: NWEndpoint.Host, port: NWEndpoint.Port, primary: Bool, generation: UInt64) throws -> Listeners {
        let udp = DNSUDPListener(host: host, port: port, queue: queue)
        let tcp = try NWListener(using: Self.listenerParameters(.tcp, host: host, port: port))
        let failed: (DNSListenerFailure) -> Void = { [weak self] failure in
            self?.listenerFailed(failure, primary: primary, generation: generation)
        }
        let observed: (String) -> (NWListener.State) -> Void = { [weak self, listenerShutdown] proto in
            listenerShutdown.enter()
            let handle = Self.listenerStateHandler(proto, host: host, onFailure: failed)
            return { state in
                handle(state)
                switch state {
                case .ready: self?.onListenerState?(proto, "\(host)", nil)
                case .failed(let err): self?.onListenerState?(proto, "\(host)", Self.failureReason(err))
                case .cancelled: listenerShutdown.leave()
                default: break
                }
            }
        }
        udp.onDatagram = { [weak self] payload, peer, reply in self?.handleUDP(payload, from: peer, reply: reply) }
        udp.onState = observed("udp")
        tcp.newConnectionHandler = { [weak self] conn in self?.handleTCP(conn) }
        tcp.stateUpdateHandler = observed("tcp")
        udp.start()
        tcp.start(queue: queue)
        return Listeners(udp: udp, tcp: tcp)
    }

    /// How a listener reacts when its bind fails after `start`. A taken port
    /// or an unusable address only shows up here, as `.failed`.
    ///
    /// Every failure is logged and handed to `onFailure` with its transport,
    /// address and reason, and the helper's status lists it (#265). A failed
    /// 127.0.0.1 listener, UDP or TCP alike, means the proxy is no longer
    /// fully serving the address users point their DNS at, so the proxy also
    /// stops reporting itself running and the next `start()` binds
    /// everything again. Nothing else is torn down: the sibling listener that
    /// still works keeps answering, so a failure never blocks a lookup that
    /// would otherwise work. A failed ::1 listener leaves the proxy running,
    /// so a Mac without IPv6 loopback keeps its IPv4 proxy.
    static func listenerStateHandler(_ proto: String, host: NWEndpoint.Host,
                                     onFailure: @escaping (DNSListenerFailure) -> Void) -> (NWListener.State) -> Void {
        return { state in
            guard case let .failed(err) = state else { return }
            PSLog.error(PSLog.dns, "\(public: proto) listener on \(public: host) failed: \(error: err)")
            onFailure(DNSListenerFailure(transport: proto, address: "\(host)", reason: failureReason(err)))
        }
    }

    /// "Address already in use" reads better in a status line than
    /// "POSIXErrorCode(rawValue: 48): Address already in use".
    static func failureReason(_ error: NWError) -> String {
        if case let .posix(code) = error { return String(cString: strerror(code.rawValue)) }
        return "\(error)"
    }

    /// Only a failed 127.0.0.1 listener stops the proxy reporting itself
    /// running: that is the address users point their DNS at. A Mac without
    /// IPv6 loopback keeps its IPv4 proxy.
    static func failureStopsProxy(on host: NWEndpoint.Host) -> Bool {
        host == loopbackHosts[0]
    }

    // MARK: - UDP path
    private func handleUDP(_ payload: Data, from peer: NWEndpoint, reply: @escaping (Data) -> Void) {
        guard Self.isLoopbackPeer(peer) else {
            PSLog.error(PSLog.dns, "refused a udp dns query from a non-loopback peer")
            return
        }
        process(payload: payload, isTCP: false) { answer in
            if let answer { reply(answer) }
        }
    }

    // MARK: - TCP path
    private func handleTCP(_ conn: NWConnection) {
        guard Self.isLoopbackPeer(conn.endpoint) else {
            PSLog.error(PSLog.dns, "refused a tcp dns query from a non-loopback peer")
            conn.cancel(); return
        }
        conn.start(queue: queue)
        readTCP(conn, accumulated: Data())
    }
    private func readTCP(_ conn: NWConnection, accumulated: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, _, _ in
            guard let self else { conn.cancel(); return }
            guard let data = data, !data.isEmpty else { conn.cancel(); return }
            var buf = accumulated + data
            while buf.count >= 2 {
                let len = (Int(buf[0]) << 8) | Int(buf[1])
                if buf.count < 2 + len { break }
                let payload = buf.subdata(in: 2..<(2+len))
                buf.removeSubrange(0..<(2+len))
                self.process(payload: payload, isTCP: true) { reply in
                    guard let reply, let framed = DNSWire.tcpFrame(reply, for: payload) else { return }
                    conn.send(content: framed, completion: .contentProcessed { _ in })
                }
            }
            self.readTCP(conn, accumulated: buf)
        }
    }

    // MARK: - DNS processing
    private func process(payload: Data, isTCP: Bool, reply: @escaping (Data?) -> Void) {
        let question = DNSWire.firstQuestion(payload)
        // The watchdog's own question is answered here and not counted, or
        // the DNS tab would see lookups arriving that no app made (#437).
        if let question, question.name.lowercased() == Self.probeName {
            reply(DNSWire.nxResponse(for: payload)); return
        }
        stats.incrQueries()
        guard let q = question else {
            reply(nil); return
        }
        let domain = q.name.lowercased()
        let fallback = currentFallback()
        // One snapshot decides this query from here on, including the resolver
        // it is eventually forwarded to. A policy change that lands mid query
        // applies to the next query, never to half of this one.
        let policy = policySnapshot().servingUpstream(domain, pointedHere: fallback != nil)
        let judged = fallback == nil ? policy : policy.replacingMode(.silentAllow)
        let (action, cause) = judged.judge(domain, matcher: matcher)

        if action == .deny {
            stats.incrBlocked()
            onBlock?(domain, nil)
            note(domain, blocked: true, cause)
            if let resp = DNSWire.nxResponse(for: payload) { reply(resp) } else { reply(nil) }
            return
        }

        if action == .ask {
            // The query gets exactly one reply. A human answer, a timeout
            // default, and a late duplicate answer can all arrive for the same
            // ask, and only the first one is allowed to settle the query.
            var answered = false
            let answerLock = NSLock()
            let settleOnce: (Bool) -> Void = { [weak self] allow in
                answerLock.lock()
                if answered { answerLock.unlock(); return }
                answered = true
                answerLock.unlock()
                guard let self else { reply(nil); return }
                if !allow {
                    self.stats.incrBlocked()
                    self.onBlock?(domain, "ask-denied")
                    self.note(domain, blocked: true, (.alert, nil))
                    if let resp = DNSWire.nxResponse(for: payload) { reply(resp) } else { reply(nil) }
                    return
                }
                self.forward(payload: payload, domain: domain, policy: policy, fallback: fallback, reply: reply)
            }
            let isAnswered: () -> Bool = {
                answerLock.lock(); defer { answerLock.unlock() }
                return answered
            }
            guard let onAsk else {
                // No ask handler is wired up, so there is nobody to ask. Fail
                // open rather than leave the resolver hanging.
                settleOnce(true)
                return
            }
            onAsk(domain, settleOnce)
            // Only a query that is still waiting needs a backstop. Asks that
            // the handler settled on the spot park no timer, so a flood of
            // them cannot pile up 65 seconds of retained replies.
            if !isAnswered() {
                askQueue.asyncAfter(deadline: .now() + askBackstopTimeout) { settleOnce(true) }
            }
            return
        }

        forward(payload: payload, domain: domain, policy: policy, fallback: fallback, reply: reply)
    }

    /// Sends an allowed lookup on. While the Mac's DNS points at the proxy,
    /// the name of the DoH server, and of the backup one (#899), goes to plain
    /// DNS (looking it up over DoH would need that same answer first, #819). With the switch on, so does
    /// any lookup DoH cannot answer: a hotel or café network that blocks DoH
    /// until you sign in must still be able to show its sign-in page (#160),
    /// and the DNS tab says when that happened (#806). A server that is there
    /// but refuses a lookup is no such network: see `forwardDoH` (#851). Pointed by hand, those
    /// lookups stay on DoH, as they always did, since nothing would say they
    /// went out unencrypted.
    private func forward(payload: Data, domain: String, policy: DNSPolicy, fallback: (servers: [String], bySwitch: Bool)?,
                         reply: @escaping (Data?) -> Void) {
        guard let fallback, !fallback.servers.isEmpty else {
            forwardDoH(payload: payload, domain: domain, policy: policy, reply: reply); return
        }
        let servers = fallback.servers
        if policy.isUpstreamHost(domain) {
            forwardPlain(payload: payload, domain: domain, policy: policy, servers: servers, reply: reply); return
        }
        guard fallback.bySwitch else {
            forwardDoH(payload: payload, domain: domain, policy: policy, reply: reply); return
        }
        forwardDoH(payload: payload, domain: domain, policy: policy, reply: reply) { [weak self] in
            self?.plainFallbacks.record()
            self?.forwardPlain(payload: payload, domain: domain, policy: policy, servers: servers, reply: reply)
        }
    }

    static func isUpstreamHost(_ domain: String, dohURL: String) -> Bool {
        guard let host = URL(string: dohURL)?.host?.lowercased() else { return false }
        return domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) == host
    }

    /// Hands an answer to the client unless it leads to a refused name or,
    /// with rebind protection on, to a private address.
    private func deliver(_ answer: Data, payload: Data, domain: String, policy: DNSPolicy,
                         reply: @escaping (Data?) -> Void) {
        // The name was allowed, but the answer may lead to a name that is
        // not, by a CNAME (#283) or an HTTPS or SVCB target (#549). The same
        // policy snapshot judges it.
        if let target = policy.refusedAliasTarget(in: answer, matcher: matcher) {
            stats.incrBlocked()
            onBlock?(domain, "via \(target)")
            note(domain, blocked: true, policy.aliasRefusal(target, matcher: matcher), target: target)
            reply(DNSWire.nxResponse(for: payload))
            return
        }
        if let address = policy.refusedPrivateAddress(in: answer, for: domain, matcher: matcher) {
            stats.incrBlocked()
            onBlock?(domain, DNSRebind.blockReason + address)
            note(domain, blocked: true, (.privateAddress, address))
            // Not NXDOMAIN, which would say the name has no records of any
            // type: a name can have a private AAAA next to a public A.
            reply(DNSWire.noDataResponse(for: payload))
            return
        }
        stats.incrAllowed()
        if let ips = DNSWire.extractAnswers(answer) {
            onResolve?(domain, ips)
        }
        // Only a rule that allows a name says why it was allowed; an ask rule
        // here means the alert let it through.
        let judged = policy.judge(domain, matcher: matcher)
        note(domain, blocked: false, judged.action == .allow ? judged.cause : nil)
        reply(answer)
    }

    private func note(_ domain: String, blocked: Bool, _ cause: DNSPolicy.Cause?, target: String? = nil) {
        onLookup?(DNSLookup(observedAt: Date(), domain: domain, blocked: blocked,
                            cause: cause?.kind, detail: cause?.detail, target: target?.lowercased()))
    }

    /// Plain DNS over UDP to each server in turn until one gives a reply to
    /// the same question. SERVFAIL when none does.
    private func forwardPlain(payload: Data, domain: String, policy: DNSPolicy, servers: [String],
                              reply: @escaping (Data?) -> Void) {
        guard let server = servers.first else {
            stats.incrAllowed()
            note(domain, blocked: false, (.unanswered, nil))
            PSLog.error(PSLog.dns, "plain dns fallback failed: no server answered")
            reply(DNSWire.servFailResponse(for: payload)); return
        }
        let rest = Array(servers.dropFirst())
        let conn = NWConnection(host: NWEndpoint.Host(server),
                                port: NWEndpoint.Port(rawValue: plainDNSPort) ?? 53, using: .udp)
        let lock = NSLock()
        var settled = false
        let settle: (Data?) -> Void = { [weak self] answer in
            lock.lock()
            if settled { lock.unlock(); return }
            settled = true
            lock.unlock()
            conn.cancel()
            guard let self else { reply(nil); return }
            if let answer, let valid = DNSWire.validatedResponse(answer, for: payload) {
                self.deliver(valid, payload: payload, domain: domain, policy: policy, reply: reply)
            } else {
                self.forwardPlain(payload: payload, domain: domain, policy: policy, servers: rest, reply: reply)
            }
        }
        conn.stateUpdateHandler = { state in
            if case .failed = state { settle(nil) }
        }
        conn.start(queue: upstreamQueue)
        conn.send(content: payload, completion: .contentProcessed { error in
            if error != nil { settle(nil) }
        })
        conn.receiveMessage { data, _, _, _ in settle(data) }
        upstreamQueue.asyncAfter(deadline: .now() + 2) { settle(nil) }
    }

    /// How long after each refusal a lookup is sent to the DoH server again.
    /// Free resolvers limit bursts and answer the lookups over the limit with
    /// HTTP 429 or 403; the limit clears within a fraction of a second.
    static let refusalRetryDelays: [TimeInterval] = [0.3, 0.6, 1.2]
    /// How long after its last answer a DoH server that refuses a lookup, or
    /// lets one time out, still counts as working.
    static let upstreamWorkingWindow: TimeInterval = 10
    /// While the first DoH server is down, how often a lookup is sent to it as
    /// well as to the backup, to see whether it is back (#899).
    static let firstServerRetryInterval: TimeInterval = 5
    private let answeredLock = NSLock()
    /// When each DoH server last answered a lookup, by its URL.
    private var lastAnswered: [String: Date] = [:]
    /// The DoH servers that could not be reached and have not answered since.
    /// Kept only while a backup is set.
    private var down: Set<String> = []
    private var firstServerRetriedAt: Date?

    private func noteAnswered(_ dohURL: String) {
        answeredLock.lock(); defer { answeredLock.unlock() }
        // Older answers count for nothing, so servers no longer used go too.
        let oldest = now().addingTimeInterval(-Self.upstreamWorkingWindow)
        lastAnswered = lastAnswered.filter { $0.value >= oldest }
        lastAnswered[dohURL] = now()
        down.remove(dohURL)
    }

    /// Whether the DoH server at `dohURL` answered any lookup since `date`.
    /// An answer from the future means the Mac's clock was set back, so it
    /// says nothing about the server now and doesn't count.
    private func upstreamAnswered(_ dohURL: String, since date: Date) -> Bool {
        answeredLock.lock(); defer { answeredLock.unlock() }
        return lastAnswered[dohURL].map { $0 >= date && $0 <= now() } ?? false
    }

    private func noteUnreachable(_ dohURL: String, isFirst: Bool) {
        answeredLock.lock(); defer { answeredLock.unlock() }
        // The next lookup already tries the first server again, so one slow
        // lookup on a quiet Mac doesn't keep the others on the backup.
        if down.insert(dohURL).inserted, isFirst { firstServerRetriedAt = nil }
    }

    /// A lookup sent to the first server while it counts as down.
    private final class FirstServerTry {
        /// Answers from the backup that count only if this try fails.
        var heldAnswers = 0
    }
    private var latestTry: FirstServerTry?

    private func beginFirstServerTry() -> FirstServerTry {
        answeredLock.lock(); defer { answeredLock.unlock() }
        let attempt = FirstServerTry()
        latestTry = attempt
        return attempt
    }

    /// Runs after `askDoH` noted whether the server answered.
    private func endFirstServerTry(_ attempt: FirstServerTry, first: String) {
        answeredLock.lock()
        if latestTry === attempt { latestTry = nil }
        let count = down.contains(first) ? attempt.heldAnswers : 0
        answeredLock.unlock()
        for _ in 0..<count { backupAnswers.record() }
    }

    /// Counts a lookup the backup answered while the first server was down.
    /// The reply to the app never waits for this. While a try of the first
    /// server is still open, the count waits for it: if that server answers,
    /// it is back, and the backup was only faster (#930).
    private func countBackupAnswer(first: String) {
        answeredLock.lock()
        guard down.contains(first) else { answeredLock.unlock(); return }
        if let latestTry { latestTry.heldAnswers += 1; answeredLock.unlock(); return }
        answeredLock.unlock()
        backupAnswers.record()
    }

    private enum Route { case first, backup, both }

    /// Whom to ask while a backup is set. Both at once when neither answered
    /// last time, so a network that blocks DoH costs one timeout, not two.
    private func route(first: String, backup: String) -> Route {
        answeredLock.lock(); defer { answeredLock.unlock() }
        guard down.contains(first) else { return .first }
        if down.contains(backup) { return .both }
        let time = now()
        if let last = firstServerRetriedAt, last <= time,
           time.timeIntervalSince(last) < Self.firstServerRetryInterval { return .backup }
        firstServerRetriedAt = time
        return .both
    }

    /// How asking one DoH server ended.
    private enum DoHOutcome {
        case answered(Data)
        /// The server gave no answer, but answers other lookups.
        case failed(String)
        case unreachable(String)
    }

    /// Asks the DoH server, or the backup one when the first can't be reached
    /// (#899). `onUnreachable` is the way out to plain DNS and runs only when
    /// no server could be reached; see `askDoH` for what counts as that.
    ///
    /// Once the first server is down, lookups go straight to the backup, and
    /// one every few seconds to both, until the first one answers again.
    private func forwardDoH(payload: Data, domain: String, policy: DNSPolicy, reply: @escaping (Data?) -> Void,
                            onUnreachable: (() -> Void)? = nil) {
        let finish: (DoHOutcome) -> Void = { outcome in
            let reason: String
            switch outcome {
            case .answered(let answer):
                self.deliver(answer, payload: payload, domain: domain, policy: policy, reply: reply); return
            case .unreachable(let why):
                if let onUnreachable {
                    PSLog.error(PSLog.dns, "doh upstream failed, asking the network's dns instead: \(why)")
                    onUnreachable(); return
                }
                reason = why
            case .failed(let why):
                reason = why
            }
            // The resolver could not answer. The client gets SERVFAIL, the
            // standard "upstream failed" reply, at once instead of an HTTP
            // error page parsed as DNS or a wait for its own timeout.
            self.stats.incrAllowed()
            self.note(domain, blocked: false, (.unanswered, nil))
            PSLog.error(PSLog.dns, "doh upstream failed: \(reason)")
            reply(DNSWire.servFailResponse(for: payload))
        }
        let first = policy.dohURL
        guard let backup = policy.backupDoHURL else {
            askDoH(first, payload: payload, then: finish); return
        }
        let finishByBackup: (DoHOutcome) -> Void = { outcome in
            if case .answered = outcome { self.countBackupAnswer(first: first) }
            finish(outcome)
        }
        let askFirst = { (then: @escaping (DoHOutcome) -> Void) in
            self.askDoH(first, payload: payload, noteDown: true, isFirst: true, then: then)
        }
        let askBackup = { (then: @escaping (DoHOutcome) -> Void) in
            self.askDoH(backup, payload: payload, noteDown: true, then: then)
        }
        switch route(first: first, backup: backup) {
        case .first:
            askFirst { outcome in
                guard case .unreachable(let reason) = outcome else { finish(outcome); return }
                PSLog.error(PSLog.dns, "doh upstream failed, asking the backup server instead: \(reason)")
                askBackup { outcome in
                    // The first server already failed this very lookup.
                    if case .answered = outcome { self.backupAnswers.record() }
                    finish(outcome)
                }
            }
        case .backup:
            askBackup { outcome in
                // Plain DNS only after both failed for this very lookup.
                if case .unreachable = outcome { askFirst(finish) } else { finishByBackup(outcome) }
            }
        case .both:
            let lock = NSLock()
            var settled = false
            var failedBefore: DoHOutcome?
            // The first answer wins. Without one, a server that is there and
            // only failed this lookup keeps the name off plain DNS.
            let arrive = { (outcome: DoHOutcome, finish: (DoHOutcome) -> Void) in
                lock.lock()
                if settled { lock.unlock(); return }
                var result = outcome
                if case .answered = outcome {} else {
                    guard let earlier = failedBefore else { failedBefore = outcome; lock.unlock(); return }
                    if case .failed = earlier { result = earlier }
                }
                settled = true
                lock.unlock()
                finish(result)
            }
            let attempt = beginFirstServerTry()
            askFirst { outcome in
                self.endFirstServerTry(attempt, first: first)
                arrive(outcome, finish)
            }
            askBackup { arrive($0, finishByBackup) }
        }
    }

    /// Sends one lookup to the DoH server at `dohURL`. It counts as
    /// unreachable only when it can't be reached, never because it refused
    /// or was slow with one lookup while it answers others: that would send
    /// the name out unencrypted, or to the backup server, although the server
    /// works (#851).
    ///
    /// - An HTTP error means the server is there and refused. The lookup is
    ///   sent again after a short wait, further times only while the server
    ///   answers others. If it still refuses, the lookup failed when the
    ///   server answered anything lately, and the server is unreachable
    ///   otherwise, so one that refuses everything doesn't take the Mac's DNS
    ///   away. It is not noted as down: it says no quickly, and other lookups
    ///   should still try it first.
    /// - A dropped connection is tried once more at once. An idle HTTP/2
    ///   connection the server closed shows up as this on the next lookup.
    /// - A lookup that times out failed when the server answered anything
    ///   lately, and the server is unreachable otherwise.
    /// - Any other failure (no connection, a reply that isn't DNS) means
    ///   unreachable at once unless the server answered another lookup since this
    ///   one was first sent, earlier tries included (#883), so a sign-in page
    ///   on a new network loads right away.
    ///
    /// With `noteDown`, an unreachable server is remembered for `route`.
    private func askDoH(_ dohURL: String, payload: Data, noteDown: Bool = false, isFirst: Bool = false,
                        attempt: Int = 0, reconnected: Bool = false, firstSent: Date? = nil,
                        then: @escaping (DoHOutcome) -> Void) {
        guard let url = URL(string: dohURL) else {
            then(.unreachable("the resolver address does not parse")); return
        }
        var req = URLRequest(url: url, timeoutInterval: 5)
        req.httpMethod = "POST"
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        req.httpBody = payload
        let sent = firstSent ?? now()
        let lately = { self.now().addingTimeInterval(-Self.upstreamWorkingWindow) }
        // The body is collected with a ceiling of one DNS message (#249), so a
        // resolver that sends more is cut off while it streams instead of
        // being buffered in full.
        BoundedDoH.shared.send(req) { data, response, error in
            switch Self.upstreamAnswer(data: data, response: response, error: error, query: payload) {
            case .answer(let answer):
                self.noteAnswered(dohURL)
                then(.answered(answer))
            case .refused(let status):
                let works = self.upstreamAnswered(dohURL, since: lately())
                guard attempt < Self.refusalRetryDelays.count, works || attempt == 0 else {
                    then(works ? .failed("HTTP \(status)") : .unreachable("HTTP \(status)")); return
                }
                self.upstreamQueue.asyncAfter(deadline: .now() + Self.refusalRetryDelays[attempt]) {
                    self.askDoH(dohURL, payload: payload, noteDown: noteDown, isFirst: isFirst,
                                attempt: attempt + 1, reconnected: reconnected, firstSent: sent, then: then)
                }
            case .failed(let reason):
                if !reconnected, (error as? URLError)?.code == .networkConnectionLost {
                    self.askDoH(dohURL, payload: payload, noteDown: noteDown, isFirst: isFirst,
                                attempt: attempt, reconnected: true, firstSent: sent, then: then)
                    return
                }
                let timedOut = (error as? URLError)?.code == .timedOut
                if self.upstreamAnswered(dohURL, since: timedOut ? lately() : sent) {
                    then(.failed(reason)); return
                }
                if noteDown { self.noteUnreachable(dohURL, isFirst: isFirst) }
                then(.unreachable(reason))
            }
        }
    }

    enum UpstreamAnswer: Equatable {
        case answer(Data)
        /// The server was reached and answered with this HTTP error status.
        case refused(Int)
        case failed(String)
    }

    /// What a DoH exchange gave back for `query`. Only a 2xx HTTP response
    /// whose body is a DNS reply to the same question counts as an answer
    /// (RFC 8484 section 4.2.1). Anything else, an HTTP 503 error page
    /// included, is an upstream failure and never reaches the client as DNS
    /// bytes (#210).
    static func upstreamAnswer(data: Data?, response: URLResponse?, error: Error?, query: Data) -> UpstreamAnswer {
        if let error { return .failed("\(error.localizedDescription)") }
        guard let http = response as? HTTPURLResponse else { return .failed("no HTTP response") }
        guard (200..<300).contains(http.statusCode) else { return .refused(http.statusCode) }
        guard let data, !data.isEmpty else { return .failed("HTTP \(http.statusCode) with an empty body") }
        guard data.count <= DNSWire.maxMessageBytes else {
            return .failed("HTTP \(http.statusCode) body of \(data.count) bytes is larger than a DNS message can be")
        }
        guard let answer = DNSWire.validatedResponse(data, for: query) else {
            return .failed("HTTP \(http.statusCode) body of \(data.count) bytes is not a DNS reply to the query")
        }
        return .answer(answer)
    }
}

/// DoH exchanges whose response body is capped at one DNS message (#249).
///
/// `URLSession.dataTask(with:completionHandler:)` holds the whole body in
/// memory before the handler sees any of it, whatever its size. Here every
/// chunk is counted as it arrives: a response that announces or delivers more
/// than `maxBytes` is cancelled at that point and completes with an
/// `oversizedResponse` error, which the proxy answers with SERVFAIL.
final class BoundedDoH: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    static let shared = BoundedDoH(maxBytes: DNSWire.maxMessageBytes)

    struct OversizedResponse: LocalizedError {
        let maxBytes: Int
        var errorDescription: String? { "the response is larger than \(maxBytes) bytes, the most a DNS message can be" }
    }

    typealias Completion = (Data?, URLResponse?, Error?) -> Void

    private final class Exchange {
        let completion: Completion
        var body = Data()
        var response: URLResponse?
        var failure: Error?
        init(completion: @escaping Completion) { self.completion = completion }
    }

    let maxBytes: Int
    private let lock = NSLock()
    private var exchanges: [Int: Exchange] = [:]
    private lazy var session: URLSession = {
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        queue.name = "io.isaaclins.freesnitch.dns.doh"
        return URLSession(configuration: .ephemeral, delegate: self, delegateQueue: queue)
    }()

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    /// Sends `request`; `completion` runs exactly once, on the session's
    /// delegate queue, with the body collected so far, the response and the
    /// error that ended the exchange.
    func send(_ request: URLRequest, completion: @escaping Completion) {
        lock.lock()
        let task = session.dataTask(with: request)
        exchanges[task.taskIdentifier] = Exchange(completion: completion)
        lock.unlock()
        task.resume()
    }

    private func exchange(for task: URLSessionTask) -> Exchange? {
        lock.lock(); defer { lock.unlock() }
        return exchanges[task.taskIdentifier]
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let exchange = exchange(for: dataTask) else { completionHandler(.cancel); return }
        exchange.response = response
        // A resolver that says up front it will send too much is refused
        // before a single body byte is read.
        if response.expectedContentLength > Int64(maxBytes) {
            exchange.failure = OversizedResponse(maxBytes: maxBytes)
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let exchange = exchange(for: dataTask), exchange.failure == nil else { return }
        // Counted before appending, so the buffer never grows past the
        // ceiling even when the length was not announced or was a lie.
        guard data.count <= maxBytes - exchange.body.count else {
            exchange.failure = OversizedResponse(maxBytes: maxBytes)
            exchange.body = Data()
            dataTask.cancel()
            return
        }
        exchange.body.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let exchange = exchanges.removeValue(forKey: task.taskIdentifier)
        lock.unlock()
        guard let exchange else { return }
        if let failure = exchange.failure {
            exchange.completion(nil, exchange.response, failure)
        } else {
            exchange.completion(exchange.body, exchange.response ?? task.response, error)
        }
    }
}

/// How many times something happened in the last `window` seconds, kept as
/// one counter per `bucket` seconds so a network where every lookup falls
/// back costs a few dozen integers, not a timestamp per lookup (#806). The clock is
/// passed in so the harness can move time without waiting.
final class RecentCount: @unchecked Sendable {
    let window: TimeInterval
    let bucket: TimeInterval
    private let now: () -> Date
    private let lock = NSLock()
    /// Bucket number (seconds since 1970 divided by `bucket`) to its count.
    private var buckets: [Int: Int] = [:]

    init(window: TimeInterval = 600, bucket: TimeInterval = 10, now: @escaping () -> Date = Date.init) {
        self.window = window
        self.bucket = bucket
        self.now = now
    }

    private func index(_ date: Date) -> Int { Int((date.timeIntervalSince1970 / bucket).rounded(.down)) }

    /// The oldest bucket still inside the window. A bucket counts while any
    /// part of it is, so an event is reported for up to one bucket (10
    /// seconds by default) longer than `window`, never for less.
    private func oldestKept(at date: Date) -> Int { index(date.addingTimeInterval(-window)) }

    func record() {
        let date = now()
        lock.lock(); defer { lock.unlock() }
        buckets[index(date), default: 0] += 1
        let oldest = oldestKept(at: date)
        buckets = buckets.filter { $0.key >= oldest }
    }

    func count() -> Int {
        let oldest = oldestKept(at: now())
        lock.lock(); defer { lock.unlock() }
        return buckets.reduce(0) { $1.key >= oldest ? $0 + $1.value : $0 }
    }
}

final class DNSStats: @unchecked Sendable {
    private let lock = NSLock()
    private var queries = 0
    private var blocked = 0
    private var allowed = 0
    func incrQueries() { lock.lock(); queries += 1; lock.unlock() }
    func incrBlocked() { lock.lock(); blocked += 1; lock.unlock() }
    func incrAllowed() { lock.lock(); allowed += 1; lock.unlock() }
    func snapshot() -> (queries: Int, blocked: Int, allowed: Int) {
        lock.lock(); defer { lock.unlock() }
        return (queries, blocked, allowed)
    }
}

/// What DNS rebind protection (#852) takes for a private address and for a
/// local name.
enum DNSRebind {
    /// Starts the reason `onBlock` gets; the address follows.
    static let blockReason = "private address "

    /// Endings no public DNS server answers for, so nobody on the internet
    /// controls a name under them: RFC 6762 (`local`, and the ones its
    /// appendix G lists), RFC 8375 (`home.arpa`), RFC 6761 (`localhost`),
    /// ICANN's `internal`, and the default of many routers (`localdomain`).
    static let localSuffixes = ["local", "lan", "home.arpa", "internal", "localdomain", "localhost",
                                "home", "corp", "intranet", "private"]

    /// Whether `name` is meant to be local: one label, or a local ending.
    static func isLocalName(_ name: String) -> Bool {
        let name = name.lowercased()
        return !name.contains(".") || localSuffixes.contains { name.hasSuffix("." + $0) || name == $0 }
    }

    /// Private, link-local, loopback and unspecified addresses, given as the
    /// 4 or 16 bytes of an A or AAAA record. 100.64.0.0/10 is not among them:
    /// it is carrier address space, and Tailscale's names point into it.
    static func isPrivate(_ address: Data) -> Bool {
        let b = [UInt8](address)
        if b.count == 4 {
            switch (b[0], b[1]) {
            case (0, _), (10, _), (127, _), (169, 254), (172, 16...31), (192, 168): return true
            default: return false
            }
        }
        guard b.count == 16 else { return false }
        // fc00::/7 unique local, fe80::/10 link-local, fec0::/10 site-local.
        if b[0] & 0xfe == 0xfc || (b[0] == 0xfe && b[1] & 0x80 != 0) { return true }
        // An IPv4 address inside an IPv6 one: mapped (::ffff:a.b.c.d) or the
        // old compatible form (::a.b.c.d), which also covers :: and ::1 as
        // 0.0.0.0 and 0.0.0.1.
        guard b[..<10].allSatisfy({ $0 == 0 }), b[10] == b[11], b[10] == 0 || b[10] == 0xff else { return false }
        return isPrivate(Data(b[12...]))
    }

    static func text(_ address: Data) -> String {
        IPv4Address(address).map { "\($0)" } ?? IPv6Address(address).map { "\($0)" } ?? ""
    }
}

enum DNSWire {
    struct Question { let name: String; let type: UInt16; let cls: UInt16 }

    /// The largest DNS message there can be: DNS over TCP carries each one
    /// behind a two byte length (RFC 1035 section 4.2.2), and a UDP payload
    /// is smaller still.
    static let maxMessageBytes = 65_535

    /// `reply` behind its two byte TCP length prefix. A reply that does not
    /// fit the prefix becomes SERVFAIL for `query` instead, so the client
    /// never gets a length that does not match the bytes after it (#249).
    static func tcpFrame(_ reply: Data, for query: Data) -> Data? {
        let message: Data
        if reply.count <= maxMessageBytes {
            message = reply
        } else if let servFail = servFailResponse(for: query), servFail.count <= maxMessageBytes {
            message = servFail
        } else {
            return nil
        }
        var framed = Data([UInt8(message.count >> 8), UInt8(message.count & 0xff)])
        framed.append(message)
        return framed
    }

    static func firstQuestion(_ data: Data) -> Question? {
        guard data.count > 12 else { return nil }
        var pos = 12
        guard let (name, end) = readName(data, from: pos) else { return nil }
        pos = end
        guard pos + 4 <= data.count else { return nil }
        let type = UInt16(data[pos]) << 8 | UInt16(data[pos+1])
        let cls = UInt16(data[pos+2]) << 8 | UInt16(data[pos+3])
        return Question(name: name, type: type, cls: cls)
    }

    static func readName(_ data: Data, from start: Int) -> (String, Int)? {
        var labels: [String] = []
        var pos = start
        var jumped = false
        var endOfFirstName = start
        var safety = 0
        while pos < data.count {
            safety += 1
            if safety > 128 { return nil }
            let len = Int(data[pos])
            if len == 0 {
                pos += 1
                if !jumped { endOfFirstName = pos }
                return (labels.joined(separator: "."), endOfFirstName)
            }
            if (len & 0xc0) == 0xc0 {
                guard pos + 1 < data.count else { return nil }
                let offset = ((len & 0x3f) << 8) | Int(data[pos+1])
                if !jumped { endOfFirstName = pos + 2 }
                pos = offset
                jumped = true
                continue
            }
            pos += 1
            guard pos + len <= data.count else { return nil }
            let label = data.subdata(in: pos..<(pos+len))
            labels.append(String(data: label, encoding: .utf8) ?? "?")
            pos += len
        }
        return nil
    }

    static func nxResponse(for query: Data) -> Data? {
        guard query.count > 12 else { return nil }
        var resp = query
        // flags: QR=1, AA=1, RCODE=3 (NXDOMAIN), RD copied
        let rd = resp[2] & 0x01
        resp[2] = 0x80 | rd // QR=1
        resp[3] = 0x83      // RA=1, RCODE=3 NXDOMAIN
        // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        resp[6] = 0; resp[7] = 0
        resp[8] = 0; resp[9] = 0
        resp[10] = 0; resp[11] = 0
        return resp
    }

    /// SERVFAIL for `query`: the header with QR and RA set, the client's
    /// RD bit and opcode kept, and its question echoed back so the stub can
    /// match the reply. Records after the question are dropped.
    static func servFailResponse(for query: Data) -> Data? { emptyResponse(for: query, rcode: 2) }

    /// NOERROR without records for `query`: the name exists, but has nothing
    /// of the type asked for.
    static func noDataResponse(for query: Data) -> Data? { emptyResponse(for: query, rcode: 0) }

    private static func emptyResponse(for query: Data, rcode: UInt8) -> Data? {
        let query = Data(query)
        guard query.count >= 12 else { return nil }
        var resp = Data(query.prefix(12))
        resp[2] = 0x80 | (query[2] & 0x79)  // QR=1, opcode and RD kept, AA/TC clear
        resp[3] = 0x80 | rcode              // RA=1
        resp[6] = 0; resp[7] = 0
        resp[8] = 0; resp[9] = 0
        resp[10] = 0; resp[11] = 0
        if let end = questionEnd(query) {
            resp.append(query.subdata(in: 12..<end))
            resp[4] = 0; resp[5] = 1
        } else {
            resp[4] = 0; resp[5] = 0
        }
        return resp
    }

    /// End offset of the first question in `data`, if it parses.
    private static func questionEnd(_ data: Data) -> Int? {
        guard data.count > 12, let (_, end) = readName(data, from: 12), end + 4 <= data.count else { return nil }
        return end + 4
    }

    /// `body` if it is a DNS reply to `query`: a full header with QR set,
    /// the query's opcode and, when it carries a question, the query's name
    /// (any case), type and class. The ID is set to the query's, since RFC
    /// 8484 lets a client send ID 0 and some resolvers answer with 0. Nil for
    /// anything else, such as an HTML or text error page.
    static func validatedResponse(_ body: Data, for query: Data) -> Data? {
        // Copies start at index 0, which the readers below assume.
        var resp = Data(body)
        let query = Data(query)
        guard resp.count >= 12, query.count >= 12 else { return nil }
        guard resp[2] & 0x80 != 0 else { return nil }                  // QR: a response
        guard resp[2] & 0x78 == query[2] & 0x78 else { return nil }    // same opcode
        let qdcount = Int(UInt16(resp[4]) << 8 | UInt16(resp[5]))
        if qdcount > 0 {
            guard let asked = firstQuestion(query), let got = firstQuestion(resp) else { return nil }
            guard got.name.lowercased() == asked.name.lowercased(),
                  got.type == asked.type, got.cls == asked.cls else { return nil }
        } else {
            // Only an error reply may leave the question out (FORMERR,
            // SERVFAIL, NOTIMP, REFUSED); an answer without one is not to
            // this query.
            guard resp[3] & 0x0f != 0 else { return nil }
        }
        resp[0] = query[0]
        resp[1] = query[1]
        return resp
    }

    /// Each well-formed record in the answer section, or in every section, as
    /// its type and where its data sits. Stops at the first record that does
    /// not parse.
    static func answerRecords(_ data: Data, everySection: Bool = false) -> [(type: UInt16, start: Int, length: Int)]? {
        guard data.count > 12 else { return nil }
        // The answer count, then the authority and additional counts.
        let ancount = (everySection ? [6, 8, 10] : [6]).reduce(0) { $0 + (Int(data[$1]) << 8 | Int(data[$1 + 1])) }
        guard ancount > 0 else { return [] }
        var pos = 12
        // skip question
        guard firstQuestion(data) != nil else { return nil }
        if let (_, end) = readName(data, from: 12) { pos = end + 4 } else { return nil }
        var out: [(type: UInt16, start: Int, length: Int)] = []
        for _ in 0..<ancount {
            guard let (_, end) = readName(data, from: pos) else { break }
            pos = end
            guard pos + 10 <= data.count else { break }
            let type = UInt16(data[pos]) << 8 | UInt16(data[pos+1])
            let rdlen = Int(UInt16(data[pos+8]) << 8 | UInt16(data[pos+9]))
            pos += 10
            guard pos + rdlen <= data.count else { break }
            out.append((type, pos, rdlen))
            pos += rdlen
        }
        return out
    }

    /// The names the answer section points to, lowercased and without a
    /// trailing dot, in record order: each CNAME target (#283) and the
    /// TargetName of each HTTPS or SVCB record (types 65 and 64, #549). A
    /// client connects to an HTTPS or SVCB target the way it follows a CNAME,
    /// so both are judged the same. The record's RDATA is its 2-byte
    /// SvcPriority followed by the TargetName (RFC 9460 section 2.2). A
    /// TargetName of "." means the record's own name (ServiceMode) or "no
    /// service" (AliasMode), names nothing new and is left out. Empty for an
    /// answer that does not parse.
    static func aliasTargets(_ data: Data) -> [String] {
        (answerRecords(data) ?? []).compactMap { record in
            let nameStart: Int
            switch record.type {
            case 5: nameStart = record.start
            case 64, 65: nameStart = record.start + 2
            default: return nil
            }
            guard nameStart < record.start + record.length,
                  let (name, end) = readName(data, from: nameStart),
                  end <= record.start + record.length, !name.isEmpty else { return nil }
            return name.lowercased()
        }
    }

    /// Every address `data` gives the client, as raw bytes: A and AAAA records
    /// in any section, since a resolver may put the addresses of an HTTPS
    /// target behind the answer, and the address hints inside HTTPS and SVCB
    /// records (RFC 9460 section 7.3), which a browser may connect to without
    /// asking for the address itself.
    static func addresses(_ data: Data) -> [Data] {
        var out: [Data] = []
        for record in answerRecords(data, everySection: true) ?? [] {
            let end = record.start + record.length
            switch record.type {
            case 1 where record.length == 4, 28 where record.length == 16:
                out.append(data.subdata(in: record.start..<end))
            case 64, 65:
                // SvcPriority, TargetName, then parameters: key, length, value.
                guard record.length > 2, var (_, pos) = readName(data, from: record.start + 2) else { continue }
                while pos + 4 <= end {
                    let key = Int(data[pos]) << 8 | Int(data[pos + 1])
                    let next = pos + 4 + (Int(data[pos + 2]) << 8 | Int(data[pos + 3]))
                    guard next <= end else { break }
                    if let size = [4: 4, 6: 16][key] {   // ipv4hint, ipv6hint
                        for start in stride(from: pos + 4, to: next, by: size) where start + size <= next {
                            out.append(data.subdata(in: start..<start + size))
                        }
                    }
                    pos = next
                }
            default: continue
            }
        }
        return out
    }

    /// The addresses in the answer's A and AAAA records, as text. IPv6 is in
    /// the short form connections are recorded with (`2001:db8::71`), because
    /// Insights and the Network Monitor find an address's name by comparing
    /// the two as text (#890).
    static func extractAnswers(_ data: Data) -> [String]? {
        guard let records = answerRecords(data) else { return nil }
        var out: [String] = []
        for record in records {
            let type = record.type, rdlen = record.length, pos = record.start
            if type == 1 && rdlen == 4 {
                let ip = "\(data[pos]).\(data[pos+1]).\(data[pos+2]).\(data[pos+3])"
                out.append(ip)
            } else if type == 28 && rdlen == 16 {
                var address = in6_addr()
                withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: data[pos..<pos + 16]) }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                guard inet_ntop(AF_INET6, &address, &text, socklen_t(text.count)) != nil else { continue }
                out.append(String(cString: text))
            }
        }
        return out
    }
}
