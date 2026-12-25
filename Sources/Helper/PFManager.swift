import Foundation

final class PFManager: @unchecked Sendable {
    // Keep the established anchor name so a rename cannot strand active firewall rules.
    static let anchorName = "puresnitch"
    private let anchorPath: String
    private let pfctl: String
    private let pfConfPath: String
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.pf")
    /// Whether this helper loaded the anchor. Written under both `applyLock`
    /// and `stateLock` (`setAnchorState`), so loading decisions read it under
    /// `applyLock` and status reads it under `stateLock` without waiting on a
    /// pfctl call (#646).
    private var loaded = false
    /// True after a helper start could not confirm that the anchor a previous
    /// helper left in the kernel is empty (#510). Those old rules may still
    /// block, so status reports pf as active, but nothing new is loaded on
    /// account of it: `loaded` stays false, so rule edits, feed refreshes and
    /// expiry renders keep skipping the anchor. A later install or a turn-off
    /// that empties the anchor clears it. Guarded like `loaded`, and always
    /// changed together with it, so status reads both in one snapshot.
    private var leftoverMayBeActive = false

    /// The pf table the address feeds are rendered into. It is a table rather
    /// than one rule per entry, so a feed of a hundred thousand networks stays
    /// one pf object instead of a hundred thousand rules.
    static let ipBlocklistTable = "freesnitch_ipblock"
    /// The tag an app's outgoing allow puts on its packets, so the address
    /// feed can let them through without that allow being `quick` (#328).
    static let appAllowTag = "freesnitch_app_allow"

    /// What a TCP pass for connections that are already open ends with (#935).
    ///
    /// A pass keeps state, and pf adds `flags S/SA` to it, so for TCP it only
    /// matches the packet that opens a connection. One opened before the
    /// anchor was loaded has no state, so its packets would skip the pass and
    /// meet a lower-priority deny or a feed. A second pass with these options
    /// takes them: `flags /S` is every packet without SYN, so it can never
    /// open a connection or answer one (SYN+ACK), and `no state` because a
    /// state made midway lacks the window scale from the handshake, and pf
    /// would drop packets it takes for out of window (pf.conf(5), `flags`).
    static let openTCP = " flags /S no state"
    /// macOS gives the Mac's own outgoing connections a local port from here
    /// up (`net.inet.ip.portrange.first`).
    static let firstEphemeralPort = 49152

    private let stateLock = NSLock()
    private var ipBlocklist: IPBlocklistSet = .empty
    /// True after pf refused the anchor with the address table in it and the
    /// anchor was loaded without it, so the feeds are blocking nothing even
    /// though enforcement is on (#209).
    private var ipBlocklistRefused = false
    private var resolverAddresses: [String] = []
    private var lastRules: [Rule] = []
    /// The rules the app last said the Network Extension is filtering with
    /// (`ExtensionHeldRules.accepted`), so the denies pf would apply too
    /// widely can be left to it (#181). Empty until the app says so. Guarded
    /// by `stateLock`.
    private var extensionRules: [Rule] = []
    /// Whether the running pf ruleset sends packets through the anchor, as
    /// last read from `pfctl -s rules`: nil while enforcement is off or the
    /// read failed. Guarded by `stateLock` (#485).
    private var anchorAttached: Bool?
    private var anchorAttachmentCheckedAt: Date?
    /// Bumped each time enforcement is turned off, so a ruleset read that
    /// started before can tell it belongs to an earlier enable and records
    /// nothing, even when enforcement is back on by the time it finishes
    /// (#677). Guarded by `stateLock`.
    private var attachmentGeneration: UInt64 = 0
    /// Held while the running ruleset is read for the attach (#485).
    private let attachmentReadLock = NSLock()

    /// Serializes every write and load of the anchor, so the expiry timer can
    /// never load an older rule set over a newer one.
    private let applyLock = NSLock()
    /// Fires when the next temporary rule runs out. Guarded by `applyLock`.
    private var expiryTimer: DispatchSourceTimer?

    /// Invalid rules are omitted from the anchor, but their rejection is sent
    /// to the helper event stream so the GUI can show it to the user.
    var onWarning: ((String) -> Void)?

    /// The paths are parameters only so a harness can point them at a scratch
    /// file and a stub; the helper always uses the defaults.
    init(anchorPath: String = "/etc/pf.anchors/puresnitch", pfctl: String = "/sbin/pfctl",
         pfConfPath: String = "/etc/pf.conf") {
        self.anchorPath = anchorPath
        self.pfctl = pfctl
        self.pfConfPath = pfConfPath
    }

    /// Loads the anchor with `rules`, the policy in force right now. Loading
    /// it empty left pf enforcing none of the user's rules until the next
    /// rule change, and the next feed refresh then rendered whatever rules
    /// were recorded before enforcement went off (issue #185).
    ///
    /// `rules` is read under `applyLock`, as in `applyRules`, so whichever
    /// call takes the lock last renders the newest published policy.
    func install(rules readRules: @autoclosure () -> [Rule]) throws {
        applyLock.lock()
        defer { applyLock.unlock() }
        let rules = readRules()
        stateLock.lock()
        lastRules = rules
        stateLock.unlock()
        try ensureMainPFConfReferencesAnchor()
        try run(pfctl, ["-E"]) // enable pf
        // Use the same fail-open load path as later rule/feed updates. If a
        // feed table is rejected, the user's anchor still gets loaded without
        // the feed rather than leaving enforcement in a half-applied state.
        try writeAndLoad(rules: rules)
        setAnchorState(loaded: true, leftoverMayBeActive: false)
        attachmentReadLock.lock()
        let attached = checkAnchorAttachment()
        attachmentReadLock.unlock()
        if attached == false {
            PSLog.error(PSLog.pf, "\(public: PFManager.anchorNotAttachedMessage)")
            onWarning?(PFManager.anchorNotAttachedMessage)
        }
    }

    /// What the user is told when the anchor holds the rules but the running
    /// ruleset does not attach it. FreeFirewall adds the attach to /etc/pf.conf,
    /// which macOS loads at startup, but does not reload pf.conf itself:
    /// that replaces the whole main ruleset and drops the rules a VPN or
    /// another firewall added since, so their protection could silently stop
    /// (#485). Waiting for the restart only delays FreeFirewall's own pf rules.
    static let anchorNotAttachedMessage =
        "FreeFirewall's IP blocklists start blocking after you restart this Mac: pf only attaches "
        + "FreeFirewall's anchor when macOS reads /etc/pf.conf at startup. Your rules already apply "
        + "to new connections."

    /// The clock the re-read interval is measured with; tests move it.
    var now: () -> Date = Date.init

    /// Whether the running ruleset attaches the anchor, nil while enforcement
    /// is off or when it has never been read. While enforcement is on the
    /// answer is read again at most once a minute, so a pf.conf reload by
    /// macOS, a VPN or another tool updates it without a rule change. A read
    /// that fails keeps the last answer instead of hiding a known detach.
    var isAnchorAttached: Bool? {
        guard let due = attachmentReadDue() else { return nil }
        guard due.stale else { return due.attached }
        // One read at a time: status calls that arrive while a read runs
        // take its answer instead of reading the ruleset again.
        attachmentReadLock.lock()
        defer { attachmentReadLock.unlock() }
        guard let again = attachmentReadDue() else { return nil }
        return again.stale ? checkAnchorAttachment() : again.attached
    }

    /// The last answer and whether it is due to be read again; nil while
    /// enforcement is off.
    private func attachmentReadDue() -> (attached: Bool?, stale: Bool)? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard loaded else { return nil }
        let stale = anchorAttachmentCheckedAt.map { now().timeIntervalSince($0) >= 60 } ?? true
        return (anchorAttached, stale)
    }

    /// Reads the running main ruleset and records whether it attaches the
    /// anchor. Only reads: nothing here changes pf. A read that finishes after
    /// enforcement was turned off records nothing, so an off helper never
    /// reports an attachment, and neither does one that started before a
    /// turn-off and finishes after the next enable (#677).
    @discardableResult
    private func checkAnchorAttachment() -> Bool? {
        stateLock.lock()
        let generation = attachmentGeneration
        stateLock.unlock()
        let read = (try? run(pfctl, ["-s", "rules"], quiet: true)).map(PFManager.rulesetAttachesAnchor)
        stateLock.lock()
        defer { stateLock.unlock() }
        guard loaded, attachmentGeneration == generation else { return nil }
        if let read { anchorAttached = read }
        anchorAttachmentCheckedAt = now()
        return anchorAttached
    }

    /// Whether `pfctl -s rules` output has a top-level attach of the anchor
    /// for all traffic. pfctl prints the attach from pf.conf as
    /// `anchor "puresnitch" all`.
    static func rulesetAttachesAnchor(_ output: String) -> Bool {
        pfConfDirectives(output).contains { $0 == ["anchor", anchorName] || $0 == ["anchor", anchorName, "all"] }
    }

    /// Turns enforcement off. Throws when FreeFirewall cannot confirm the kernel
    /// anchor is empty: the old rules may still be in force, so reporting
    /// success would show the firewall off while it can still block (issue
    /// #211). The anchor then stays marked as loaded, so status keeps saying
    /// pf is active and rule edits keep reaching the rules that are left.
    func uninstall() throws {
        applyLock.lock()
        defer { applyLock.unlock() }
        if let error = unloadLocked() { throw error }
    }

    /// Run once when the helper starts, before it accepts any client. The
    /// kernel keeps the anchor a previous helper loaded, and pf.conf loads the
    /// anchor file at boot, but a new helper starts with enforcement off and
    /// says so. Leaving those rules in force meant rule edits were only
    /// recorded and pf kept enforcing what the user had since changed (issue
    /// #189). Clearing them fails open: the app turns enforcement back on with
    /// the current rules as soon as it reconnects. Throws when the kernel
    /// anchor could not be confirmed empty: no client is connected yet to hear
    /// a warning, so the helper reports it in its status instead, and pf keeps
    /// reading as active until a turn-off or install settles the anchor
    /// (issue #510). The anchor is not marked loaded, so no rules are loaded
    /// just because the cleanup failed.
    func clearLeftoverAnchor() throws {
        applyLock.lock()
        defer { applyLock.unlock() }
        if let error = unloadLocked() {
            setAnchorState(loaded: loaded, leftoverMayBeActive: true)
            throw error
        }
    }

    /// Empties the anchor in the kernel and in the file pf.conf loads it from.
    /// Flushing only the kernel left the last rules in the file, so any later
    /// load of pf.conf (boot, a VPN, another tool) brought them back while
    /// FreeFirewall reported enforcement off (issue #190). The file is emptied,
    /// not deleted: pf.conf still names it, and a missing file would make that
    /// load fail. Caller holds `applyLock`.
    ///
    /// The kernel anchor counts as empty when either the flush or loading an
    /// empty rule set into it succeeds. When both fail, nothing confirms the
    /// old rules are gone, so the anchor keeps its loaded state and its expiry
    /// timer, and the error is returned for the caller to report (issue #211).
    @discardableResult
    private func unloadLocked() -> Error? {
        if FileManager.default.fileExists(atPath: anchorPath) {
            do {
                try PFManager.emptyAnchor.write(toFile: anchorPath, atomically: true, encoding: .utf8)
            } catch {
                PSLog.error(PSLog.pf, "could not empty \(public: anchorPath): \(error: error)")
                onWarning?("PF could not empty \(anchorPath), so a later load of /etc/pf.conf could bring "
                    + "back FreeFirewall's last rules: \(error.localizedDescription)")
            }
        }
        let flushError: Error?
        do { _ = try run(pfctl, ["-a", PFManager.anchorName, "-F", "all"]); flushError = nil } catch { flushError = error }
        let emptyLoadError: Error?
        do { _ = try run(pfctl, ["-a", PFManager.anchorName, "-f", "/dev/null"]); emptyLoadError = nil } catch {
            emptyLoadError = error
        }
        if let flushError, let emptyLoadError {
            let message: PSLogMessage = "FreeFirewall could not empty its pf anchor, so its last firewall rules may still be active. Flushing it failed: \(error: flushError). Loading an empty rule set failed: \(error: emptyLoadError)"
            PSLog.error(PSLog.pf, message)
            return NSError(domain: "PFManager", code: 211, userInfo: [NSLocalizedDescriptionKey: message.unredacted])
        }
        expiryTimer?.cancel()
        expiryTimer = nil
        setAnchorState(loaded: false, leftoverMayBeActive: false)
        stateLock.lock()
        anchorAttached = nil
        anchorAttachmentCheckedAt = nil
        attachmentGeneration &+= 1
        stateLock.unlock()
        return nil
    }

    /// What the anchor file holds while enforcement is off: no rules at all.
    static let emptyAnchor = "# FreeFirewall pf anchor - enforcement is off, so it holds no rules.\n"

    var isLoaded: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return loaded
    }

    /// What status reports about pf, read in one snapshot so the two can never
    /// disagree (#510). `active`: the anchor this helper loaded, or rules a
    /// previous helper left that a start could not confirm gone. `onlyLeftover`:
    /// active only because of those, so the GUI shows it without saving it as
    /// the user's choice. Only for reporting; loading decisions use `loaded`.
    var reportedState: (active: Bool, onlyLeftover: Bool) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (loaded || leftoverMayBeActive, leftoverMayBeActive && !loaded)
    }

    /// Caller holds `applyLock`.
    private func setAnchorState(loaded: Bool, leftoverMayBeActive: Bool) {
        stateLock.lock()
        self.loaded = loaded
        self.leftoverMayBeActive = leftoverMayBeActive
        stateLock.unlock()
    }

    var isIPBlocklistRefused: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return ipBlocklistRefused
    }

    /// The rules the anchor renders the next time it is written.
    var currentRules: [Rule] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return lastRules
    }

    /// Records `rules` as the policy in force and, only while the anchor is
    /// loaded, writes and loads it. Recording always happens, so a later
    /// install or feed refresh can never render rules the user has since
    /// changed (issue #185). The loaded check is made under `applyLock`, so
    /// an update racing `uninstall` cannot load the anchor again after
    /// enforcement went off. Returns whether the anchor was written.
    ///
    /// `rules` is read under `applyLock`. Read before it, a call holding an
    /// older list could take the lock after a newer one and load a deny the
    /// user had just deleted.
    @discardableResult
    func applyRules(_ readRules: @autoclosure () -> [Rule]) throws -> Bool {
        applyLock.lock()
        defer { applyLock.unlock() }
        let rules = readRules()
        stateLock.lock()
        lastRules = rules
        stateLock.unlock()
        guard loaded else { return false }
        try writeAndLoad(rules: rules)
        return true
    }

    /// Publishes an address feed set into the anchor.
    ///
    /// Rendering is skipped entirely while the anchor is not loaded, for the
    /// same reason rules are: enforcement is off, so the feed is blocking
    /// nothing and must not say otherwise.
    ///
    /// `resolverAddresses` is read under `applyLock`, as rules are in
    /// `applyRules`, so a feed update cannot put back the address of a DNS
    /// server the user has just replaced (issue #902).
    func setIPBlocklist(_ set: IPBlocklistSet,
                        resolverAddresses readResolvers: @autoclosure () -> [String] = []) throws {
        applyLock.lock()
        defer { applyLock.unlock() }
        let resolvers = readResolvers()
        stateLock.lock()
        ipBlocklist = set
        resolverAddresses = resolvers
        let rules = lastRules
        stateLock.unlock()
        guard loaded else { return }
        try writeAndLoad(rules: rules)
    }

    /// Records the DNS servers no address feed may block and, only while the
    /// anchor is loaded with a feed in it, writes and loads it, so a server the
    /// user just chose is reachable without waiting for the next feed update
    /// (issue #902). Without a feed the anchor holds no exemptions, and servers
    /// given by name add none. Returns whether the anchor was written.
    @discardableResult
    func setResolverAddresses(_ readResolvers: @autoclosure () -> [String]) throws -> Bool {
        applyLock.lock()
        defer { applyLock.unlock() }
        let resolvers = readResolvers()
        stateLock.lock()
        let changesAnchor = !ipBlocklist.isEmpty && !(resolverAddresses.isEmpty && resolvers.isEmpty)
        resolverAddresses = resolvers
        let rules = lastRules
        stateLock.unlock()
        guard loaded, changesAnchor else { return false }
        try writeAndLoad(rules: rules)
        return true
    }

    /// Records the rules the Network Extension is filtering with and, only
    /// while the anchor is loaded and this changes what it holds, writes and
    /// loads it (#181). The last answer stands when the app quits: the
    /// extension keeps filtering with those rules, and putting the denies back
    /// then would block what the user allowed. Denies those rules do not
    /// enforce, such as after a profile switch, stay in pf. Returns whether
    /// the anchor was written.
    @discardableResult
    func setExtensionRules(_ held: [Rule]) throws -> Bool {
        applyLock.lock()
        defer { applyLock.unlock() }
        stateLock.lock()
        let previous = extensionRules
        extensionRules = held
        let rules = lastRules
        stateLock.unlock()
        guard loaded, held != previous else { return false }
        let now = Date()
        guard renderAnchor(rules: rules, extensionRules: previous, now: now)
                != renderAnchor(rules: rules, extensionRules: held, now: now) else {
            scheduleExpiryRender(for: rules)
            return false
        }
        try writeAndLoad(rules: rules)
        return true
    }

    /// Writes the anchor and loads it. If the load fails with the address feed
    /// present, the anchor is rewritten without it and loaded again: a feed
    /// must never be able to leave the machine with no anchor at all, and a
    /// firewall that drops the feed is strictly safer than one that drops the
    /// user's own rules.
    private func writeAndLoad(rules: [Rule]) throws {
        scheduleExpiryRender(for: rules)
        try writeAnchorFile(rules: rules, includeIPBlocklist: true)
        do {
            try loadAnchor()
            stateLock.lock()
            ipBlocklistRefused = false
            stateLock.unlock()
        } catch {
            stateLock.lock()
            let hadBlocklist = !ipBlocklist.isEmpty
            if hadBlocklist { ipBlocklistRefused = true }
            stateLock.unlock()
            guard hadBlocklist else { throw error }
            onWarning?(
                "PF rejected the anchor while the IP blocklist table was present; "
                    + "reloading without it so the firewall keeps its own rules: \(error.localizedDescription)"
            )
            PSLog.error(PSLog.pf, "pf anchor load failed with the IP blocklist table; retrying without it")
            try writeAnchorFile(rules: rules, includeIPBlocklist: false)
            try loadAnchor()
        }
    }

    /// The matcher and the DNS proxy stop applying a temporary rule the moment
    /// it expires, but pf only changes when the anchor is rendered again, so a
    /// "deny for 1 hour" kept blocking until the next rule change (issue #180).
    /// One timer for the earliest expiry re-renders the anchor then, and that
    /// render schedules the next one. It runs on the wall clock, so a Mac that
    /// slept through the expiry re-renders as soon as it wakes.
    private func scheduleExpiryRender(for rules: [Rule], now: Date = Date()) {
        scheduleRender(at: nextRenderExpiry(of: rules, after: now), now: now)
    }

    private func scheduleRender(at deadline: Date?, now: Date = Date()) {
        expiryTimer?.cancel()
        expiryTimer = nil
        guard let deadline else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(wallDeadline: .now() + max(0, deadline.timeIntervalSince(now)), leeway: .seconds(1))
        timer.setEventHandler { [weak self] in self?.renderAfterExpiry() }
        timer.resume()
        expiryTimer = timer
    }

    private func nextRenderExpiry(of rules: [Rule], after now: Date) -> Date? {
        stateLock.lock()
        let filtering = !extensionRules.isEmpty
        stateLock.unlock()
        return PFManager.nextExpiry(of: rules, after: now, extensionFiltering: filtering)
    }

    /// The earliest moment a rule the anchor depends on runs out. Rules pf
    /// never carries, such as an app's temporary deny, need no render. A
    /// temporary ask rule does while the extension filters: it can keep a
    /// lower-priority deny out of pf, which goes back in once it expires.
    static func nextExpiry(of rules: [Rule], after now: Date, extensionFiltering: Bool = false) -> Date? {
        rules
            .filter {
                $0.enabled && !hasExpired($0, at: now)
                    && (reachesPF($0) || (extensionFiltering && $0.action == .ask))
            }
            .compactMap(\.expiresAt)
            .min()
    }

    /// A failed reload is tried again after this long, so one pfctl hiccup
    /// cannot leave an expired rule in pf until some unrelated change.
    static let expiryRetryInterval: TimeInterval = 30

    private func renderAfterExpiry() {
        applyLock.lock()
        defer { applyLock.unlock() }
        guard loaded else { return }
        stateLock.lock()
        let rules = lastRules
        stateLock.unlock()
        do {
            try writeAndLoad(rules: rules)
        } catch {
            onWarning?("PF could not drop an expired temporary rule from the anchor, trying again in "
                + "\(Int(PFManager.expiryRetryInterval)) seconds: \(error.localizedDescription)")
            let now = Date()
            let retry = now.addingTimeInterval(PFManager.expiryRetryInterval)
            scheduleRender(at: min(retry, nextRenderExpiry(of: rules, after: now) ?? retry), now: now)
        }
    }

    private func loadAnchor() throws {
        try run(pfctl, ["-a", PFManager.anchorName, "-f", anchorPath])
    }

    private func writeAnchorFile(rules: [Rule], includeIPBlocklist: Bool) throws {
        stateLock.lock()
        let set = includeIPBlocklist ? ipBlocklist : .empty
        let resolvers = resolverAddresses
        let held = extensionRules
        stateLock.unlock()
        let content = renderAnchor(
            rules: rules,
            ipBlocklist: set,
            resolverAddresses: resolvers,
            extensionRules: held
        ) { [weak self] rule, reason in
            self?.reportRejected(rule: rule, reason: reason)
        }
        try content.write(toFile: anchorPath, atomically: true, encoding: .utf8)
    }

    /// Render a complete anchor without touching the filesystem. Keeping this
    /// separate from the privileged write makes the safety checks directly
    /// exercisable and guarantees that every emitted destination was checked.
    func renderAnchor(
        rules: [Rule],
        ipBlocklist: IPBlocklistSet = .empty,
        resolverAddresses: [String] = [],
        extensionRules: [Rule] = [],
        now: Date = Date(),
        onRejected: ((Rule, String) -> Void)? = nil
    ) -> String {
        var lines: [String] = []
        lines.append("# FreeFirewall pf anchor - auto-generated. Do not edit.")
        lines.append("# Hostname rules are intentionally not emitted to pf, nor are denies that name a hostname and an address.")
        lines.append("# The Network Extension filter evaluates them when active, avoiding pf's one-time DNS resolution.")
        lines.append("# If that filter is inactive, hostname rules are not enforced by this anchor.")
        lines.append("# Deny rules that name an app are not emitted either: pf cannot tell processes apart,")
        lines.append("# so an app's address or port deny would block every app on the Mac.")
        lines.append("# A deny's incoming half names the remote side (from) and stops only new TCP connections")
        lines.append("# (flags S/SA). Incoming UDP is blocked only by a deny in both directions.")
        lines.append("# An allow names the remote peer: pass out ... to it, pass in ... from it. An incoming allow")
        lines.append("# with only a port is left to the Network Extension; from any port N would open every local port.")
        lines.append("# Allow rules are emitted even when they name an app, so the address feeds below,")
        lines.append("# which only this anchor enforces, never block what the user allowed. An app's incoming")
        lines.append("# allow is written without quick: it keeps state for the replies, and a later block still wins.")
        lines.append("# An app's outgoing allow is also written without quick; it tags its packets so the feed lets them by.")
        lines.append("# A pass opens TCP connections only (pf adds flags S/SA). The ones with flags /S no state keep a")
        lines.append("# connection that was open before these rules were loaded; they can't open a new one.")
        lines.append("# Rules are written in priority order, the order the Network Extension consults them.")
        lines.append("set block-policy drop")
        lines.append("set skip on lo0")

        // A quick line stops pf at the first match, as the matcher stops at
        // the first rule in its order. Writing every deny before every allow
        // let a lower-priority deny override a higher-priority allow (issue
        // #181), so the lines follow the matcher's own order: priority first,
        // then the snapshot's order. An app's allow has no quick (#313,
        // #328), so in pf a lower-priority deny for every app still blocks
        // it; the order changes nothing for it. While the extension filters,
        // such a deny is left to it instead, see deniesLeftToExtension.
        let liveRules = PreparedRuleSet(rules: rules).ordered.filter { !PFManager.hasExpired($0, at: now) }
        let renderedRules = liveRules.filter { PFManager.reachesPF($0) }

        let heldRules = extensionRules.filter { !PFManager.hasExpired($0, at: now) }
        let leaveOut = PFManager.deniesLeftToExtension(in: liveRules, held: heldRules)
        var leftToExtension = 0

        for rule in renderedRules {
            let verb = rule.action == .deny ? "block" : "pass"
            if let ruleLines = pfLines(rule: rule, verb: verb, onRejected: onRejected) {
                if leaveOut.contains(rule.id) {
                    leftToExtension += 1
                } else {
                    lines.append(contentsOf: ruleLines)
                }
            }
        }
        if leftToExtension > 0 {
            lines.append("# Denies left to the Network Extension, which is filtering with them: \(leftToExtension). A rule ahead of")
            lines.append("# each one covers some of the same traffic in a way pf cannot follow.")
        }

        lines.append(contentsOf: ipBlocklistLines(ipBlocklist, resolverAddresses: resolverAddresses))

        return lines.joined(separator: "\n") + "\n"
    }

    /// pf matches packets, not processes, so a block line rendered from an
    /// app's deny rule blocked that destination for every app (issue #155).
    /// Those rules belong to the Network Extension, which sees the process.
    /// An app's allow rule is still rendered: dropping it would let an
    /// address feed block what the user allowed, and a pass line can only
    /// block less. The test is the matcher's own, so pf and the extension
    /// agree on which rules apply to every app: a bundle id or path that is
    /// not empty. A name alone identifies nothing (#157).
    static func namesAnApp(_ rule: Rule) -> Bool {
        !(rule.processBundleId ?? "").isEmpty || !(rule.processPath ?? "").isEmpty
    }

    /// An allow that pf would apply more widely than the matcher: one that
    /// names an app (pf can't tell apps apart), or one with both an address
    /// and a hostname (pf only gets the address, the matcher needs both). Its
    /// pass drops quick, so in priority order it can't override a block for
    /// traffic the user never allowed (issue #181).
    static func passIsWiderInPF(_ rule: Rule) -> Bool {
        namesAnApp(rule) || (!(rule.remoteIP ?? "").isEmpty && !(rule.remoteHost ?? "").isEmpty)
    }

    /// Which rules the anchor renders at all: every allow, and the denies that
    /// do not name an app (issue #155). Ask rules stay out: the address feeds
    /// live only in pf, after the user's rules, so an ask rule written as a
    /// pass would turn the feeds off for its whole address or port, for every
    /// app (issue #181). A lower-priority deny behind an ask rule blocks in pf
    /// unless it is left to the extension (`deniesLeftToExtension`).
    static func reachesPF(_ rule: Rule) -> Bool {
        switch rule.action {
        case .allow: return true
        case .deny: return !namesAnApp(rule)
        case .ask: return false
        }
    }

    /// The denies pf leaves to the Network Extension (#181): pf would apply
    /// them to traffic a rule ahead of them allows or asks about, because it
    /// cannot follow that rule (an app's allow, a hostname, an octet wildcard,
    /// an ask), and the extension is sure to enforce them. It is when it holds
    /// the same deny and every allow or ask it consults before that deny, for
    /// traffic the deny covers, still stands ahead of it in `ordered`. An old
    /// profile's allow would otherwise win there with nothing left to block
    /// it. The other denies stay in pf.
    ///
    /// Both lists are in the matcher's order without expired rules; `held` is
    /// `ExtensionHeldRules.accepted`.
    static func deniesLeftToExtension(in ordered: [Rule], held: [Rule]) -> Set<UUID> {
        guard !held.isEmpty else { return [] }
        let current = ordered.map(ExtensionHeldRules.matchingPart)
        let positions = Dictionary(zip(current, current.indices), uniquingKeysWith: min)
        // Each with where it stands in `ordered`; nil when it is gone.
        var heldAhead: [(position: Int?, traffic: Traffic)] = []
        var heldDenies: [UUID: (rule: Rule, ahead: Int)] = [:]
        for rule in held {
            if rule.action == .deny {
                heldDenies[rule.id] = (rule, heldAhead.count)
            } else {
                heldAhead.append((positions[rule], Traffic(rule)))
            }
        }

        var tooWideForPF: [Traffic] = []
        var denies = Set<UUID>()
        for (position, rule) in ordered.enumerated() {
            guard rule.action == .deny else {
                if !passIsExactInPF(rule) { tooWideForPF.append(Traffic(rule)) }
                continue
            }
            guard reachesPF(rule), let copy = heldDenies[rule.id],
                  copy.rule == current[position] else { continue }
            let denied = Traffic(rule)
            guard tooWideForPF.contains(where: { $0.mayOverlap(denied) }) else { continue }
            if heldAhead.prefix(copy.ahead).allSatisfy({ ($0.position ?? .max) < position || !$0.traffic.mayOverlap(denied) }) {
                denies.insert(rule.id)
            }
        }
        return denies
    }

    /// An allow whose pf lines let through exactly what the matcher does, so
    /// they win over a later block for all of it. The incoming half of an
    /// allow without an address is never written (see `pfLines`).
    private static func passIsExactInPF(_ rule: Rule) -> Bool {
        guard rule.action == .allow, !passIsWiderInPF(rule) else { return false }
        if let address = literalAddress(rule) {
            return PFHostValidator.kind(for: address).map { $0 != .hostname } ?? false
        }
        return (rule.remoteHost ?? "").isEmpty && rule.direction == .outgoing && (rule.remotePort ?? 0) != 0
    }

    /// What a rule covers as far as pf could compare it, without the app.
    private struct Traffic {
        let direction: RuleDirection
        /// Nil for any port.
        let port: Int?
        /// Nil for any address, and for a hostname, which can lead to any.
        let network: PFHostValidator.Network?

        init(_ rule: Rule) {
            direction = rule.direction
            port = rule.remotePort.flatMap { $0 == 0 ? nil : $0 }
            network = literalAddress(rule).flatMap(PFHostValidator.Network.init)
        }

        func mayOverlap(_ other: Traffic) -> Bool {
            if direction != .any, other.direction != .any, direction != other.direction { return false }
            if let port, let otherPort = other.port, port != otherPort { return false }
            if let network, let otherNetwork = other.network { return network.overlaps(otherNetwork) }
            return true
        }
    }

    /// The address a rule names, also one typed into the hostname field.
    private static func literalAddress(_ rule: Rule) -> String? {
        rule.remoteIP.flatMap { $0.isEmpty ? nil : $0 } ?? rule.addressInHostField
    }

    /// The matcher's own test: a rule still applies at the instant it expires.
    static func hasExpired(_ rule: Rule, at now: Date) -> Bool {
        guard let expiresAt = rule.expiresAt else { return false }
        return expiresAt < now
    }

    /// The address feed section (issue #51).
    ///
    /// It is emitted last on purpose. The user's own rules come first, and
    /// all but one kind are `quick`, so they decide before the feed is
    /// consulted and a feed can never override a decision the user made. The
    /// exception is an app's allow, written without `quick` (#313, #328).
    /// The feed only blocks outgoing traffic. An incoming pass keeps state,
    /// which pf checks before any rule, so the replies to that peer still
    /// get past the feed. An outgoing pass tags its packets, and the feed's
    /// block skips tagged packets: pf keeps a tag even when a later rule
    /// decides (pf.conf(5), `tag`), so the allowed traffic gets past the
    /// feed while a block after the anchor in /etc/pf.conf still wins.
    /// The passes that precede the block are the bypasses that no feed may
    /// cross: DNS, DHCP, and the configured resolvers.
    /// Loopback is already covered by the `set skip on lo0` at the top of
    /// the anchor.
    private func ipBlocklistLines(_ set: IPBlocklistSet, resolverAddresses: [String]) -> [String] {
        let entries = set.pfTableEntries()
        guard !entries.isEmpty else { return [] }

        var lines: [String] = []
        lines.append("# IP and CIDR blocklist feeds. Addresses only; domain blocklists are DNS-layer and are not here.")
        if entries.count < set.acceptedEntryCount {
            lines.append("# Truncated to \(entries.count) of \(set.acceptedEntryCount) entries by the anchor size bound.")
        }
        lines.append("pass out quick proto { tcp udp } to any port 53")
        lines.append("pass out quick proto tcp to any port 53" + PFManager.openTCP)
        lines.append("pass out quick proto { tcp udp } to any port { 67 68 }")
        lines.append("pass out quick proto { tcp udp } to any port { 546 547 }")
        for resolver in resolverAddresses {
            // A resolver address arrives from system configuration, so it is
            // validated exactly like any other destination before it can
            // become a pf token.
            guard let kind = PFHostValidator.kind(for: resolver), kind != .hostname else { continue }
            lines.append("pass out quick to \(resolver)")
            lines.append("pass out quick proto tcp to \(resolver)" + PFManager.openTCP)
        }
        lines.append("table <\(PFManager.ipBlocklistTable)> persist { \(entries.joined(separator: ", ")) }")
        lines.append("block out quick proto { tcp udp } to <\(PFManager.ipBlocklistTable)> ! tagged \(PFManager.appAllowTag)")
        return lines
    }

    private func pfLines(
        rule r: Rule,
        verb: String,
        onRejected: ((Rule, String) -> Void)?
    ) -> [String]? {
        func reject(_ reason: String) -> [String]? {
            onRejected?(r, reason)
            return nil
        }

        var destination: String?
        if let rawIP = r.remoteIP, !rawIP.isEmpty {
            guard let kind = PFHostValidator.kind(for: rawIP) else {
                return reject("invalid remoteIP '\(rawIP)': \(PFHostValidator.rejectionReason(for: rawIP))")
            }
            guard kind != .hostname else {
                return reject("hostname destination '\(rawIP)' is enforced by the Network Extension filter layer when active and is not emitted to PF")
            }
            // The matcher needs both the name and the address to fit, but pf
            // only sees the address. A block line would stop every name on
            // that address, which is more than the user asked, so the deny
            // stays with the Network Extension (issue #302). A pass line can
            // only block less, and keeps an address feed from blocking what
            // the user allowed, so an allow still goes out as the address.
            if verb == "block", let rawHost = r.remoteHost, !rawHost.isEmpty {
                return reject("deny rule names hostname '\(rawHost)' as well as '\(rawIP)'; pf cannot check the name, so the Network Extension filter enforces it when active")
            }
            destination = rawIP
        } else if let rawHost = r.remoteHost, !rawHost.isEmpty {
            guard let kind = PFHostValidator.kind(for: rawHost) else {
                return reject("invalid remoteHost '\(rawHost)': \(PFHostValidator.rejectionReason(for: rawHost))")
            }
            guard kind != .hostname else {
                return reject("hostname destination '\(rawHost)' is enforced by the Network Extension filter layer when active and is not emitted to PF")
            }
            destination = rawHost
        }

        var port: Int?
        if let rawPort = r.remotePort, rawPort != 0 || verb == "block" {
            // A deny rule's port 0 matches nothing (#218). Dropping it would
            // block every port of the address; an allow's port 0 still means
            // any port, as in the matcher.
            guard rawPort != 0 else {
                return reject("deny rule names destination port 0, which matches no connection")
            }
            guard (1...65535).contains(rawPort) else {
                return reject("invalid destination port \(rawPort); expected 1 through 65535")
            }
            port = rawPort
        }

        guard destination != nil || port != nil else {
            return reject("rule has no valid destination or destination port")
        }

        if verb == "block" {
            if let destination,
               let reason = PFHostValidator.protectedDestinationReason(for: destination) {
                return reject("blocking \(destination) is unsafe: \(reason)")
            }
            if let port {
                if port == 53 {
                    return reject("blocking destination port 53 could disable DNS")
                }
                if port == 67 || port == 68 {
                    return reject("blocking destination port \(port) could disable DHCP")
                }
                // DHCPv6, which the address feed section already lets through
                // (issue #186).
                if port == 546 || port == 547 {
                    return reject("blocking destination port \(port) could disable DHCPv6")
                }
            }
        }

        // pf only takes `port` after a host (pf.conf(5), `hosts`): a bare
        // `port 8443` is a syntax error that makes pfctl refuse the whole
        // anchor (issue #298), so a port-only rule matches `to any`.
        var host = " \(destination ?? "any")"
        if let port { host += " port \(port)" }
        let target = " to" + host

        guard verb == "block" else {
            // The rule names the remote side, as the matcher and the Network
            // Extension read it. For an incoming connection that is where the
            // packet comes from, so pf gets `pass in ... from X port N`;
            // `pass in ... to X port N` would name this Mac's own address
            // and port (#301). The pass keeps state, so this Mac's replies to
            // an allowed incoming peer also pass the address feed below. A
            // rule for both directions is written as both halves.
            //
            // An incoming half needs an address. With only a port it would
            // be `pass in ... from any port N`: anyone who picks N as their
            // source port could reach every port on this Mac, for every app,
            // past the blocks in /etc/pf.conf. That half is left to the
            // Network Extension, which sees the process.
            if r.direction == .incoming && destination == nil {
                return reject("an incoming allow with only a port is enforced by the Network Extension filter layer when active and is not emitted to PF, where it would let any sender using that source port reach every local port")
            }
            var passes: [String] = []
            if r.direction != .incoming {
                // pf applies an app's allow to every app, so its outgoing
                // half drops quick too: a block after this anchor in
                // /etc/pf.conf still wins (#328). Without quick the feed's
                // quick block would win, so the pass tags its packets and
                // the feed lets tagged packets by, see ipBlocklistLines.
                if PFManager.passIsWiderInPF(r) {
                    let tag = " tag \(PFManager.appAllowTag)"
                    passes.append("pass out proto { tcp udp }" + target + tag)
                    passes.append("pass out proto tcp" + target + PFManager.openTCP + tag)
                } else {
                    passes.append("pass out quick proto { tcp udp }" + target)
                    passes.append("pass out quick proto tcp" + target + PFManager.openTCP)
                }
            }
            if r.direction != .outgoing {
                if destination != nil {
                    // pf applies an app's allow to every app (#313), so its
                    // incoming half drops quick: a block after this anchor
                    // still wins (one before it still loses, #327), and its
                    // state lets the replies past the feed, see
                    // ipBlocklistLines.
                    let wider = PFManager.passIsWiderInPF(r)
                    let quick = wider ? "" : " quick"
                    passes.append("pass in\(quick) proto { tcp udp } from" + host)
                    // For a connection the peer already had open, only this
                    // Mac's replies can be blocked: the anchor's incoming TCP
                    // blocks stop nothing but a SYN. pf can't see who opened
                    // it, so the pass takes only replies from a port below
                    // the ephemeral range, where services listen. Otherwise
                    // it would also keep the Mac's own open connections to
                    // that peer, which this rule doesn't allow. A service on
                    // an ephemeral port is not covered. A rule for both
                    // directions has the wider pass above.
                    if r.direction == .incoming {
                        passes.append("pass out\(quick) proto tcp from any port < \(PFManager.firstEphemeralPort)" + target
                            + PFManager.openTCP + (wider ? " tag \(PFManager.appAllowTag)" : ""))
                    }
                } else {
                    onRejected?(r, "the incoming half of an allow with only a port is enforced by the Network Extension filter layer when active and is not emitted to PF, where it would let any sender using that source port reach every local port; only the outgoing half is written")
                }
            }
            return passes
        }
        // A deny names the remote side, as the matcher and the Network
        // Extension read it: `to` it going out, `from` it coming in. A
        // `block in ... to X port N` would name this Mac's own address and
        // port instead (#298).
        //
        // The outgoing half blocks every packet, so blocking an address
        // also cuts a connection to it that is already open; the Network
        // Extension only judges new connections. A block keeps no state, so
        // the incoming half must not catch replies to this Mac's own
        // connections: for TCP, `flags S/SA` limits it to the SYN that opens
        // a new incoming connection. UDP has no such marker, so its incoming
        // half is written only when the deny covers both directions, where
        // the replies it catches belong to connections the outgoing half
        // already blocks. An incoming-only deny of UDP is left to the
        // extension.
        let source = " from" + host
        var lines: [String] = []
        if r.direction != .incoming {
            lines.append("block out quick proto { tcp udp }" + target)
        }
        if r.direction != .outgoing {
            lines.append("block in quick proto tcp" + source + " flags S/SA")
        }
        if r.direction == .any {
            lines.append("block in quick proto udp" + source)
        }
        return lines
    }

    private func reportRejected(rule: Rule, reason: String) {
        let message: PSLogMessage = "Skipped PF rule \(public: rule.id.uuidString) from anchor \(public: PFManager.anchorName): \(reason)"
        PSLog.error(PSLog.pf, message)
        onWarning?(message.unredacted)
    }

    /// Makes pf.conf attach the anchor to packet processing and load it from
    /// the anchor file at boot. Only active directives count: a comment such
    /// as `# anchor "puresnitch"`, or an attach without its load, used to be
    /// taken as both, so FreeFirewall loaded its rules into an anchor no packet
    /// ever passed through (issue #206). Only the missing directives are
    /// added, at the end, and the user's own lines are left as they are.
    private func ensureMainPFConfReferencesAnchor() throws {
        guard let original = try? String(contentsOfFile: pfConfPath, encoding: .utf8) else { return }
        guard let updated = PFManager.pfConfAttachingAnchor(original, anchorPath: anchorPath) else { return }
        let backup = pfConfPath + ".puresnitch.bak"
        if !FileManager.default.fileExists(atPath: backup) {
            try? original.write(toFile: backup, atomically: true, encoding: .utf8)
        }
        try updated.write(toFile: pfConfPath, atomically: true, encoding: .utf8)
    }

    /// `text` with an active `anchor "puresnitch"` and an active
    /// `load anchor "puresnitch" from "<anchorPath>"` appended where they are
    /// missing, or nil when both are already there. Only a top-level attach
    /// for all traffic counts: one limited by options such as `on lo0`
    /// leaves the rest of the traffic outside the anchor.
    static func pfConfAttachingAnchor(_ text: String, anchorPath: String) -> String? {
        let directives = pfConfDirectives(text)
        let attached = directives.contains { $0 == ["anchor", anchorName] || $0 == ["anchor", anchorName, "all"] }
        let loaded = directives.contains { $0 == ["load", "anchor", anchorName, "from", anchorPath] }
        if attached && loaded { return nil }
        var updated = text
        if !updated.isEmpty && !updated.hasSuffix("\n") { updated += "\n" }
        // A last line ending in a backslash continues onto the next line, so
        // the attach would become part of it (a comment, say). An empty line
        // ends it first.
        if updated.hasSuffix("\\\n") { updated += "\n" }
        if !attached { updated += "anchor \"\(anchorName)\"\n" }
        if !loaded { updated += "load anchor \"\(anchorName)\" from \"\(anchorPath)\"\n" }
        return updated
    }

    /// The words of each active top-level line of a pf.conf, read the way
    /// pfctl's lexer reads it: a backslash before a line end joins the two
    /// lines with nothing between them, `#` outside quotes starts a comment
    /// that runs to the end of the (joined) line, a quoted string is one word
    /// without its quotes and may run over several lines, and lines inside an
    /// inline anchor's `{ }` block are not top level.
    static func pfConfDirectives(_ text: String) -> [[String]] {
        let chars = Array(text.unicodeScalars)
        var directives: [[String]] = []
        var words: [String] = []
        var word = ""
        var inWord = false
        var quote: Unicode.Scalar?
        var inComment = false
        var depth = 0
        var startDepth = 0

        func endWord() {
            if inWord { words.append(word) }
            word = ""
            inWord = false
        }
        func endLine() {
            endWord()
            if !words.isEmpty && startDepth == 0 { directives.append(words) }
            words = []
            startDepth = depth
        }

        var i = 0
        while i < chars.count {
            let c = chars[i]
            let next: Unicode.Scalar? = i + 1 < chars.count ? chars[i + 1] : nil
            let lineEndAfter = next == "\n"

            if let q = quote {
                // Inside quotes: a backslash before a line end joins the
                // lines, one before the quote keeps it, and a bare line end
                // is dropped.
                if c == "\\" && lineEndAfter { i += 2; continue }
                if c == "\\" && next == q { word.unicodeScalars.append(q); i += 2; continue }
                i += 1
                if c == q {
                    // A quoted string is a word of its own.
                    quote = nil
                    endWord()
                } else if c != "\n" {
                    word.unicodeScalars.append(c)
                }
                continue
            }

            // Outside quotes a backslash pairs with the next character: before
            // a line end it joins the lines, before anything else it stands
            // for that character. So `\\` followed by a line end ends the line.
            var ch = c
            if c == "\\" {
                if lineEndAfter { i += 2; continue }
                if let next { ch = next; i += 2 } else { i += 1 }
            } else {
                i += 1
            }

            if inComment {
                if ch == "\n" { inComment = false; endLine() }
                continue
            }
            switch ch {
            case "\n":
                endLine()
            case "#":
                endWord()
                inComment = true
            case "\"" where !inWord, "'" where !inWord:
                // A quote only opens a string at the start of a word; inside
                // an unquoted word pfctl keeps it as a plain character.
                quote = ch
                inWord = true
            case " ", "\t", "\r":
                endWord()
            case "{":
                endWord()
                depth += 1
            case "}":
                endWord()
                depth = max(0, depth - 1)
            case "(", ")", "<", ">", "!", "=", "/", ",":
                // pfctl ends an unquoted word at these and reads them apart.
                endWord()
                words.append(String(ch))
            default:
                word.unicodeScalars.append(ch)
                inWord = true
            }
        }
        endLine()
        return directives
    }

    @discardableResult
    private func run(_ exec: String, _ args: [String], quiet: Bool = false) throws -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exec)
        p.arguments = args
        let pipeOut = Pipe(); let pipeErr = Pipe()
        p.standardOutput = pipeOut
        p.standardError = pipeErr
        try p.run()
        // Drain both pipes before waiting for exit: output larger than the
        // pipe buffer (a long main ruleset from `pfctl -s rules`) would
        // otherwise block pfctl forever while it holds applyLock (#485).
        var errData = Data()
        let errDrained = DispatchGroup()
        errDrained.enter()
        DispatchQueue.global(qos: .utility).async {
            errData = pipeErr.fileHandleForReading.readDataToEndOfFile()
            errDrained.leave()
        }
        let outData = pipeOut.fileHandleForReading.readDataToEndOfFile()
        errDrained.wait()
        p.waitUntilExit()
        let out = String(data: outData, encoding: .utf8) ?? ""
        let err = String(data: errData, encoding: .utf8) ?? ""
        if p.terminationStatus != 0 {
            let message: PSLogMessage = "\(public: exec) \(args.joined(separator: " ")) -> rc=\(public: p.terminationStatus) err=\(err)"
            PSLog.error(PSLog.pf, message)
            if !quiet { onWarning?("PF command failed: \(message.unredacted)") }
            throw NSError(domain: "PFManager", code: Int(p.terminationStatus), userInfo: [NSLocalizedDescriptionKey: err.isEmpty ? out : err])
        }
        return out
    }
}
