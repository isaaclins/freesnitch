#!/usr/bin/env bash
# Verification for CLI-answerable pending connection alerts (issue #25).
#
# The harness is compiled from the real helper and shared sources, never from a
# copy, and it exercises PendingAlertRegistry directly: that type is the whole
# safety boundary between a short-lived CLI process and a paused flow.
#
# What is asserted here, and why each one is a bug this feature could have
# introduced:
#   - a registered alert is listed with a stable id, so a script can answer the
#     question it actually read
#   - allow and deny each resolve exactly once, and a second answer is told what
#     answered first, so a CLI/GUI race cannot decide one flow twice
#   - an entry expires strictly before the flow's own ask timeout, so answering
#     from a script can never hold traffic longer than it is already held, and
#     the fail-open default still applies to everything that goes unanswered
#   - the registry is bounded like the DNS ask table, and overflow resolves
#     immediately with the fail-open default instead of queueing
#   - an id that never existed is refused with its own specific outcome
#   - with no app attached the list is empty and states the reason
#
# A second harness runs the app's own question queue (#511), compiled from
# Sources/GUI/ViewModels/AlertQuestionQueue.swift: a repeat of an open question
# is allowed, adds no question and is counted on it; answering it in the app,
# from the command line, through registry overflow or not at all writes exactly
# one repeats line with the right count (none without repeats); and the
# queue-full and known-contact paths still write their own lines.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-pending-alerts.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

failures=0
fail() {
  printf 'pending alerts: FAIL: %s\n' "$1" >&2
  failures=$((failures + 1))
}
pass() { printf 'pending alerts: PASS: %s\n' "$1"; }

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

private final class AlertOwner {}

@main
struct PendingAlertHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("pending alert harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("pending alert harness: FAIL: \(message)\n".utf8))
        }
    }

    static func equal<T: Equatable>(_ actual: T, _ expected: T, _ message: String) {
        check(actual == expected, "\(message) (expected \(expected), got \(actual))")
    }

    /// Records every resolution the registry delivers, so "exactly once" is an
    /// assertion about counts rather than about the last value seen.
    final class ResolutionLog: @unchecked Sendable {
        private var values: [PendingAlertResolution] = []
        private let lock = NSLock()

        func append(_ resolution: PendingAlertResolution) {
            lock.lock(); values.append(resolution); lock.unlock()
        }

        var all: [PendingAlertResolution] {
            lock.lock(); defer { lock.unlock() }
            return values
        }

        var count: Int { all.count }
        var first: PendingAlertResolution? { all.first }
    }

    static func descriptor(id: UUID = UUID(),
                           process: String = "Beeper",
                           bundle: String? = "com.beeper.app",
                           path: String = "/Applications/Beeper.app",
                           host: String = "api.example.com",
                           ip: String = "203.0.113.10",
                           port: Int = 443,
                           askedAt: Date = clock,
                           lifetime: TimeInterval = 30) -> PendingAlertDescriptor {
        PendingAlertDescriptor(id: id,
                               processName: process,
                               processPath: path,
                               processBundleId: bundle,
                               remoteHost: host,
                               remoteIP: ip,
                               remotePort: port,
                               direction: .outgoing,
                               protocolName: "tcp",
                               askedAt: askedAt,
                               expiresAt: askedAt.addingTimeInterval(lifetime))
    }

    /// A registry whose expiry timers never fire on their own, so a slow
    /// machine cannot expire an alert in the middle of a check about answering
    /// it. Expiry has its own checks below.
    /// One fixed instant every check reads the registry at, so no check
    /// depends on how much real time passed while the harness ran.
    static let clock = Date()

    static func heldRegistry() -> PendingAlertRegistry {
        PendingAlertRegistry { _, _ in }
    }

    /// An uptime clock the harness moves by hand, separately from the wall
    /// clock it passes to each read, so sleep and clock changes can be replayed.
    final class ManualUptime: @unchecked Sendable {
        private(set) var now = SuspendingClock.now
        func advance(_ seconds: Double) { now = now.advanced(by: .milliseconds(Int64(seconds * 1000))) }
    }

    static func main() {
        // MARK: a registered alert is listed with a stable id
        do {
            let registry = heldRegistry()
            let first = descriptor(askedAt: clock.addingTimeInterval(-2))
            let second = descriptor(process: "Slack", host: "", ip: "203.0.113.20")
            let log = ResolutionLog()
            equal(registry.register(first, now: clock, onResolve: log.append), .registered, "the first alert is queued")
            equal(registry.register(second, now: clock, onResolve: log.append), .registered, "the second alert is queued")
            equal(registry.pending(now: clock).map(\.id), [first.id, second.id], "alerts are listed oldest first")
            equal(registry.pending(now: clock).map(\.id), [first.id, second.id], "the listed ids are stable across reads")
            equal(registry.count, 2, "both alerts are outstanding")
            equal(log.count, 0, "listing an alert does not resolve it")
            let listed = registry.pending(now: clock).first!
            equal(listed.processName, "Beeper", "the listing carries the process")
            equal(listed.destination, "api.example.com", "the listing carries the destination name")
            equal(listed.remoteIP, "203.0.113.10", "the listing carries the address")
            equal(listed.remotePort, 443, "the listing carries the port")
            equal(registry.pending(now: clock).last?.destination, "203.0.113.20",
                  "an alert with no name shows the address as its destination, never an invented name")
        }

        // MARK: allow and deny each resolve exactly once
        for allow in [true, false] {
            let registry = heldRegistry()
            let alert = descriptor()
            let log = ResolutionLog()
            _ = registry.register(alert, now: clock, onResolve: log.append)
            let outcome = registry.answer(id: alert.id, allow: allow, by: .cli)
            equal(outcome, .answered(alert), "answering \(allow ? "allow" : "deny") reports the answered alert")
            equal(log.count, 1, "answering \(allow ? "allow" : "deny") resolves the flow exactly once")
            equal(log.first?.kind, .answered, "the resolution is an answer")
            equal(log.first?.allow, allow, "the resolution carries the \(allow ? "allow" : "deny") verdict")
            equal(log.first?.flowVerdict, allow, "the verdict applied to the flow is the one that was given")
            equal(log.first?.answeredBy, .cli, "the resolution names the command line as the answerer")
            equal(registry.count, 0, "an answered alert leaves the registry")
            equal(registry.pending(now: clock).count, 0, "an answered alert is no longer listed")

            // MARK: a second answer is refused with the specific reason
            let again = registry.answer(id: alert.id, allow: !allow, by: .cli)
            guard case .alreadyAnswered(let by, _) = again else {
                check(false, "a second answer reports already-answered")
                continue
            }
            equal(by, .cli, "the second answer is told who answered first")
            equal(log.count, 1, "a second answer does not resolve the flow again")
        }

        // MARK: the app answering first wins, and the CLI is told so
        do {
            let registry = heldRegistry()
            let alert = descriptor()
            let log = ResolutionLog()
            _ = registry.register(alert, now: clock, onResolve: log.append)
            _ = registry.withdraw(id: alert.id)
            equal(log.count, 1, "an app answer resolves the registration exactly once")
            equal(log.first?.kind, .withdrawn, "the app answer withdraws the entry")
            check(log.first?.flowVerdict == nil, "a withdrawal carries no verdict for the flow")
            guard case .alreadyAnswered(let by, _) = registry.answer(id: alert.id, allow: true, by: .cli) else {
                check(false, "a command line answer after the app answered reports already-answered")
                exit(1)
            }
            equal(by, .gui, "the command line is told the app answered it")
        }

        // MARK: concurrent answers resolve the flow exactly once
        do {
            let registry = heldRegistry()
            let alert = descriptor()
            let log = ResolutionLog()
            _ = registry.register(alert, now: clock, onResolve: log.append)
            let lock = NSLock()
            var answered = 0
            var alreadyAnswered = 0
            DispatchQueue.concurrentPerform(iterations: 16) { index in
                let outcome = index % 2 == 0
                    ? registry.answer(id: alert.id, allow: true, by: .cli)
                    : registry.withdraw(id: alert.id)
                lock.lock()
                if case .answered = outcome { answered += 1 } else { alreadyAnswered += 1 }
                lock.unlock()
            }
            equal(answered, 1, "exactly one of sixteen racing answers wins")
            equal(alreadyAnswered, 15, "every losing answer is told the alert was already answered")
            equal(log.count, 1, "a racing answer never resolves the flow twice")
        }

        // MARK: an unknown id is its own specific outcome
        do {
            let registry = heldRegistry()
            equal(registry.answer(id: UUID(), allow: true, by: .cli), .unknown,
                  "an id that never existed is reported as unknown, not as already answered")
            let alert = descriptor()
            _ = registry.register(alert, now: clock) { _ in }
            _ = registry.answer(id: alert.id, allow: true, by: .cli)
            guard case .alreadyAnswered = registry.answer(id: alert.id, allow: true, by: .cli) else {
                check(false, "a known id is never reported as unknown")
                exit(1)
            }
            pass("a known id is never reported as unknown")
        }

        // MARK: expiry can never outlive the flow's own budget
        do {
            check(PendingAlertLimits.maxLifetime < PendingAlertLimits.flowAskTimeout,
                  "a registry entry expires strictly before the flow's ask timeout")
            check(PendingAlertRegistry.defaultDecision,
                  "an unanswered or unanswerable alert falls back to the fail-open default")
            let registry = heldRegistry()
            let now = Date()
            // A caller asking for ten minutes is clamped, not trusted.
            let greedy = descriptor(askedAt: now, lifetime: 600)
            _ = registry.register(greedy, now: now) { _ in }
            let listed = registry.pending(now: now).first
            check(listed != nil, "the clamped alert is still listed")
            let granted = listed!.expiresAt.timeIntervalSince(now)
            check(granted <= PendingAlertLimits.maxLifetime + 0.001,
                  "a ten minute request is clamped to \(PendingAlertLimits.maxLifetime) seconds (granted \(granted))")
            check(granted < PendingAlertLimits.flowAskTimeout,
                  "the granted budget is shorter than the flow's own ask timeout")
            check(listed!.secondsRemaining(now: now) <= Int(PendingAlertLimits.maxLifetime),
                  "the reported remaining time never exceeds the maximum lifetime")
        }

        // MARK: an alert expires at its deadline on an injected clock
        // The registry's timer is replaced by one the harness fires itself,
        // and every read passes its own time, so nothing here waits on or
        // races the real clock.
        do {
            var scheduled: [(after: TimeInterval, fire: () -> Void)] = []
            let uptime = ManualUptime()
            let registry = PendingAlertRegistry(scheduleExpiry: { after, fire in scheduled.append((after, fire)) },
                                                uptime: { uptime.now })
            let now = Date()
            let alert = descriptor(askedAt: now, lifetime: 10)
            let log = ResolutionLog()
            _ = registry.register(alert, now: now, onResolve: log.append)
            equal(scheduled.map(\.after), [10], "the expiry timer is set for the alert's own deadline")
            uptime.advance(9.9)
            equal(registry.pending(now: now.addingTimeInterval(9.9)).map(\.id), [alert.id],
                  "an alert is still answerable just before its deadline")
            equal(log.count, 0, "nothing resolves an alert before its deadline")
            uptime.advance(0.1)
            registry.expireDueEntries(now: now.addingTimeInterval(10))
            equal(log.count, 1, "an unanswered alert is resolved exactly once at its deadline")
            equal(log.first?.kind, .expired, "the unanswered alert resolves as expired")
            check(log.first?.flowVerdict == nil,
                  "expiry carries no verdict, so the caller resumes with the fail-open default")
            equal(registry.count, 0, "an expired alert leaves the registry")
            equal(registry.pending(now: now.addingTimeInterval(11)).count, 0,
                  "an expired alert is never listed as answerable")
            scheduled.forEach { $0.fire() }
            equal(log.count, 1, "the timer firing after a sweep does not resolve the alert again")
            guard case .expired = registry.answer(id: alert.id, allow: false, by: .cli,
                                                  now: now.addingTimeInterval(11)) else {
                check(false, "answering an expired alert reports that it expired")
                exit(1)
            }
            pass("answering an expired alert reports that it expired")
        }

        // MARK: registry expiry ignores the wall clock and pauses in sleep (#559)
        // The extension's ask timeout counts uptime, which stands still while
        // the Mac sleeps and never jumps with the system clock. The registry
        // has to count the same way, or a question is closed with an allow
        // while its flow could still have been denied.
        do {
            let uptime = ManualUptime()
            let registry = PendingAlertRegistry(scheduleExpiry: { _, _ in }, uptime: { uptime.now })
            let asked = Date()
            let alert = descriptor(askedAt: asked, lifetime: PendingAlertLimits.maxLifetime)
            let log = ResolutionLog()
            _ = registry.register(alert, now: asked, onResolve: log.append)

            // Someone sets the clock an hour ahead five seconds in.
            uptime.advance(5)
            let jumped = asked.addingTimeInterval(3600)
            equal(registry.pending(now: jumped).map(\.id), [alert.id],
                  "a forward change of the wall clock does not expire a live question")
            registry.expireDueEntries(now: jumped)
            equal(log.count, 0, "nothing is resolved by the clock change")

            // The Mac sleeps for ten minutes twenty seconds in: the wall clock
            // moves on, uptime does not.
            uptime.advance(15)
            let woke = jumped.addingTimeInterval(600)
            equal(registry.pending(now: woke).map(\.id), [alert.id],
                  "a question on screen when the Mac went to sleep is still answerable after waking")
            check(registry.pending(now: woke).first?.secondsRemaining(now: woke) == Int(PendingAlertLimits.maxLifetime) - 20,
                  "after waking, freefirewall alerts shows the time actually left, not the wall clock's 0s")
            equal(log.count, 0, "sleep does not use up the answer window")

            // After waking it keeps exactly the window it had left.
            uptime.advance(PendingAlertLimits.maxLifetime - 20 - 0.1)
            equal(registry.pending(now: woke).count, 1, "the rest of the window is still there just before it ends")
            uptime.advance(0.1)
            equal(registry.pending(now: woke).count, 0, "the question expires once its uptime window ends")
            equal(log.count, 1, "it is resolved exactly once")
            equal(log.first?.kind, .expired, "it resolves as expired, so the fail-open default still applies")

            // A backward change cannot hold a question past its window either.
            let later = descriptor(askedAt: woke, lifetime: 10)
            let laterLog = ResolutionLog()
            _ = registry.register(later, now: woke, onResolve: laterLog.append)
            uptime.advance(10)
            registry.expireDueEntries(now: woke.addingTimeInterval(-3600))
            equal(laterLog.first?.kind, .expired, "a backward change of the wall clock does not keep a question open")
        }

        // MARK: the expiry timer alone resolves an unanswered alert, once
        do {
            var scheduled: [() -> Void] = []
            let registry = PendingAlertRegistry { _, fire in scheduled.append(fire) }
            let alert = descriptor()
            let log = ResolutionLog()
            _ = registry.register(alert, now: clock, onResolve: log.append)
            equal(scheduled.count, 1, "registering an alert sets one expiry timer")
            scheduled.forEach { $0() }
            equal(log.count, 1, "the expiry timer resolves an unanswered alert exactly once")
            equal(log.first?.kind, .expired, "the expiry timer resolves it as expired")
            equal(registry.count, 0, "the expiry timer removes the alert from the registry")
            scheduled.forEach { $0() }
            equal(log.count, 1, "a timer that fires twice does not resolve the alert twice")

            let answered = descriptor()
            let answeredLog = ResolutionLog()
            scheduled = []
            _ = registry.register(answered, now: clock, onResolve: answeredLog.append)
            _ = registry.answer(id: answered.id, allow: false, by: .cli)
            scheduled.forEach { $0() }
            equal(answeredLog.count, 1, "the timer of an answered alert does not resolve it again")
            equal(answeredLog.first?.kind, .answered, "an answered alert keeps its answer when its timer fires")
        }

        // MARK: the real expiry queue fires
        // The harness waits for the resolution itself instead of sleeping a
        // guessed time, so a busy machine only makes it slower, never wrong.
        // The deadline is there only so a timer that never fires fails the
        // run instead of hanging it.
        do {
            let registry = PendingAlertRegistry()
            let alert = descriptor(lifetime: 0.2)
            let log = ResolutionLog()
            let resolved = DispatchSemaphore(value: 0)
            _ = registry.register(alert, now: alert.askedAt) { resolution in
                log.append(resolution)
                resolved.signal()
            }
            check(resolved.wait(timeout: .now() + 120) == .success,
                  "the real expiry queue resolves an unanswered alert")
            equal(log.count, 1, "the real expiry queue resolves it exactly once")
            equal(log.first?.kind, .expired, "the real expiry queue resolves it as expired")
            equal(registry.count, 0, "the real expiry queue removes it from the registry")
        }

        // MARK: a past deadline is refused rather than queued
        do {
            let registry = heldRegistry()
            let log = ResolutionLog()
            let stale = descriptor(askedAt: clock.addingTimeInterval(-120), lifetime: 30)
            equal(registry.register(stale, now: clock, onResolve: log.append),
                  .resolvedImmediately(log.first ?? .expired()),
                  "an alert whose budget already ran out is never queued")
            equal(log.first?.kind, .expired, "it resolves immediately as expired")
            equal(registry.count, 0, "nothing was queued")
        }

        // MARK: the registry is bounded and overflow does not queue
        do {
            let registry = heldRegistry()
            let log = ResolutionLog()
            var queued: [UUID] = []
            for _ in 0..<PendingAlertLimits.capacity {
                let alert = descriptor()
                queued.append(alert.id)
                equal(registry.register(alert, now: clock, onResolve: log.append), .registered, "an alert below the bound is queued")
            }
            equal(registry.count, PendingAlertLimits.capacity, "the registry fills to exactly its capacity")
            let overflowing = descriptor()
            let admission = registry.register(overflowing, now: clock, onResolve: log.append)
            equal(admission, .resolvedImmediately(.overflow(at: log.first?.at ?? Date())),
                  "past the bound the registration resolves immediately instead of queueing")
            equal(log.count, 1, "the overflowing registration resolved exactly once")
            equal(log.first?.kind, .overflow, "the overflow resolution says so")
            check(log.first?.flowVerdict == nil,
                  "overflow carries no verdict, so the caller resumes with the fail-open default")
            equal(registry.count, PendingAlertLimits.capacity, "the bound is not exceeded")
            check(!registry.pending(now: clock).contains { $0.id == overflowing.id },
                  "an overflowing alert is never listed as answerable")
            // A duplicate id is the same non-queueing path: never replace a
            // live entry, because that would strand the first flow.
            let duplicate = descriptor(id: queued[0])
            let duplicateLog = ResolutionLog()
            _ = registry.register(duplicate, now: clock, onResolve: duplicateLog.append)
            equal(duplicateLog.count, 1, "a duplicate id resolves immediately instead of replacing a live entry")
            equal(duplicateLog.first?.kind, .overflow, "a duplicate id takes the non-queueing path")
        }

        // MARK: a client that goes away takes its alerts with it
        do {
            let registry = heldRegistry()
            let owner = AlertOwner()
            let log = ResolutionLog()
            let alert = descriptor()
            _ = registry.register(alert, ownerKey: ObjectIdentifier(owner), now: clock, onResolve: log.append)
            registry.withdrawAll(ownerKey: ObjectIdentifier(owner))
            equal(log.count, 1, "a disconnected client's alert is resolved exactly once")
            equal(registry.count, 0, "a disconnected client leaves nothing answerable behind")
            equal(log.first?.kind, .withdrawn, "the disconnected client's alert is withdrawn, not expired")
            // A later CLI answer must not be told the alert expired and the
            // flow resumed: the extension's own timeout may still be pending
            // (#203).
            switch registry.answer(id: alert.id, allow: false, by: .cli, now: clock) {
            case .ownerDisconnected:
                check(true, "a CLI answer after the app disconnected says the app disconnected")
            default:
                check(false, "a CLI answer after the app disconnected says the app disconnected")
            }
            switch registry.withdraw(id: alert.id, now: clock) {
            case .ownerDisconnected:
                check(true, "a late withdraw after the app disconnected says the app disconnected")
            default:
                check(false, "a late withdraw after the app disconnected says the app disconnected")
            }
        }

        // MARK: an empty list always says why it is empty
        do {
            let detached = PendingAlertListing(alerts: [], guiAttached: false)
            equal(detached.alerts.count, 0, "with no app attached the list is empty")
            equal(detached.reason, PendingAlertListing.noGUIReason,
                  "with no app attached the reason is stated instead of implying a broken feature")
            check(detached.reason?.contains("app is not running") == true,
                  "the stated reason names the missing app")
            check(detached.reason?.contains("fail-open") == true,
                  "the stated reason keeps the fail-open promise visible")
            let attached = PendingAlertListing(alerts: [], guiAttached: true)
            equal(attached.reason, PendingAlertListing.noneReason,
                  "an attached app with nothing waiting has its own reason")
            let populated = PendingAlertListing(alerts: [descriptor()], guiAttached: true)
            check(populated.reason == nil, "a non-empty list needs no reason")
            equal(populated.capacity, PendingAlertLimits.capacity, "the listing reports the bound")
        }

        // MARK: remembered decisions produce the rule for the asked scope (the default matches the app's "This host")
        do {
            let named = descriptor()
            let unnamed = descriptor(host: "", ip: "203.0.113.55")
            equal(PendingAlertRuleFactory.defaultScope(for: named), .domain,
                  "a named destination defaults to a domain rule")
            equal(PendingAlertRuleFactory.defaultScope(for: unnamed), .ip,
                  "an unnamed destination falls back to an address rule")

            let answered = PendingAlertAnswer(allow: false, scope: nil, remember: .no)
            check((try? PendingAlertRuleFactory.rule(for: named, answer: answered, profile: "default")) ?? nil == nil,
                  "answering without --remember stores no rule")

            let forever = try! PendingAlertRuleFactory.rule(
                for: named,
                answer: PendingAlertAnswer(allow: true, scope: .domain, remember: .forever),
                profile: "default")!
            equal(forever.action, .allow, "an allow answer stores an allow rule")
            equal(forever.scope, .domain, "the requested scope is honored")
            equal(forever.remoteHost, "api.example.com", "the domain rule targets the asked destination")
            equal(forever.processBundleId, "com.beeper.app", "a remembered rule stays app specific")
            check(forever.expiresAt == nil, "a permanent decision has no expiration")
            check(!forever.temporary, "a permanent decision is not marked temporary")

            // A DNS alert has no app: the proxy cannot tell which one asked.
            // Remembering it must store a rule the helper accepts (#157).
            let lookup = descriptor(process: Connection.dnsLookupProcessName, bundle: nil, path: "",
                                    host: "ads.example.com", ip: "", port: 53)
            let rememberedLookup = try! PendingAlertRuleFactory.rule(
                for: lookup,
                answer: PendingAlertAnswer(allow: false, scope: .domain, remember: .forever),
                profile: "default")!
            equal(rememberedLookup.remoteHost, "ads.example.com", "a remembered DNS answer targets the looked-up name")
            check(rememberedLookup.nameOnlyRejectionReason == nil,
                  "a remembered DNS answer is not refused as a rule that names its app only by name")
            var namedOnly = rememberedLookup
            namedOnly.processName = "Discord"
            check(namedOnly.nameOnlyRejectionReason != nil,
                  "a rule with any other bare name is still refused")

            let now = Date()
            let temporary = try! PendingAlertRuleFactory.rule(
                for: unnamed,
                answer: PendingAlertAnswer(allow: false, scope: nil, remember: .duration(1800)),
                profile: "default",
                now: now)!
            equal(temporary.action, .deny, "a deny answer stores a deny rule")
            equal(temporary.scope, .ip, "an unnamed destination stores an address rule")
            equal(temporary.remoteIP, "203.0.113.55", "the address rule pins the observed address")
            check(temporary.temporary, "a timed decision is marked temporary")
            equal(temporary.expiresAt.map { Int($0.timeIntervalSince(now).rounded()) }, 1800,
                  "the remembered duration becomes the rule expiration")

            let port = try! PendingAlertRuleFactory.rule(
                for: named,
                answer: PendingAlertAnswer(allow: true, scope: .port, remember: .forever),
                profile: "default")!
            equal(port.remotePort, 443, "a port rule carries the asked port")
            check(port.remoteHost == nil && port.remoteIP == nil, "a port rule is not also pinned to a destination")

            let process = try! PendingAlertRuleFactory.rule(
                for: named,
                answer: PendingAlertAnswer(allow: true, scope: .process, remember: .forever),
                profile: "default")!
            equal(process.scope, .process, "a process rule keeps process scope")
            check(process.remoteHost == nil && process.remoteIP == nil && process.remotePort == nil,
                  "a process rule matches the app rather than one destination")

            // A rule that would match nothing is refused instead of stored.
            for (scope, alert, label) in [
                (PendingAlertScope.domain, unnamed, "a domain rule for a destination with no name"),
                (PendingAlertScope.port, descriptor(port: 0), "a port rule for an alert with no port"),
                (PendingAlertScope.process, descriptor(bundle: nil, path: ""), "a process rule for an alert with no app identity"),
                (PendingAlertScope.ip, descriptor(host: "api.example.com", ip: ""), "an address rule for an alert with no address")
            ] {
                do {
                    _ = try PendingAlertRuleFactory.rule(
                        for: alert,
                        answer: PendingAlertAnswer(allow: true, scope: scope, remember: .forever),
                profile: "default")
                    check(false, "\(label) is refused")
                } catch {
                    check(true, "\(label) is refused: \(error.localizedDescription)")
                }
            }
        }

        // MARK: a remembered decision lands in the profile that is active (#201)
        do {
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("freesnitch-pending-profile-\(UUID().uuidString)")
            try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: dir) }
            let store = try! RuleStore(path: dir.appendingPathComponent("rules.sqlite").path)
            _ = try! store.setActiveProfile(name: "home")

            // The same two steps the helper runs for `alerts answer --remember`.
            let built = try! PendingAlertRuleFactory.rule(
                for: descriptor(),
                answer: PendingAlertAnswer(allow: false, scope: .domain, remember: .forever),
                profile: store.activeProfileName())!
            var stored: Rule?
            let enforced = try! store.mutateActivePolicy { draft in
                stored = draft.appendToActiveProfile(built)
            }
            equal(stored?.profile, "home", "a CLI-remembered rule is stored in the active profile")
            check(enforced.rules.contains { $0.id == built.id && $0.action == .deny },
                  "the remembered deny is part of the policy enforced while home is active")
            check(!(try! store.allRules(profile: Profile.defaultName)).contains { $0.id == built.id },
                  "the remembered rule is not parked in the inactive default profile")

            // The profile switches after the rule was built but before it
            // commits: the rule follows the profile that is enforced.
            let early = try! PendingAlertRuleFactory.rule(
                for: descriptor(host: "late.example.com"),
                answer: PendingAlertAnswer(allow: true, scope: .domain, remember: .forever),
                profile: store.activeProfileName())!
            equal(early.profile, "home", "the rule is built while home is active")
            _ = try! store.setActiveProfile(name: "lockdown")
            let afterSwitch = try! store.mutateActivePolicy { draft in
                stored = draft.appendToActiveProfile(early)
            }
            equal(stored?.profile, "lockdown", "a rule committed after a switch belongs to the newly active profile")
            check(afterSwitch.rules.contains { $0.id == early.id },
                  "the rule committed after a switch is enforced in the newly active profile")
        }

        // MARK: durations are bounded on the way in
        do {
            equal(try? PendingAlertDuration.parse("30m").seconds, 1800, "30m parses to half an hour")
            equal(try? PendingAlertDuration.parse("2h").seconds, 7200, "2h parses to two hours")
            equal(try? PendingAlertDuration.parse("1d").seconds, 86400, "1d parses to a day")
            equal(try? PendingAlertDuration.parse("forever").kind, .forever, "forever is a permanent rule")
            for bad in ["1s", "400d", "-5m", "abc", "", "5"] {
                do {
                    _ = try PendingAlertDuration.parse(bad)
                    check(false, "the duration `\(bad)` is refused")
                } catch {
                    check(true, "the duration `\(bad)` is refused")
                }
            }
            do {
                try PendingAlertAnswer(allow: true, scope: .ip, remember: .no).validate()
                check(false, "a scope without a remembered decision is refused")
            } catch {
                check(true, "a scope without a remembered decision is refused")
            }
        }

        // MARK: an unanswered question closes before its flow is let through (#225)
        do {
            // Replays the report: A is asked, B queues behind it ten seconds
            // later, nobody answers either.
            // Suspending clock, the one the extension's timeout counts on
            // (#559): this line only compiles while the type uses it.
            let start = SuspendingClock.now
            let a = UUID(), b = UUID()
            var deadlines = PendingAlertDeadlines()
            deadlines.start(a, at: start)
            deadlines.start(b, at: start.advanced(by: .seconds(10)))
            check(deadlines.due(at: start.advanced(by: .seconds(PendingAlertLimits.maxLifetime - 0.5))).isEmpty,
                  "a question is still answerable just before its window ends")
            let firstDue = deadlines.due(at: start.advanced(by: .seconds(PendingAlertLimits.maxLifetime)))
            equal(firstDue, [a], "the unanswered question is due when its window ends, and only that one")
            check(PendingAlertLimits.maxLifetime < PendingAlertLimits.flowAskTimeout,
                  "it is closed before the extension lets its flow through, so the app's allow is the reply the flow gets")
            deadlines.end(a)
            check(deadlines.due(at: start.advanced(by: .seconds(PendingAlertLimits.maxLifetime + 9))).isEmpty,
                  "the question queued behind it stays answerable for its own full window")
            equal(deadlines.due(at: start.advanced(by: .seconds(PendingAlertLimits.flowAskTimeout + 10))), [b],
                  "the queued question closes the same way once its own window ends")

            // An answered question never closes itself afterwards.
            let c = UUID(), d = UUID()
            deadlines.start(c, at: start)
            deadlines.start(d, at: start.advanced(by: .seconds(1)))
            deadlines.end(c)
            equal(deadlines.due(at: start.advanced(by: .seconds(PendingAlertLimits.flowAskTimeout * 2))), [d, b],
                  "an answered question is never closed again, and several due ones come oldest first")
            deadlines.end(b); deadlines.end(d)
            equal(deadlines.count, 0, "nothing is kept once every question has closed")
        }

        // The shell half of this test compares these against the real sources.
        print("harness-value maxLifetime=\(Int(PendingAlertLimits.maxLifetime))")
        print("harness-value flowAskTimeout=\(Int(PendingAlertLimits.flowAskTimeout))")
        print("harness-value capacity=\(PendingAlertLimits.capacity)")

        if failures > 0 {
            FileHandle.standardError.write(Data("pending alert harness: \(failures) failure(s)\n".utf8))
            exit(1)
        }
        print("pending alert harness: PASS: all checks")
    }

    static func pass(_ message: String) { print("pending alert harness: PASS: \(message)") }
}
SWIFT

mkdir -p "$TMP/build"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -parse-as-library \
  -o "$TMP/build/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | rg -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

"$TMP/build/run" | tee "$TMP/harness.log"

# The app's own question queue (#511): the code that decides which connections
# become a question, which are let through and counted, and which line each
# closing writes. It is compiled from the real file and driven through every
# path, so a change to how repeats are counted or logged fails here even when
# the source text around it stays the same.
cat > "$TMP/queue.swift" <<'SWIFT'
import Foundation

@main
struct AlertQueueHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("alert queue harness: PASS: \(message)")
        } else {
            failures += 1
            print("alert queue harness: FAIL: \(message)")
        }
    }

    /// Every answer a flow got, in order.
    final class Replies {
        var answers: [(allow: Bool, remember: Bool)] = []
        var reply: (Bool, Bool) -> Void { { [self] in answers.append(($0, $1)) } }
    }

    static func connection(_ app: String = "curl", host: String = "example.com",
                           ip: String = "93.184.216.34", port: Int = 443) -> Connection {
        Connection(pid: 42, processName: app, processPath: "/usr/bin/\(app)",
                   remoteHost: host, remoteIP: ip, remotePort: port)
    }

    /// What AppState does with an arrival: let it through on the spot when
    /// the queue says so.
    static func present(_ c: Connection, into queue: inout [PendingConnectionAlert],
                        knownContact: Bool = false, capacity: Int = 12,
                        replies: Replies) -> (AlertArrival, [AlertLogLine]) {
        let result = queue.admit(c, allowAsKnownContact: knownContact, capacity: capacity, reply: replies.reply)
        if result.arrival.letThroughNow { replies.reply(true, false) }
        return result
    }

    /// What AppState does with a closing: answer the flow, then log.
    static func close(_ id: UUID, _ closing: AlertClosing,
                      in queue: inout [PendingConnectionAlert]) -> [AlertLogLine]? {
        guard let closed = queue.closeAlert(id: id, because: closing) else { return nil }
        closed.answer()
        return closed.logLines
    }

    static func resolution(_ kind: PendingAlertResolution.Kind, allow: Bool? = nil) -> PendingAlertResolution {
        PendingAlertResolution(kind: kind, allow: allow, answeredBy: kind == .answered ? .cli : nil, at: Date())
    }

    static let repeatsLine = { (count: Int) in
        "Allowed curl to reach example.com \(count) more times without asking, because the same question was already on screen."
    }
    static let unansweredLine = "Allowed curl to reach example.com, because nobody answered the question in time."

    static func silent(_ line: AlertLogLine?, _ message: String) -> Bool {
        line == AlertLogLine(level: "warning", message: message, namesHistory: true)
    }

    /// A question for curl -> example.com that let `repeats` repeats through.
    static func waitingQuestion(repeats: Int, replies: Replies) -> (UUID, [PendingConnectionAlert]) {
        var queue: [PendingConnectionAlert] = []
        let (first, _) = present(connection(), into: &queue, replies: replies)
        guard case .asked(let alert) = first else { return (UUID(), queue) }
        for _ in 0..<repeats { _ = present(connection(), into: &queue, replies: replies) }
        return (alert.id, queue)
    }

    static func main() {
        // A first contact becomes a question and waits.
        do {
            let replies = Replies()
            var queue: [PendingConnectionAlert] = []
            let (arrival, lines) = present(connection(), into: &queue, replies: replies)
            var askedID: UUID?
            if case .asked(let alert) = arrival { askedID = alert.id }
            check(askedID != nil && queue.count == 1 && queue.first?.id == askedID,
                  "a first contact is queued as one question")
            check(!arrival.letThroughNow && replies.answers.isEmpty && lines.isEmpty,
                  "the asked flow waits for an answer and nothing is logged yet")

            // The same app and destination again while it is open.
            let (repeated, repeatLines) = present(connection(), into: &queue, replies: replies)
            var repeatOf: UUID?
            if case .repeatOf(let id) = repeated { repeatOf = id }
            check(repeatOf == askedID, "the same app and destination is counted on the open question")
            check(queue.count == 1, "a repeat adds no new question")
            check(queue.first?.repeatsAllowed == 1, "a repeat raises repeatsAllowed on the open question to 1")
            check(replies.answers.count == 1 && replies.answers.first?.allow == true
                      && replies.answers.first?.remember == false,
                  "the repeat is allowed at once, without remembering anything")
            check(repeatLines.isEmpty, "a repeat writes no line of its own")
            _ = present(connection(), into: &queue, replies: replies)
            check(queue.first?.repeatsAllowed == 2 && queue.count == 1,
                  "a second repeat raises the count to 2, still one question")

            // A different port, a different host or a different app is its own question.
            _ = present(connection(port: 80), into: &queue, replies: replies)
            _ = present(connection(host: "example.org"), into: &queue, replies: replies)
            _ = present(connection("wget"), into: &queue, replies: replies)
            check(queue.count == 4 && queue.first?.repeatsAllowed == 2,
                  "another port, host or app is a new question, not a repeat")
        }

        // Answered in the app.
        do {
            let replies = Replies()
            var (id, queue) = waitingQuestion(repeats: 2, replies: replies)
            let lines = close(id, .answeredHere(allow: false, remember: true), in: &queue)
            check(queue.isEmpty, "answering in the app takes the question off the queue")
            check(replies.answers.count == 3 && replies.answers.last?.allow == false
                      && replies.answers.last?.remember == true,
                  "answering in the app gives the flow that answer, once")
            check(lines?.count == 1 && silent(lines?.first, repeatsLine(2)),
                  "answering in the app logs exactly one line with the 2 repeats")
            check(close(id, .answeredHere(allow: true, remember: false), in: &queue) == nil && replies.answers.count == 3,
                  "a second answer to the same question does nothing")

            let none = Replies()
            var (quiet, quietQueue) = waitingQuestion(repeats: 0, replies: none)
            check(close(quiet, .answeredHere(allow: true, remember: false), in: &quietQueue)?.isEmpty == true,
                  "answering in the app with no repeats logs nothing")
        }

        // Answered from the command line.
        do {
            let closing = AlertClosing(helperResolution: resolution(.answered, allow: false))
            check(closing == .answeredFromCommandLine(allow: false),
                  "the helper's answered report closes the question as a command line answer")
            let replies = Replies()
            var (id, queue) = waitingQuestion(repeats: 3, replies: replies)
            let lines = closing.flatMap { close(id, $0, in: &queue) }
            check(replies.answers.last.map { !$0.allow && !$0.remember } == true,
                  "a command line deny reaches the flow without a rule from the app")
            check(lines?.filter { $0.namesHistory }.count == 1 && silent(lines?.first, repeatsLine(3)),
                  "a command line answer logs exactly one repeats line, with the count 3")
            check(lines?.last == AlertLogLine(level: "info",
                                              message: "A connection alert was answered from the command line: deny.",
                                              namesHistory: false),
                  "a command line answer also says it came from the command line")

            let none = Replies()
            var (quiet, quietQueue) = waitingQuestion(repeats: 0, replies: none)
            let quietLines = AlertClosing(helperResolution: resolution(.answered, allow: true))
                .flatMap { close(quiet, $0, in: &quietQueue) }
            check(quietLines == [AlertLogLine(level: "info",
                                              message: "A connection alert was answered from the command line: allow.",
                                              namesHistory: false)],
                  "a command line answer with no repeats logs no repeats line")
        }

        // The helper's registry overflowed, so nobody can answer it there.
        do {
            let closing = AlertClosing(helperResolution: resolution(.overflow))
            check(closing == .registryOverflow, "the helper's overflow report closes the question as an overflow")
            let replies = Replies()
            var (id, queue) = waitingQuestion(repeats: 1, replies: replies)
            let lines = closing.flatMap { close(id, $0, in: &queue) }
            check(replies.answers.last.map { $0.allow == PendingAlertRegistry.defaultDecision && !$0.remember } == true
                      && PendingAlertRegistry.defaultDecision,
                  "a registry overflow lets the flow through with the fail-open default")
            check(lines?.count == 1 && silent(lines?.first, repeatsLine(1)),
                  "a registry overflow logs exactly one line with the 1 repeat")

            let none = Replies()
            var (quiet, quietQueue) = waitingQuestion(repeats: 0, replies: none)
            check(closing.flatMap { close(quiet, $0, in: &quietQueue) }?.isEmpty == true,
                  "a registry overflow with no repeats logs nothing")
        }

        // Nobody answered in time.
        do {
            check(AlertClosing(helperResolution: resolution(.expired)) == .unanswered,
                  "the helper's expiry report closes the question as unanswered")
            check(AlertClosing(helperResolution: resolution(.withdrawn)) == nil,
                  "the helper confirming the app's own withdrawal changes nothing")
            let replies = Replies()
            var (id, queue) = waitingQuestion(repeats: 2, replies: replies)
            let lines = close(id, .unanswered, in: &queue)
            check(replies.answers.last.map { $0.allow && !$0.remember } == true,
                  "an unanswered question lets its flow through")
            check(lines?.count == 2 && silent(lines?.first, repeatsLine(2)) && silent(lines?.last, unansweredLine),
                  "an unanswered question logs one repeats line and one unanswered line")
            let none = Replies()
            var (quiet, quietQueue) = waitingQuestion(repeats: 0, replies: none)
            let quietLines = close(quiet, .unanswered, in: &quietQueue)
            check(quietLines?.count == 1 && silent(quietLines?.first, unansweredLine),
                  "an unanswered question with no repeats logs only the unanswered line")
        }

        // The queue is full.
        do {
            let replies = Replies()
            var queue: [PendingConnectionAlert] = []
            for port in 1...3 { _ = present(connection(port: port), into: &queue, capacity: 3, replies: replies) }
            let (arrival, lines) = present(connection(port: 4), into: &queue, capacity: 3, replies: replies)
            var full = false
            if case .queueFull = arrival { full = true }
            check(full && arrival.letThroughNow && !arrival.changesQueue && queue.count == 3,
                  "a new question beyond the capacity is let through, not queued")
            check(replies.answers.count == 1 && replies.answers[0].allow && !replies.answers[0].remember,
                  "the overflowing flow is allowed at once")
            check(lines.count == 1 && silent(lines.first,
                  "Allowed curl to reach example.com without asking, because 3 questions were already waiting."),
                  "the queue-full path logs its own line, with the number waiting")
            let (repeated, repeatLines) = present(connection(port: 2), into: &queue, capacity: 3, replies: replies)
            var isRepeat = false
            if case .repeatOf = repeated { isRepeat = true }
            check(isRepeat && repeatLines.isEmpty && queue[1].repeatsAllowed == 1,
                  "a repeat of a waiting question is still counted on it when the queue is full")
        }

        // A known contact never becomes a question.
        do {
            let replies = Replies()
            var queue: [PendingConnectionAlert] = []
            _ = present(connection(), into: &queue, replies: replies)
            let (arrival, lines) = present(connection(), into: &queue, knownContact: true, replies: replies)
            var known = false
            if case .knownContact = arrival { known = true }
            check(known && arrival.letThroughNow && !arrival.changesQueue
                      && queue.count == 1 && queue[0].repeatsAllowed == 0,
                  "a known contact is let through without touching the queue")
            check(replies.answers.count == 1 && replies.answers[0].allow,
                  "the known contact is allowed at once")
            check(lines.count == 1 && silent(lines.first,
                  "Allowed curl to reach example.com without asking, because this app already reaches it."),
                  "the known-contact path logs its own line")
        }

        // A connection with no name or host still leaves a readable line.
        do {
            let line = AlertSilentAllow.unanswered.logLine(for: connection("", host: "", ip: ""))
            check(line.message == "Allowed an app to reach a destination, because nobody answered the question in time.",
                  "a line for a nameless connection still names the app and destination with a fallback")
        }

        // Web content is logged under the app the alert was titled after (#881).
        do {
            var page = connection("com.apple.WebKit.Networking")
            page.processPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
            page.webContentApp = "/Applications/Safari.app/"
            check(AlertSilentAllow.unanswered.logLine(for: page).message
                  == "Allowed Safari to reach example.com, because nobody answered the question in time.",
                  "a line for web content names the app, as its alert did")
            check(AlertSilentAllow.knownContact.logLine(for: page).message
                  == "Allowed Safari to reach example.com without asking, because web content from Safari and other apps already reaches it.",
                  "a known contact of web content is not credited to one app")
            var mail = page
            mail.webContentApp = "/System/Applications/Mail.app/"
            var unknown = page
            unknown.webContentApp = nil
            check(AlertSilentAllow.unanswered.logLine(for: unknown).message
                  == "Allowed Web content (Safari and other apps) to reach example.com, because nobody answered the question in time.",
                  "web content of an unknown app gets the general name")

            let replies = Replies()
            var queue: [PendingConnectionAlert] = []
            _ = present(page, into: &queue, replies: replies)
            _ = present(page, into: &queue, replies: replies)
            _ = present(mail, into: &queue, replies: replies)
            check(queue.count == 2 && queue.first?.repeatsAllowed == 1,
                  "another app's page is its own question, not a repeat")
            let lines = queue.last.flatMap { close($0.id, .decidedByRememberedRule(allow: true), in: &queue) }
            check(lines?.last?.message
                  == "Allowed Mail to reach example.com with the rule just remembered for web content from Safari and other apps.",
                  "a remembered web content rule is not credited to one app's question")
        }

        if failures > 0 {
            print("alert queue harness: \(failures) failure(s)")
            exit(1)
        }
    }
}
SWIFT

if xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -parse-as-library \
  -o "$TMP/build/queue" \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/AlertQuestionQueue.swift" \
  "$ROOT/Sources/GUI/Views/MonitorTree.swift" \
  "$TMP/queue.swift" 2>"$TMP/queue-build.log"; then
  if "$TMP/build/queue"; then
    pass "the app's question queue counts and logs every path as expected"
  else
    fail "the app's question queue harness failed"
  fi
else
  cat "$TMP/queue-build.log" >&2
  fail "the question queue harness does not compile against AlertQuestionQueue.swift"
fi

harness_value() {
  sed -n "s/^harness-value $1=//p" "$TMP/harness.log"
}

# The registry budget is only safe relative to the budgets in the sources that
# actually hold the flow. Read both of those out of the real files rather than
# trusting a constant that could drift.
MAX_LIFETIME="$(harness_value maxLifetime)"
EXTENSION_TIMEOUT="$(rg -o 'private static let askTimeout: TimeInterval = ([0-9]+)' -r '$1' "$ROOT/Sources/NetExt/FilterDataProvider.swift" | sed -n 1p)"
HELPER_TIMEOUT="$(rg -o 'static let askTimeout: TimeInterval = ([0-9]+)' -r '$1' "$ROOT/Sources/Helper/HelperService.swift" | sed -n 1p)"

[[ -n "$MAX_LIFETIME" && -n "$EXTENSION_TIMEOUT" && -n "$HELPER_TIMEOUT" ]] \
  || fail "could not read the alert lifetime and both ask timeouts from the real sources"
if [[ "$MAX_LIFETIME" -lt "$EXTENSION_TIMEOUT" ]]; then
  pass "a registered alert (${MAX_LIFETIME}s) expires before the extension's flow budget (${EXTENSION_TIMEOUT}s)"
else
  fail "a registered alert (${MAX_LIFETIME}s) can outlive the extension's flow budget (${EXTENSION_TIMEOUT}s)"
fi
if [[ "$MAX_LIFETIME" -lt "$HELPER_TIMEOUT" ]]; then
  pass "a registered alert (${MAX_LIFETIME}s) expires before the helper's ask budget (${HELPER_TIMEOUT}s)"
else
  fail "a registered alert (${MAX_LIFETIME}s) can outlive the helper's ask budget (${HELPER_TIMEOUT}s)"
fi

require_text() {
  local file="$1" needle="$2" message="$3"
  if grep -Fq "$needle" "$file"; then
    pass "$message"
  else
    fail "$message"
  fi
}

HELPER="$ROOT/Sources/Helper/HelperService.swift"
PROVIDER="$ROOT/Sources/NetExt/FilterDataProvider.swift"
APP_STATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
RUNNER="$ROOT/Sources/CLI/CLIRunner.swift"

# The CLI must not have become a notification client to make this work.
require_text "$HELPER" "if !XPCPeerValidator.isCLI(newConnection) {" \
  "the CLI is still refused notification-client status by the helper listener"
require_text "$HELPER" "XPCPeerValidator.isCLI(connection)" \
  "the helper refuses a pending alert registration from the CLI"
# A remembered CLI answer is stored in the profile that is enforced (#201).
require_text "$HELPER" "storedRule = updated.rememberInActiveProfile(rule, at: now)" \
  "the helper stores a remembered CLI answer in the active profile"
# Fail open is still the extension's answer to an unanswered flow.
# (PausedFlowResumer settles the ask as `.unanswered` at the deadline;
# Scripts/test_paused_flow_resume.sh runs that.)
require_text "$PROVIDER" "case .unanswered: observe(.unfiltered)" \
  "an unanswered flow is still recorded as let through, not decided"
require_text "$PROVIDER" "let verdict: NEFilterNewFlowVerdict = letThrough ? .allow() : .drop()" \
  "an unanswered flow still resumes with the fail-open allow verdict"
# The app is still the only process that answers the extension.
require_text "$APP_STATE" "registerPendingAlertWithHelper(alert)" \
  "the app registers the alert it presents"
require_text "$APP_STATE" "withdrawPendingAlertFromHelper(alert.id)" \
  "the app claims the registry entry when a human answers in the app"
require_text "$APP_STATE" "guard closeAlert(id: alert.id, because: .answeredHere(allow: allow, remember: remember)) else { return }" \
  "the app answers each alert exactly once"
# How repeats are counted and what each closing logs is run by the queue
# harness above (#245, #511). These only check the app still goes through it.
require_text "$APP_STATE" "let (arrival, lines) = queue.admit(c, allowAsKnownContact: knownContact," \
  "the app sends every connection it is asked about through the queue the harness drives"
require_text "$APP_STATE" "if arrival.letThroughNow { reply(true, false) }" \
  "the app lets through on the spot exactly what the queue says"
require_text "$APP_STATE" "guard let closing = AlertClosing(helperResolution: resolution) else { return }" \
  "the app closes a registered question the way the harness maps the helper's report"
require_text "$APP_STATE" "closed.logLines.forEach(appendAlertLog)" \
  "the app writes the lines each closing returns"
require_text "$ROOT/Sources/GUI/Views/ConnectionAlert.swift" "alert.repeatsAllowed" \
  "the alert shows how many repeats were let through while it waited"
# A question nobody answers is closed by the app before the extension lets its
# flow through, so the dialog never offers a Deny that can no longer stop
# anything and the questions behind it come up (#225). The deadline is the
# registry's own, which is asserted above to end before the flow budget.
require_text "$APP_STATE" "scheduleAlertTimeout(alert.id)" \
  "every question the app asks gets its own answer deadline"
require_text "$APP_STATE" "alertDeadlines.start(id, at: .now)" \
  "the app keeps its answer deadlines in the type the harness replays"
require_text "$APP_STATE" "for id in alertDeadlines.due(at: now) {" \
  "the app closes exactly the questions whose deadline has passed"
# The app's window and the registry pause during sleep and ignore the wall
# clock, like the extension's uptime-based ask timeout (#559).
require_text "$APP_STATE" "try? await Task.sleep(for: .seconds(PendingAlertLimits.maxLifetime), clock: .suspending)" \
  "the app's answer window waits on the suspending clock"
require_text "$APP_STATE" "private func expireDueAlerts(now: SuspendingClock.Instant)" \
  "the app checks its answer deadlines on the suspending clock"
require_text "$ROOT/Sources/Shared/PendingAlerts.swift" "uptime: @escaping UptimeClock = { SuspendingClock.now }" \
  "the helper's registry expires entries on the suspending clock by default"
require_text "$ROOT/Sources/NetExt/PausedFlowResumer.swift" "DispatchTime.now().uptimeNanoseconds" \
  "the extension's ask timeout still counts uptime, the clock the app and registry match"
require_text "$APP_STATE" "closeAlert(id: id, because: .unanswered)" \
  "an unanswered question is closed with the fail-open allow and taken off the queue"
# The next question then takes its place on its own, so the window ignores
# answers for a moment after the question changes: a click or Return meant for
# the closed one must not answer another app's question.
require_text "$ROOT/Sources/GUI/Views/ConnectionAlert.swift" ".onChange(of: alert.id) { _ in holdAnswersBriefly() }" \
  "the alert ignores answers for a moment after the question on screen changes"
require_text "$ROOT/Sources/GUI/Views/ConnectionAlert.swift" ".disabled(!answerable)" \
  "the Allow and Deny buttons are off while answers are held"
if grep -Fq "expireUnansweredAlert(id: id)" <<<"$(grep -A3 -F "case .unanswered:" "$APP_STATE")"; then
  pass "the registry's expiry closes the question in the app too"
else
  fail "the registry's expiry closes the question in the app too"
fi
# Each way of failing to answer keeps its own code, so a script can tell them
# apart instead of parsing prose.
for code in alert_already_answered alert_expired alert_owner_disconnected alert_not_found alert_rule_not_stored; do
  require_text "$RUNNER" "\"$code\"" "alerts answer reports $code specifically"
done
require_text "$ROOT/docs/CLI.md" "freefirewall alerts answer" \
  "the CLI documentation describes answering an alert"

if [[ "$failures" -gt 0 ]]; then
  printf 'pending alerts verification: FAILED (%d)\n' "$failures" >&2
  exit 1
fi
printf 'pending alerts verification: PASS\n'
