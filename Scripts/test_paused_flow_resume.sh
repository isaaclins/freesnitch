#!/usr/bin/env bash
# The extension's pause, decide and resume glue runs in a harness (#483).
#
# FilterDataProvider pauses a flow while it waits for the app's bundle
# identity (#197) or for the user's answer, and resumes it later. When and
# with what is decided by PausedFlowResumer, which needs no NetworkExtension
# framework. The harness runs the real PausedFlowResumer with a recording
# resumer and a clock it moves by hand (no sleeps, so load cannot change the
# result), drives the same calls handleNewFlow makes, and checks for every
# paused flow:
#   - it is resumed exactly once, whatever answers race (answer + timeout,
#     two answers, an answer after the timeout)
#   - never before handleNewFlow returned its pause, and never sooner than
#     the floor after it, even when the identity or the answer arrives on the
#     same stack as the pause
#   - always by its deadline: identity timeout + ask timeout + floor, with an
#     allow when nobody decided it (fail open)
#   - a flow nobody could be asked about is not paused and never resumed:
#     its verdict is returned instead (#487)
#   - a flow whose call to the GUI fails (the app quit or crashed with the
#     alert up) is allowed as soon as the failure is reported, not at the
#     ask timeout, and still no sooner than the floor (#643)
# The answer-to-verdict rule (AskOutcome) is the one the extension uses. It
# then breaks the floor, settle-once and fail open in copies of the source and
# checks the harness catches each, so a pass means the checks reach the bug.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-paused-flow.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
RESUMER="$ROOT/Sources/NetExt/PausedFlowResumer.swift"

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    if condition() { print("paused flow harness: ok: " + message); return }
    failures += 1
    FileHandle.standardError.write(Data(("paused flow harness: FAIL: " + message + "\n").utf8))
}

let ms: UInt64 = 1_000_000
let floorMs: UInt64 = 20
let identityWaitMs: UInt64 = 2_000
let askTimeoutMs: UInt64 = 60_000

/// A clock the harness moves. Work runs only inside `advance`, never on the
/// stack that scheduled it, in time order.
final class ManualScheduler: PausedFlowScheduler {
    var nowNanos: UInt64 = 1_000 * ms
    private var queue: [(at: UInt64, seq: Int, work: () -> Void)] = []
    private var seq = 0
    func run(atNanos nanos: UInt64, _ work: @escaping () -> Void) {
        seq += 1
        queue.append((nanos, seq, work))
    }
    /// Runs everything due up to `target`, moving the clock to each item.
    func advance(to target: UInt64) {
        while let next = queue.enumerated()
                .filter({ $0.element.at <= target })
                .min(by: { ($0.element.at, $0.element.seq) < ($1.element.at, $1.element.seq) }) {
            queue.remove(at: next.offset)
            nowNanos = max(nowNanos, next.element.at)
            next.element.work()
        }
        nowNanos = max(nowNanos, target)
    }
    func advance(by nanos: UInt64) { advance(to: nowNanos + nanos) }
    var isIdle: Bool { queue.isEmpty }
}

enum Verdict: Equatable { case allow, drop }

final class Flow {
    let name: String
    var pausedAt: UInt64?
    init(_ name: String) { self.name = name }
}

final class Recorder: FlowResuming {
    let scheduler: ManualScheduler
    var resumes: [ObjectIdentifier: [(at: UInt64, verdict: Verdict)]] = [:]
    init(_ scheduler: ManualScheduler) { self.scheduler = scheduler }
    func resumeFlow(_ flow: Flow, with verdict: Verdict) {
        resumes[ObjectIdentifier(flow), default: []].append((scheduler.nowNanos, verdict))
    }
    func of(_ flow: Flow) -> [(at: UInt64, verdict: Verdict)] { resumes[ObjectIdentifier(flow)] ?? [] }
}

/// What the user does with an alert.
enum Answer {
    case noGUI
    case never
    /// Answers `allow`, `delayMs` after being asked (0: on the asking stack),
    /// `times` times.
    case answer(allow: Bool, delayMs: UInt64, times: Int = 1)
    /// The call to the GUI fails `delayMs` after being asked (0: on the
    /// asking stack): IPCConnection's error handler reports `.unanswered`.
    /// `thenAllow` is an answer arriving 10 ms later anyway, which must not
    /// count.
    case linkLost(delayMs: UInt64, thenAllow: Bool? = nil)
}

/// What a flow's bundle identity read does.
enum IdentityRead {
    /// Already known: handleNewFlow decides without pausing for it.
    case known
    /// Known `delayMs` after the pause (0: on the pausing stack).
    case after(delayMs: UInt64)
    /// Never finishes: the wait ends at its timeout.
    case never
}

/// What the rules decide once the identity is known.
enum Rule { case allow, deny, ask }

/// The calls FilterDataProvider makes, on the real PausedFlowResumer.
final class Provider {
    let scheduler = ManualScheduler()
    lazy var recorder = Recorder(scheduler)
    lazy var paused: PausedFlowResumer<Recorder> = {
        let p = PausedFlowResumer<Recorder>(scheduler: scheduler, resumeFloor: Double(floorMs) / 1000,
                                            askTimeout: Double(askTimeoutMs) / 1000)
        p.resumer = recorder
        return p
    }()
    var observed: [ObjectIdentifier: [AskOutcome]] = [:]

    /// promptAndResume.
    func ask(_ flow: Flow, answer: Answer, notBefore: UInt64?) -> PausedFlowPlan<Verdict> {
        let asked = paused.askAndResume(flow, notBefore: notBefore, ask: { reply in
            switch answer {
            case .noGUI: return false
            case .never: return true
            case let .answer(allow, delayMs, times):
                for i in 0..<times {
                    let outcome = AskOutcome(userAllowed: allow)
                    if delayMs == 0 && i == 0 { reply(outcome); continue }
                    scheduler.run(atNanos: scheduler.nowNanos + (delayMs + UInt64(i) * 10) * ms) { reply(outcome) }
                }
                return true
            case let .linkLost(delayMs, thenAllow):
                let fail = { reply(.unanswered) }
                if delayMs == 0 { fail() } else { scheduler.run(atNanos: scheduler.nowNanos + delayMs * ms, fail) }
                if let thenAllow {
                    scheduler.run(atNanos: scheduler.nowNanos + (delayMs + 10) * ms) {
                        reply(AskOutcome(userAllowed: thenAllow))
                    }
                }
                return true
            }
        }, verdict: { [unowned self] outcome in
            // As the extension maps it: AskOutcome decides.
            self.observed[ObjectIdentifier(flow), default: []].append(outcome)
            return outcome.letsFlowThrough ? .allow : .drop
        })
        if !asked {
            observed[ObjectIdentifier(flow), default: []].append(.unanswered)
            return .now(.allow)
        }
        return .asking
    }

    /// decide.
    func decide(_ flow: Flow, rule: Rule, answer: Answer, notBefore: UInt64?) -> PausedFlowPlan<Verdict> {
        switch rule {
        case .allow: return .now(.allow)
        case .deny: return .now(.drop)
        case .ask: return ask(flow, answer: answer, notBefore: notBefore)
        }
    }

    /// handleNewFlow: returns what it hands macOS, `nil` for `.pause()`.
    func handleNewFlow(_ flow: Flow, identity: IdentityRead, rule: Rule, answer: Answer) -> Verdict? {
        let result: Verdict?
        switch identity {
        case .known:
            switch decide(flow, rule: rule, answer: answer, notBefore: nil) {
            case .now(let verdict): result = verdict
            case .asking: result = nil
            }
        case .after, .never:
            paused.decideOnceIdentityKnown(flow, waitForIdentity: { done in
                // BundleIdentifierCache.whenIdentityKnown: once, by its timeout.
                var called = false
                let once = { if !called { called = true; done(()) } }
                scheduler.run(atNanos: scheduler.nowNanos + identityWaitMs * ms, once)
                if case .after(let delayMs) = identity {
                    if delayMs == 0 { once() } else { scheduler.run(atNanos: scheduler.nowNanos + delayMs * ms, once) }
                }
            }, decide: { [unowned self] (_: Void, notBefore) in
                self.decide(flow, rule: rule, answer: answer, notBefore: notBefore)
            })
            result = nil
        }
        // The pause is returned now; any resume recorded so far came first.
        if result == nil { flow.pausedAt = scheduler.nowNanos }
        return result
    }
}

/// The checks every flow must pass once everything has run.
/// The latest a paused flow may be resumed: the floor, plus the identity
/// timeout if it waited for its identity, plus the ask timeout if it was
/// asked.
func deadline(pausedAt: UInt64, identity: IdentityRead, rule: Rule, answer: Answer) -> UInt64 {
    var deadline = pausedAt + floorMs * ms
    if case .known = identity {} else { deadline += identityWaitMs * ms }
    if case .ask = rule {
        switch answer {
        case .noGUI: break
        // Decided when the failure is reported (#643), whatever the floor.
        case .linkLost(let delayMs, _): deadline += delayMs * ms
        default: deadline += askTimeoutMs * ms
        }
    }
    return deadline
}

func checkFlow(_ provider: Provider, _ flow: Flow, returned: Verdict?, label: String,
               expected: Verdict, identity: IdentityRead, rule: Rule, answer: Answer) {
    let resumes = provider.recorder.of(flow)
    guard let pausedAt = flow.pausedAt else {
        expect(returned == expected, "\(label): not paused, verdict \(expected) returned")
        expect(resumes.isEmpty, "\(label): a flow that was never paused is never resumed")
        return
    }
    expect(resumes.count == 1, "\(label): resumed exactly once (got \(resumes.count))")
    guard let first = resumes.first else { return }
    expect(first.verdict == expected, "\(label): resumed with \(expected) (got \(first.verdict))")
    expect(first.at >= pausedAt + floorMs * ms,
           "\(label): resumed no sooner than the floor after its pause (after \((first.at - min(first.at, pausedAt)) / ms) ms)")
    expect(first.at <= deadline(pausedAt: pausedAt, identity: identity, rule: rule, answer: answer),
           "\(label): resumed by its deadline")
    expect((provider.observed[ObjectIdentifier(flow)] ?? []).count <= 1, "\(label): recorded at most once")
}

/// Runs one flow alone, to the end of every timer.
func scenario(_ label: String, identity: IdentityRead, rule: Rule, answer: Answer, expected: Verdict) {
    let provider = Provider()
    let flow = Flow(label)
    let returned = provider.handleNewFlow(flow, identity: identity, rule: rule, answer: answer)
    if flow.pausedAt != nil {
        expect(provider.recorder.of(flow).isEmpty, "\(label): nothing resumed before the pause was returned")
    }
    provider.scheduler.advance(by: (identityWaitMs + askTimeoutMs + 10_000) * ms)
    expect(provider.scheduler.isIdle, "\(label): no timer left running")
    checkFlow(provider, flow, returned: returned, label: label, expected: expected, identity: identity,
              rule: rule, answer: answer)
}

// Paused for the identity, decided by a rule.
scenario("identity read finishes on the pausing stack, deny", identity: .after(delayMs: 0), rule: .deny,
         answer: .never, expected: .drop)
scenario("identity read finishes after 5 ms, allow", identity: .after(delayMs: 5), rule: .allow,
         answer: .never, expected: .allow)
scenario("identity read finishes after 500 ms, deny", identity: .after(delayMs: 500), rule: .deny,
         answer: .never, expected: .drop)
scenario("identity read never finishes, decided at its timeout", identity: .never, rule: .deny,
         answer: .never, expected: .drop)

// Paused for the identity, then asked.
scenario("identity then ask, answered on the asking stack", identity: .after(delayMs: 0), rule: .ask,
         answer: .answer(allow: false, delayMs: 0), expected: .drop)
scenario("identity then ask, answered after 3 s", identity: .after(delayMs: 40), rule: .ask,
         answer: .answer(allow: true, delayMs: 3_000), expected: .allow)
scenario("identity times out, ask never answered: allowed at the ask timeout", identity: .never, rule: .ask,
         answer: .never, expected: .allow)
scenario("identity then ask with no GUI: allowed at once", identity: .after(delayMs: 1), rule: .ask,
         answer: .noGUI, expected: .allow)
scenario("identity then ask, answered twice", identity: .after(delayMs: 1), rule: .ask,
         answer: .answer(allow: false, delayMs: 100, times: 2), expected: .drop)
scenario("identity then ask, answered after the ask timeout", identity: .after(delayMs: 1), rule: .ask,
         answer: .answer(allow: false, delayMs: askTimeoutMs + 1), expected: .allow)

// Asked without an identity wait.
scenario("ask answered on the asking stack", identity: .known, rule: .ask,
         answer: .answer(allow: false, delayMs: 0), expected: .drop)
scenario("ask answered after 1 s", identity: .known, rule: .ask,
         answer: .answer(allow: true, delayMs: 1_000), expected: .allow)
scenario("ask never answered: allowed at the ask timeout", identity: .known, rule: .ask,
         answer: .never, expected: .allow)
// The answer was scheduled before the timeout, so at the same moment it wins.
scenario("ask answered exactly at the ask timeout: one resume", identity: .known, rule: .ask,
         answer: .answer(allow: false, delayMs: askTimeoutMs), expected: .drop)
scenario("ask with no GUI: not paused, allow returned", identity: .known, rule: .ask,
         answer: .noGUI, expected: .allow)
scenario("deny rule, nothing to wait for: not paused", identity: .known, rule: .deny,
         answer: .never, expected: .drop)

// The link to the GUI breaks while the alert is up (#643): allowed as soon as
// the failure is reported, not at the ask timeout.
scenario("call to the GUI fails on the asking stack: allowed at the floor", identity: .known, rule: .ask,
         answer: .linkLost(delayMs: 0), expected: .allow)
scenario("link breaks 2 s after the ask: allowed then", identity: .known, rule: .ask,
         answer: .linkLost(delayMs: 2_000), expected: .allow)
scenario("link breaks, then a block arrives anyway: the first outcome stands", identity: .known, rule: .ask,
         answer: .linkLost(delayMs: 500, thenAllow: false), expected: .allow)
scenario("identity then ask, link breaks 1 s later: allowed then", identity: .after(delayMs: 40), rule: .ask,
         answer: .linkLost(delayMs: 1_000), expected: .allow)

// Many flows at once on one provider, with every mix of the above, seeded so
// a failure replays.
do {
    var rng = UInt64(0x483)
    func next(_ bound: UInt64) -> UInt64 {
        rng = rng &* 6364136223846793005 &+ 1442695040888963407
        return (rng >> 33) % bound
    }
    let provider = Provider()
    var flows: [(Flow, Verdict?, Verdict, IdentityRead, Rule, Answer)] = []
    var resumedEarly = 0
    for i in 0..<400 {
        let identity: IdentityRead = [.known, .after(delayMs: 0), .after(delayMs: next(3_000)), .never][Int(next(4))]
        let rule: Rule = [.allow, .deny, .ask][Int(next(3))]
        let answer: Answer = {
            switch next(5) {
            case 0: return .noGUI
            case 1: return .never
            case 2: return .linkLost(delayMs: next(2) == 0 ? 0 : next(askTimeoutMs), thenAllow: [nil, true, false][Int(next(3))])
            default: return .answer(allow: next(2) == 0, delayMs: next(2) == 0 ? 0 : next(askTimeoutMs + 5_000),
                                    times: 1 + Int(next(3)))
            }
        }()
        let expected: Verdict = {
            switch rule {
            case .allow: return .allow
            case .deny: return .drop
            case .ask:
                if case let .answer(allow, delayMs, _) = answer, delayMs <= askTimeoutMs {
                    return allow ? .allow : .drop
                }
                return .allow
            }
        }()
        let flow = Flow("mixed flow \(i)")
        let returned = provider.handleNewFlow(flow, identity: identity, rule: rule, answer: answer)
        if flow.pausedAt != nil, !provider.recorder.of(flow).isEmpty { resumedEarly += 1 }
        flows.append((flow, returned, expected, identity, rule, answer))
        provider.scheduler.advance(by: next(50) * ms)
    }
    expect(resumedEarly == 0, "400 mixed flows: none resumed before its pause was returned")
    provider.scheduler.advance(by: (identityWaitMs + 2 * askTimeoutMs) * ms)
    expect(provider.scheduler.isIdle, "400 mixed flows: no timer left running")
    let before = failures
    for (flow, returned, expected, identity, rule, answer) in flows {
        // Quiet unless something fails: only failures print.
        let resumes = provider.recorder.of(flow)
        if let pausedAt = flow.pausedAt {
            if resumes.count != 1 || resumes[0].verdict != expected
                || resumes[0].at < pausedAt + floorMs * ms
                || resumes[0].at > deadline(pausedAt: pausedAt, identity: identity, rule: rule, answer: answer) {
                checkFlow(provider, flow, returned: returned, label: flow.name, expected: expected,
                          identity: identity, rule: rule, answer: answer)
            }
        } else if returned != expected || !resumes.isEmpty {
            checkFlow(provider, flow, returned: returned, label: flow.name, expected: expected,
                      identity: identity, rule: rule, answer: answer)
        }
    }
    expect(failures == before, "400 mixed flows: each resumed once, after its floor, by its deadline, with its verdict")
}

// The extension's real scheduler: never on the caller's stack, never early.
do {
    let queue = DispatchQueue(label: "paused flow harness")
    let scheduler = DispatchPausedFlowScheduler(queue: queue)
    let done = DispatchSemaphore(value: 0)
    // Set only while `run` is being called: work that sees it set ran on the
    // scheduling stack.
    var scheduling = false
    var ranOnStack: Bool?
    var ranAt: UInt64 = 0
    let target = scheduler.nowNanos + 30 * ms
    queue.sync {
        scheduling = true
        scheduler.run(atNanos: 0) { ranOnStack = scheduling }
        scheduler.run(atNanos: target) { ranAt = scheduler.nowNanos; done.signal() }
        scheduling = false
    }
    // Only waits for the work to run; how long it takes does not matter.
    let finished = done.wait(timeout: .now() + 30) == .success
    expect(finished, "the dispatch scheduler runs its work")
    queue.sync {}
    expect(ranOnStack == false, "the dispatch scheduler never runs work on the stack that scheduled it")
    expect(ranAt >= target, "the dispatch scheduler never runs work early")
}

exit(failures == 0 ? 0 : 1)
SWIFT

build_and_run() {
  local source="$1" out="$2"
  swiftc -O -module-name PausedFlowHarness "$source" "$TMP/main.swift" -o "$out"
  "$out"
}

build_and_run "$RESUMER" "$TMP/harness"

# Resume as soon as decided, ignoring the floor: the harness must fail.
sed 's/scheduler.run(atNanos: max(notBefore, scheduler.nowNanos))/scheduler.run(atNanos: scheduler.nowNanos)/' \
  "$RESUMER" > "$TMP/broken.swift"
if cmp -s "$RESUMER" "$TMP/broken.swift"; then
  echo "paused flow harness: FAIL: could not break the floor in a copy of the source" >&2
  exit 1
fi
if build_and_run "$TMP/broken.swift" "$TMP/broken" >"$TMP/broken.log" 2>&1; then
  echo "paused flow harness: FAIL: a resumer that ignores the floor passed" >&2
  exit 1
fi
grep -q "FAIL: .*resumed no sooner than the floor" "$TMP/broken.log"
echo "paused flow harness: ok: a resumer that ignores the floor is caught"

# Settle every outcome instead of only the first: the harness must fail.
sed 's/guard !settled, let owner else { return }/guard let owner else { return }/' \
  "$RESUMER" > "$TMP/twice.swift"
if cmp -s "$RESUMER" "$TMP/twice.swift"; then
  echo "paused flow harness: FAIL: could not break settle-once in a copy of the source" >&2
  exit 1
fi
if build_and_run "$TMP/twice.swift" "$TMP/twice" >"$TMP/twice.log" 2>&1; then
  echo "paused flow harness: FAIL: a resumer that resumes a flow twice passed" >&2
  exit 1
fi
grep -q "FAIL: .*resumed exactly once" "$TMP/twice.log"
echo "paused flow harness: ok: a resumer that resumes a flow twice is caught"
# Let only an explicit allow through, so an unanswered ask blocks: the harness
# must fail (fail open is part of what a paused flow gets).
sed 's/var letsFlowThrough: Bool { self != .blocked }/var letsFlowThrough: Bool { self == .allowed }/' \
  "$RESUMER" > "$TMP/closed.swift"
if cmp -s "$RESUMER" "$TMP/closed.swift"; then
  echo "paused flow harness: FAIL: could not break fail open in a copy of the source" >&2
  exit 1
fi
if build_and_run "$TMP/closed.swift" "$TMP/closed" >"$TMP/closed.log" 2>&1; then
  echo "paused flow harness: FAIL: a resumer that blocks unanswered flows passed" >&2
  exit 1
fi
grep -q "FAIL: .*never answered.*resumed with allow" "$TMP/closed.log"
echo "paused flow harness: ok: a resumer that blocks unanswered flows is caught"
echo "paused flow harness: all checks passed"
