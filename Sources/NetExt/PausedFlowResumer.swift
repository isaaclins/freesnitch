//
//  PausedFlowResumer.swift
//  FreeFirewall Network System Extension
//
//  When a paused flow is resumed, and with what (#483). FilterDataProvider
//  pauses a flow while it waits for the flow's bundle identity (#197) or for
//  the user's answer to an alert, and this decides the moment and the verdict
//  of its one resume. It needs no NetworkExtension framework, so
//  Scripts/test_paused_flow_resume.sh runs it with a recording resumer and a
//  clock the harness moves by hand.
//

import Foundation

/// What resumes a paused flow: the provider's `resumeFlow(_:with:)`.
protocol FlowResuming: AnyObject {
    associatedtype Flow
    associatedtype Verdict
    func resumeFlow(_ flow: Flow, with verdict: Verdict)
}

/// The clock paused flows are timed by. A serial dispatch queue in the
/// extension, a hand-moved clock in the harness.
protocol PausedFlowScheduler: AnyObject {
    /// Monotonic nanoseconds.
    var nowNanos: UInt64 { get }
    /// Runs `work` at `nanos`, never before it, and never on the caller's
    /// stack.
    func run(atNanos nanos: UInt64, _ work: @escaping () -> Void)
}

final class DispatchPausedFlowScheduler: PausedFlowScheduler {
    private let queue: DispatchQueue
    init(queue: DispatchQueue) { self.queue = queue }
    var nowNanos: UInt64 { DispatchTime.now().uptimeNanoseconds }
    func run(atNanos nanos: UInt64, _ work: @escaping () -> Void) {
        queue.asyncAfter(deadline: DispatchTime(uptimeNanoseconds: nanos), execute: work)
    }
}

/// A flow's verdict as `handleNewFlow` (or a decision for a flow already
/// paused) plans it.
enum PausedFlowPlan<Verdict> {
    case now(Verdict)
    /// Left paused while the user is asked; the ask resumes it.
    case asking
}

/// How the ask about a paused flow ended.
enum AskOutcome: Equatable {
    case allowed
    case blocked
    /// Nobody answered by `askTimeout`, or the call to the GUI failed so no
    /// answer can come (#643).
    case unanswered

    init(userAllowed: Bool) { self = userAllowed ? .allowed : .blocked }

    /// Every outcome but the user's block lets the flow through: a GUI that
    /// never answers must not take the network down (fail open).
    var letsFlowThrough: Bool { self != .blocked }
}

/// The pause, decide and resume glue of the extension (#483).
///
/// `resumeFlow` is only valid once `handleNewFlow` has returned `.pause()`,
/// and a resume macOS ignores holds the flow for good. Nothing can see the
/// moment the pause is returned, so every resume waits at least `resumeFloor`
/// after the decision to pause, and a flow is resumed at most once. Every
/// pause has a deadline: an identity wait ends by its own timeout and an ask
/// by `askTimeout`, so a paused flow is resumed by `resumeFloor` +
/// identity timeout + `askTimeout` at the latest, with an allow when nobody
/// decided it (fail open).
final class PausedFlowResumer<Resumer: FlowResuming> {
    typealias Flow = Resumer.Flow
    typealias Verdict = Resumer.Verdict

    /// Weak: the provider owns this. Set once, before the first flow.
    weak var resumer: Resumer?
    let scheduler: PausedFlowScheduler
    let resumeFloorNanos: UInt64
    let askTimeoutNanos: UInt64

    init(scheduler: PausedFlowScheduler, resumeFloor: TimeInterval, askTimeout: TimeInterval) {
        precondition(resumeFloor > 0)
        precondition(askTimeout > 0)
        self.scheduler = scheduler
        self.resumeFloorNanos = UInt64(resumeFloor * 1_000_000_000)
        self.askTimeoutNanos = UInt64(askTimeout * 1_000_000_000)
    }

    /// The earliest moment a flow may be resumed if it is paused now.
    func floorForPauseNow() -> UInt64 { scheduler.nowNanos + resumeFloorNanos }

    /// Resumes a paused flow, but not before `notBefore`.
    func resume(_ flow: Flow, with verdict: Verdict, notBefore: UInt64) {
        scheduler.run(atNanos: max(notBefore, scheduler.nowNanos)) { [weak self] in
            self?.resumer?.resumeFlow(flow, with: verdict)
        }
    }

    /// For a flow `handleNewFlow` is about to pause until its identity is
    /// known (#197). `waitForIdentity` must call its handler once, by its own
    /// timeout. `decide` gets the identity and the flow's floor: a `.now`
    /// verdict is resumed here, and an `.asking` one is left to the ask,
    /// which must be given the same floor.
    func decideOnceIdentityKnown<Identity>(_ flow: Flow,
                                           waitForIdentity: (@escaping (Identity) -> Void) -> Void,
                                           decide: @escaping (Identity, _ notBefore: UInt64) -> PausedFlowPlan<Verdict>) {
        let earliest = floorForPauseNow()
        waitForIdentity { [weak self] identity in
            guard let self else { return }
            switch decide(identity, earliest) {
            case .now(let verdict): self.resume(flow, with: verdict, notBefore: earliest)
            case .asking: break
            }
        }
    }

    /// One pending answer for a paused flow.
    final class Ask {
        private let lock = NSLock()
        private var settled = false
        private let flow: Flow
        private let notBefore: UInt64
        private let verdict: (AskOutcome) -> Verdict
        private weak var owner: PausedFlowResumer?

        fileprivate init(flow: Flow, notBefore: UInt64, verdict: @escaping (AskOutcome) -> Verdict,
                         owner: PausedFlowResumer) {
            self.flow = flow
            self.notBefore = notBefore
            self.verdict = verdict
            self.owner = owner
        }

        /// The first outcome resumes the flow; any later one is ignored.
        /// `verdict` runs once, for that first outcome only.
        func settle(_ outcome: AskOutcome) {
            lock.lock(); defer { lock.unlock() }
            guard !settled, let owner else { return }
            settled = true
            owner.resume(flow, with: verdict(outcome), notBefore: notBefore)
        }
    }

    /// Starts waiting for the user's answer about a flow. `notBefore` is the
    /// floor of a flow already paused (from `decideOnceIdentityKnown`), nil
    /// for one `handleNewFlow` is about to pause. `ask` asks the user, gets a
    /// handler for the answer, and returns false when nobody can be asked.
    /// Returns false then too, and nothing will resume the flow: its caller
    /// must not pause it but give it its verdict directly, since resuming a
    /// flow whose pause was never returned is the hold this exists to avoid
    /// (#487). Otherwise the flow is resumed with the first answer, or as
    /// `.unanswered` after `askTimeout` if nothing answered first. `verdict`
    /// turns the outcome into the flow's verdict; it must follow
    /// `letsFlowThrough`.
    func askAndResume(_ flow: Flow, notBefore: UInt64?,
                      ask: (_ answer: @escaping (AskOutcome) -> Void) -> Bool,
                      verdict: @escaping (AskOutcome) -> Verdict) -> Bool {
        let pending = Ask(flow: flow, notBefore: notBefore ?? floorForPauseNow(), verdict: verdict, owner: self)
        guard ask({ pending.settle($0) }) else { return false }
        scheduler.run(atNanos: scheduler.nowNanos + askTimeoutNanos) { pending.settle(.unanswered) }
        return true
    }
}
