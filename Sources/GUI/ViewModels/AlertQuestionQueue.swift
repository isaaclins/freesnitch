import Foundation

/// The Alert-mode question queue: which connections become a question, which
/// are let through without one, and what each closing writes to the log.
///
/// It is a plain value with no app, helper or extension behind it, so
/// `Scripts/test_pending_alerts.sh` drives exactly this code (#511). `AppState`
/// keeps the side effects: the helper registry, the answer deadlines and the
/// unanswered-flow ledger.

/// One question on screen, waiting for an answer.
struct PendingConnectionAlert: Identifiable {
    /// Stable for the life of the alert and shared with the helper, so the
    /// CLI can name exactly this question.
    let id: UUID
    let connection: Connection
    let reply: (Bool, Bool) -> Void
    /// Connections from the same app to the same destination that were
    /// allowed while this question was waiting. They are not new
    /// questions, but they did get through, so the dialog says how many
    /// and the log records them when the question closes (#245).
    var repeatsAllowed: Int

    init(id: UUID = UUID(), connection: Connection, repeatsAllowed: Int = 0, reply: @escaping (Bool, Bool) -> Void) {
        self.id = id
        self.connection = connection
        self.repeatsAllowed = repeatsAllowed
        self.reply = reply
    }

    /// Asks about the same thing as `connection`: one question per process
    /// and destination, so a chatty process cannot flood the queue. Web
    /// content is asked about per app it is for: Mail's page is no repeat of
    /// Safari's question (#881).
    func asksAbout(_ connection: Connection) -> Bool {
        self.connection.processPath == connection.processPath
            && self.connection.webContentApp == connection.webContentApp
            && self.connection.remoteHost == connection.remoteHost
            && self.connection.remoteIP == connection.remoteIP
            && self.connection.remotePort == connection.remotePort
    }
}

/// A line the question queue writes to Recent activity.
struct AlertLogLine: Equatable {
    let level: String
    let message: String
    /// Names something this Mac reached, so it goes with Insights history
    /// (#295).
    let namesHistory: Bool
}

/// Every connection Alert mode lets through without asking leaves a line the
/// user can read afterwards (#130).
enum AlertSilentAllow: Equatable {
    case knownContact
    case queueFull(Int)
    /// Repeats of a question that was already on screen, logged once when
    /// that question closes (#245).
    case sameQuestionOnScreen(Int)
    /// A question nobody answered before its flow ran out of time (#225).
    case unanswered

    func logLine(for c: Connection) -> AlertLogLine {
        let name = WebContentProcess.appName(for: c) ?? String(localized: "an app")
        let host = c.remoteHost.isEmpty ? c.remoteIP : c.remoteHost
        let destination = host.isEmpty ? String(localized: "a destination") : host
        let message: String
        switch self {
        case .knownContact:
            // The history is kept per process, and this one is every app's.
            message = WebContentProcess.matches(processName: c.processName, path: c.processPath)
                ? String(localized: "Allowed \(name) to reach \(destination) without asking, because web content from Safari and other apps already reaches it.")
                : String(localized: "Allowed \(name) to reach \(destination) without asking, because this app already reaches it.")
        case .queueFull(let waiting):
            message = String(localized: "Allowed \(name) to reach \(destination) without asking, because \(waiting) questions were already waiting.")
        case .sameQuestionOnScreen(let count):
            message = String(localized: "Allowed \(name) to reach \(destination) \(count) more times without asking, because the same question was already on screen.")
        case .unanswered:
            message = String(localized: "Allowed \(name) to reach \(destination), because nobody answered the question in time.")
        }
        return AlertLogLine(level: "warning", message: message, namesHistory: true)
    }
}

/// What happened to a connection Alert mode was asked about.
enum AlertArrival {
    /// Let through without a question, because this app already reaches it.
    case knownContact
    /// Let through and counted on the question already waiting for it.
    case repeatOf(UUID)
    /// Let through, because the queue already holds as many questions as can
    /// be answered.
    case queueFull
    /// A new question, now at the back of the queue.
    case asked(PendingConnectionAlert)

    /// Changed the queue: a new question, or a new count on a waiting one.
    var changesQueue: Bool {
        switch self {
        case .repeatOf, .asked: return true
        case .knownContact, .queueFull: return false
        }
    }

    /// Answered "allow" on the spot rather than waiting for a human.
    var letThroughNow: Bool {
        if case .asked = self { return false }
        return true
    }
}

/// How a question left the queue. Each way answers the flow once and writes
/// its own lines.
enum AlertClosing: Equatable {
    /// Someone answered in the app's alert window.
    case answeredHere(allow: Bool, remember: Bool)
    /// Someone answered with `freefirewall alerts answer`. A remembered rule,
    /// if asked for, was already stored by the helper, which owns policy.
    case answeredFromCommandLine(allow: Bool)
    /// The helper's registry was full, so nobody can answer it from the
    /// command line: resume with the fail-open default instead of queueing.
    case registryOverflow
    /// Nobody answered in time.
    case unanswered
    /// Another question was answered with "remember", and the rule that
    /// answer made decides this one too. It gets the same verdict without
    /// remembering a second rule, so one answer is enough.
    case decidedByRememberedRule(allow: Bool)

    /// The closing the helper's report on a registered alert asks for, or
    /// nil when it changes nothing here (the app withdrew it itself).
    init?(helperResolution resolution: PendingAlertResolution) {
        switch resolution.kind {
        case .answered:
            self = .answeredFromCommandLine(allow: resolution.flowVerdict ?? PendingAlertRegistry.defaultDecision)
        case .overflow:
            self = .registryOverflow
        case .expired:
            self = .unanswered
        case .withdrawn:
            return nil
        }
    }

    var allow: Bool {
        switch self {
        case .answeredHere(let allow, _), .answeredFromCommandLine(let allow),
             .decidedByRememberedRule(let allow): return allow
        case .registryOverflow, .unanswered: return PendingAlertRegistry.defaultDecision
        }
    }

    var remember: Bool {
        if case .answeredHere(_, let remember) = self { return remember }
        return false
    }
}

/// A question taken off the queue, with the answer it owes its flow and the
/// lines it leaves in the log.
struct ClosedAlert {
    let alert: PendingConnectionAlert
    let closing: AlertClosing
    let logLines: [AlertLogLine]

    /// Answers the flow. Called after the queue has changed, never while it
    /// is being changed, so a reply that looks at the queue sees it settled.
    func answer() {
        alert.reply(closing.allow, closing.remember)
    }
}

extension Array where Element == PendingConnectionAlert {
    /// Decides what a connection Alert mode was asked about becomes. A new
    /// question is appended; everything else is let through and logged, the
    /// repeat on the question it repeats.
    mutating func admit(_ c: Connection,
                        allowAsKnownContact: Bool,
                        capacity: Int,
                        reply: @escaping (Bool, Bool) -> Void) -> (arrival: AlertArrival, logLines: [AlertLogLine]) {
        if allowAsKnownContact {
            return (.knownContact, [AlertSilentAllow.knownContact.logLine(for: c)])
        }
        if let waitingIndex = firstIndex(where: { $0.asksAbout(c) }) {
            // Not a new decision, so it is not a new question. It is still let
            // through, so it is counted on the question it repeats: the dialog
            // shows the count and closing the question logs it (#245).
            self[waitingIndex].repeatsAllowed += 1
            return (.repeatOf(self[waitingIndex].id), [])
        }
        if count >= capacity {
            return (.queueFull, [AlertSilentAllow.queueFull(capacity).logLine(for: c)])
        }
        let alert = PendingConnectionAlert(connection: c, reply: reply)
        append(alert)
        return (.asked(alert), [])
    }

    /// Takes one question off the queue. A second closing of the same
    /// question, from the window or from a command line verdict arriving at
    /// the same moment, finds nothing and returns nil.
    mutating func closeAlert(id: UUID, because closing: AlertClosing) -> ClosedAlert? {
        guard let index = firstIndex(where: { $0.id == id }) else { return nil }
        let alert = remove(at: index)
        var lines: [AlertLogLine] = []
        // The repeats it let through while it waited, as one line in the same
        // log as the other silent allows: one per question rather than one per
        // repeat, so a chatty app cannot flood the log (#245).
        if alert.repeatsAllowed > 0 {
            lines.append(AlertSilentAllow.sameQuestionOnScreen(alert.repeatsAllowed).logLine(for: alert.connection))
        }
        switch closing {
        case .answeredFromCommandLine(let allow):
            lines.append(AlertLogLine(level: "info",
                                      message: allow
                                          ? String(localized: "A connection alert was answered from the command line: allow.")
                                          : String(localized: "A connection alert was answered from the command line: deny."),
                                      namesHistory: false))
        case .unanswered:
            lines.append(AlertSilentAllow.unanswered.logLine(for: alert.connection))
        case .decidedByRememberedRule(let allow):
            let c = alert.connection
            let name = WebContentProcess.appName(for: c) ?? String(localized: "an app")
            let host = c.remoteHost.isEmpty ? c.remoteIP : c.remoteHost
            let destination = host.isEmpty ? String(localized: "a destination") : host
            let message: String
            if WebContentProcess.matches(processName: c.processName, path: c.processPath) {
                // The rule covers every app's pages, so the question it was
                // remembered for can be another app's.
                message = allow
                    ? String(localized: "Allowed \(name) to reach \(destination) with the rule just remembered for web content from Safari and other apps.")
                    : String(localized: "Blocked \(name) from reaching \(destination) with the rule just remembered for web content from Safari and other apps.")
            } else {
                message = allow
                    ? String(localized: "Allowed \(name) to reach \(destination) with the rule just remembered for another of its questions.")
                    : String(localized: "Blocked \(name) from reaching \(destination) with the rule just remembered for another of its questions.")
            }
            lines.append(AlertLogLine(level: "info", message: message, namesHistory: true))
        case .answeredHere, .registryOverflow:
            break
        }
        return ClosedAlert(alert: alert, closing: closing, logLines: lines)
    }

    /// The waiting questions a just-remembered rule decides. Each is decided
    /// the way the firewall would decide it with the new rule added to the
    /// stored ones, so a host rule closes the questions for the host's other
    /// addresses and ports too (#245 counts only exact repeats), while a
    /// question an earlier rule keeps asking about, such as an Ask rule with a
    /// higher priority, stays open.
    func idsDecided(by rule: Rule, alongside stored: [Rule]) -> [UUID] {
        guard rule.enabled, rule.action != .ask else { return [] }
        let prepared = PreparedRuleSet(rules: stored + [rule])
        let matcher = RuleMatcher()
        return filter { alert in
            let decided = matcher.explainedDecision(for: alert.connection, prepared: prepared, defaultMode: .alert)
            return decided.matchedRuleID != nil && decided.action == rule.action
        }.map(\.id)
    }
}
