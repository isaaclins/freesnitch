import SwiftUI
import AppKit

struct ConnectionAlertView: View {
    @EnvironmentObject var state: AppState
    let alert: AppState.PendingAlert
    /// What the user picked under the question. The narrow answer is the
    /// default, because the wide one is the expensive mistake. Scope and
    /// duration are read by `resolveAlert` and shape the rule; they used to be
    /// decoration (#129).
    private struct Choices {
        var remember = true
        var scope: AppState.RememberScope = .thisHost
        var duration: AppState.RememberDuration = .forever
    }
    /// Held per question: the view is reused for the next one in the queue,
    /// and that one starts from the defaults, not from this one's picks (#558).
    @State private var picked = PerQuestion(Choices())
    private var choices: Choices { picked.value(for: alert.id) }
    private var remember: Bool { choices.remember }
    private var scope: AppState.RememberScope { choices.scope }
    private var duration: AppState.RememberDuration { choices.duration }
    private func pick<V>(_ path: WritableKeyPath<Choices, V>, _ value: V) {
        var next = choices
        next[keyPath: path] = value
        picked.set(next, for: alert.id)
    }
    private func choice<V>(_ path: WritableKeyPath<Choices, V>) -> Binding<V> {
        Binding(get: { choices[keyPath: path] }, set: { pick(path, $0) })
    }
    /// Off for a moment after the question on screen is replaced by the next
    /// one. A question nobody answered closes by itself (#225), so the next
    /// one can appear under a click or a Return meant for it, and that must
    /// not answer a different app's question.
    @State private var answerable = true
    @State private var answerableToken = UUID()

    /// What today has looked like, as a sentence rather than a colon label
    /// with two counts glued to it (#118).
    private var todaySummary: String? {
        let asked = state.firstContactAskedToday
        let allowed = state.knownContactsAllowedToday
        guard asked > 0 || allowed > 0 else { return nil }
        guard allowed > 0 else { return String(localized: "Today FreeFirewall has asked about \(asked) new connections.") }
        return String(localized: "Today FreeFirewall has asked about \(asked) new connections and silently allowed \(allowed) it already knew.")
    }

    /// What is behind this dialog. A question that is one of several should say
    /// so, and an overflow that was allowed without asking should not be
    /// discoverable only by reading the code (#130).
    private var queueSummary: String? {
        let waiting = state.pendingAlerts.count - 1
        let overflow = state.overflowAllowedToday
        // Whole sentences per case, so a translation never has to glue two
        // clauses together.
        switch (waiting > 0, overflow > 0) {
        case (true, true):
            return String(localized: "\(waiting) more questions waiting, \(overflow) connections were allowed today because the queue was full.")
        case (true, false):
            return String(localized: "\(waiting) more questions waiting.")
        case (false, true):
            return String(localized: "\(overflow) connections were allowed today because the queue was full.")
        case (false, false):
            return nil
        }
    }

    /// The scopes this connection can really be remembered at. Without a
    /// known address and port, "This address and port" would save a rule for
    /// the address on every port (#223), so it is not offered. A host name
    /// adds its domain levels down to the registrable domain; without the
    /// bundled suffix list there are none, never a guess.
    private var availableScopes: [AppState.RememberScope] {
        guard let suffixes = PublicSuffixList.bundled else { return alert.connection.availableRememberScopes }
        return alert.connection.rememberScopes(suffixes: suffixes)
    }

    /// The picker's words for a scope. "This host" names the host when the
    /// connection has a name, so the levels under it read as one list:
    /// api.cdn.example.com, cdn.example.com and subdomains, example.com and
    /// subdomains.
    private func title(for scope: AppState.RememberScope) -> String {
        if scope == .thisHost, let host = alert.connection.rememberedHostDestination.host {
            return host
        }
        return scope.title
    }

    /// The choice as this alert can have it: "This address and port" is not
    /// offered for a connection without a port, and reads as "This host"
    /// there, in the picker, the summary and the answer alike.
    private var effectiveScope: AppState.RememberScope {
        availableScopes.contains(scope) ? scope : .thisHost
    }

    /// Connections like this one that got through while the question waited.
    /// Whatever the answer is, those are already allowed, so the dialog says
    /// so instead of leaving them to be found in the log (#245).
    private var repeatsSummary: String? {
        let repeats = alert.repeatsAllowed
        guard repeats > 0 else { return nil }
        return String(localized: "\(repeats) more connections like this one were allowed while this question waited.")
    }

    /// What the answer will actually create, in the same words the Rules table
    /// uses, so the two can be recognised as the same thing.
    private var ruleSummary: String {
        let name = isWebContent ? WebContentProcess.inlineName : processName
        let host = alert.connection.remoteHost.isEmpty
            ? alert.connection.remoteIP
            : alert.connection.remoteHost
        let howLong: String
        switch duration {
        case .forever: howLong = String(localized: "until you remove it", comment: "How long a remembered rule lasts, ends the rule summary sentence")
        case .oneDay: howLong = String(localized: "for 24 hours", comment: "How long a remembered rule lasts, ends the rule summary sentence")
        case .oneHour: howLong = String(localized: "for 1 hour", comment: "How long a remembered rule lasts, ends the rule summary sentence")
        }
        // One sentence per scope, because the destination's grammar changes
        // with it in other languages; only the duration is a fragment.
        switch effectiveScope {
        case .anywhere:
            return String(localized: "Creates a rule for \(name) reaching any destination, \(howLong).")
        case .thisHost:
            if host.isEmpty {
                return String(localized: "Creates a rule for \(name) reaching this destination, \(howLong).")
            }
            return String(localized: "Creates a rule for \(name) reaching \(host), \(howLong).")
        case .domain(let level):
            return String(localized: "Creates a rule for \(name) reaching \(level) and its subdomains, \(howLong).")
        case .thisAddressAndPort:
            let address = alert.connection.remoteIP.isEmpty ? host : alert.connection.remoteIP
            let port = alert.connection.remotePort
            return String(localized: "Creates a rule for \(name) reaching \(address) on port \(String(port)), \(howLong).")
        }
    }

    private var stopAskingHint: String? {
        guard remember, effectiveScope != .anywhere, state.asksOften(about: alert.connection) else { return nil }
        let name = isWebContent ? WebContentProcess.inlineName : processName
        return String(localized: "To stop questions about \(name), choose “\(AppState.RememberScope.anywhere.title)” above, then Allow.")
    }

    /// Shaped like a macOS permission dialog, because that is exactly what it
    /// is: the app's own icon, one sentence saying who wants what, the details
    /// under it, and the two answers at the bottom right with the safe one
    /// reachable by Escape.
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // An earlier answer that could not be remembered is said here,
            // where it was given, even while the next question is waiting
            // (#246). Compact, and without keyboard shortcuts, so Return and
            // Escape still answer the question below it.
            if let unsaved = state.unsavedRememberedAnswers.current {
                UnsavedRememberedAnswerNotice(answer: unsaved, compact: true)
            }
            HStack(alignment: .center, spacing: 14) {
                // 128pt, a full app icon. This panel interrupts you to ask one
                // question, and the single most important word in it is which
                // app is asking, so the icon carries it at full size instead of
                // sitting next to the text as a thumbnail.
                appIcon
                    .frame(width: 128, height: 128)
                    // The app's name is the next thing read; the picture adds
                    // nothing spoken but a symbol name.
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(processName)
                        .font(.title.weight(.semibold))
                        .lineLimit(2)
                        .minimumScaleFactor(0.7)
                    Text("wants to connect to")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }

            // Zero spacing: the port is part of the address, not a second
            // field, so it must not float away from the colon.
            HStack(spacing: 0) {
                Text(destination)
                    .font(.body.weight(.medium))
                    .textSelection(.enabled)
                if alert.connection.remotePort > 0 {
                    Text(verbatim: ":\(alert.connection.remotePort)")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))

            if isWebContent {
                Text(alert.connection.webContentAppName.map(WebContentProcess.explanation(forApp:))
                     ?? WebContentProcess.explanation)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let context = state.firstContactContext(for: alert.connection) {
                Text(context)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            // Nothing to report is reported as nothing, not as two zeroes.
            if let todaySummary {
                Text(todaySummary)
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
            }
            if let repeatsSummary {
                Label(repeatsSummary, systemImage: "arrow.triangle.2.circlepath")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let queueSummary {
                Label(queueSummary, systemImage: "clock.badge.exclamationmark")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // `.columns` aligns the labels in one column and the controls in
            // another, which is what a Mac dialog does and what three
            // hand-stacked rows never quite manage.
            Form {
                Toggle("Remember this decision", isOn: choice(\.remember))
                Picker("Applies to", selection: Binding(get: { effectiveScope }, set: { pick(\.scope, $0) })) {
                    ForEach(availableScopes) { s in Text(title(for: s)).tag(s) }
                }.disabled(!remember)
                Picker("Expires", selection: choice(\.duration)) {
                    ForEach(AppState.RememberDuration.allCases) { d in Text(d.title).tag(d) }
                }.disabled(!remember)
                // The rule in one sentence, so the answer can be checked before
                // it is given rather than found later in the Rules table.
                if remember {
                    // Capped so it wraps. A columns Form sizes to its widest
                    // row's one-line width, which pushed the card past its
                    // 440pt frame and shifted everything 16pt to the left.
                    Text(ruleSummary)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: 300, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // An app that reaches many places, such as a browser, asks
                // about each one. The way out is in the picker above, where
                // nobody looks while answering (#880).
                if let stopAskingHint {
                    Text(stopAskingHint)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: 300, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .formStyle(.columns)

            HStack(spacing: 12) {
                Spacer(minLength: 0)
                // Standard buttons. The red and green pills this used to have
                // were the only two of their kind on the system: macOS says
                // "which one is the default" with the accent fill, and says
                // everything else with the words on the button.
                Button("Deny") { state.resolveAlert(alert, allow: false, remember: remember, scope: effectiveScope, duration: duration) }
                    .keyboardShortcut(.cancelAction)
                Button("Allow") { state.resolveAlert(alert, allow: true, remember: remember, scope: effectiveScope, duration: duration) }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
            .disabled(!answerable)
        }
        .padding(20)
        .frame(width: 440)
        .onChange(of: alert.id) { _ in holdAnswersBriefly() }
        // On appear and on every new question, with that question's words:
        // an onChange action here still saw the previous alert, so the next
        // question was announced with the last one's host.
        .task(id: alert.id) { announce() }
    }

    /// Says the question out loud when it appears or is replaced by the next
    /// one. The panel takes focus, but macOS may keep another app in front,
    /// and then VoiceOver would not notice a new window at all.
    private func announce() {
        let text = String(localized: "\(processName) wants to connect to \(destination)")
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested,
                             userInfo: [.announcement: text,
                                        .priority: NSAccessibilityPriorityLevel.high.rawValue])
    }

    /// Only the latest change turns the buttons back on.
    private func holdAnswersBriefly() {
        let token = UUID()
        answerableToken = token
        answerable = false
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(750))
            if answerableToken == token { answerable = true }
        }
    }

    /// Apple's shared web process loads pages for many apps, so the alert
    /// names the app the page is for (#881), or, when that is not known, what
    /// the process does and why no app is named (#159).
    /// Only with a path, as in the Rules table: the rule an answer saves
    /// is for that path, and is shown there under the same name.
    private var isWebContent: Bool {
        WebContentProcess.matchesRule(processName: alert.connection.processName, path: alert.connection.processPath)
    }

    private var processName: String {
        if isWebContent { return alert.connection.webContentAppName ?? WebContentProcess.title }
        return alert.connection.processName.isEmpty ? String(localized: "Unknown", comment: "Shown in place of an app whose name is not known") : alert.connection.processName
    }

    private var destination: String {
        alert.connection.remoteHost.isEmpty ? alert.connection.remoteIP : alert.connection.remoteHost
    }

    /// The asking app's real icon, the way every macOS permission dialog
    /// identifies who is asking. The shield only appears when the app cannot be
    /// located on this Mac, which is itself worth seeing.
    @ViewBuilder private var appIcon: some View {
        if isWebContent, let app = alert.connection.webContentApp {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app))
                .resizable()
                .aspectRatio(contentMode: .fit)
        } else if isWebContent {
            Image(systemName: "safari")
                .resizable()
                .aspectRatio(contentMode: .fit)
                .foregroundStyle(.secondary)
        } else if let icon = AppIcon.resolve(bundleId: alert.connection.processBundleId,
                                      path: alert.connection.processPath,
                                      name: alert.connection.processName) {
            Image(nsImage: icon)
                .resizable()
                .aspectRatio(contentMode: .fit)
        } else {
            Image(systemName: "shield.lefthalf.filled")
                .resizable()
                .aspectRatio(contentMode: .fit)
                .foregroundStyle(Color.accentColor)
        }
    }
}

/// A remembered answer whose rule the helper did not save (#246): what was
/// answered, that it held for this connection only, the helper's reason, and
/// the two ways out. Shown on its own in the alert window, or as a strip on top
/// of the next question.
struct UnsavedRememberedAnswerNotice: View {
    @EnvironmentObject var state: AppState
    let answer: UnsavedRememberedAnswer
    let compact: Bool

    private var app: String {
        // Named as the rule that was not saved, which covers every app (#159).
        if answer.rule.isWebContent {
            return WebContentProcess.title
        }
        return answer.processName.isEmpty
            ? String(localized: "Unknown", comment: "Shown in place of an app whose name is not known")
            : answer.processName
    }

    private var destination: String {
        answer.destination.isEmpty ? String(localized: "this destination") : answer.destination
    }

    /// Whole sentences per answer, so a translation never glues a verb in.
    private var summary: String {
        answer.allow
            ? String(localized: "\(app) was allowed to reach \(destination) this time, but remembering the answer failed, so the next connection like it may be asked about again.")
            : String(localized: "\(app) was blocked from reaching \(destination) this time, but remembering the answer failed, so the next connection like it may be asked about again.")
    }

    private var others: String? {
        let more = state.unsavedRememberedAnswers.items.count - 1
        guard more > 0 else { return nil }
        return String(localized: "\(more) more answers were not remembered either.")
    }

    var body: some View {
        if compact { strip } else { card }
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(.yellow)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Your answer was not remembered")
                        .font(.title3.weight(.semibold))
                    Text(summary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(answer.reason)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    if let others {
                        Text(others)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 0)
            }
            HStack(spacing: 12) {
                Spacer(minLength: 0)
                Button("Dismiss") { state.dismissUnsavedRememberedAnswer(id: answer.id) }
                    .keyboardShortcut(.cancelAction)
                    .disabled(state.unsavedRememberedAnswers.isRetrying(answer.id))
                Button("Try Again") { state.retryUnsavedRememberedAnswer(id: answer.id) }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(state.unsavedRememberedAnswers.isRetrying(answer.id))
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private var strip: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Your last answer was not remembered")
                        .font(.callout.weight(.semibold))
                    Text(summary)
                        .font(.footnote)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(answer.reason)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.yellow)
            }
            HStack(spacing: 8) {
                Spacer(minLength: 0)
                Button("Dismiss") { state.dismissUnsavedRememberedAnswer(id: answer.id) }
                    .disabled(state.unsavedRememberedAnswers.isRetrying(answer.id))
                Button("Try Again") { state.retryUnsavedRememberedAnswer(id: answer.id) }
                    .disabled(state.unsavedRememberedAnswers.isRetrying(answer.id))
            }
            .controlSize(.small)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
    }
}

struct AlertOverlayContainer: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        ZStack {
            if let alert = state.pendingAlerts.first {
                Color.black.opacity(0.35).ignoresSafeArea()
                ConnectionAlertView(alert: alert).environmentObject(state)
            }
        }
    }
}

/// Content for the standalone floating alert panel (no dimming backdrop).
/// Shows the first pending alert; updates to the next one as each is resolved.
/// Carries the size the alert card actually wants out to the window that hosts
/// it. Nothing else can supply it: see `WindowManager.resizeAlertWindow`.
struct AlertContentSizeKey: PreferenceKey {
    static var defaultValue: CGSize = .zero
    static func reduce(value: inout CGSize, nextValue: () -> CGSize) {
        let next = nextValue()
        if next.height > 0 { value = next }
    }
}

struct AlertWindowContent: View {
    @EnvironmentObject var state: AppState
    var onContentSize: (CGSize) -> Void = { _ in }

    var body: some View {
        Group {
            if let alert = state.pendingAlerts.first {
                ConnectionAlertView(alert: alert).environmentObject(state)
            } else if let unsaved = state.unsavedRememberedAnswers.current {
                // The question has closed but its rule was not saved: the
                // window stays to say so instead of closing like a success.
                UnsavedRememberedAnswerNotice(answer: unsaved, compact: false)
                    .environmentObject(state)
            } else {
                Color.clear.frame(width: 440, height: 1)
            }
        }
        // Measured at its natural height rather than at whatever height the
        // window happens to have, so the number reported back is the one the
        // card wants and not the one it was given.
        .fixedSize(horizontal: false, vertical: true)
        .background(
            GeometryReader { proxy in
                Color.clear.preference(key: AlertContentSizeKey.self, value: proxy.size)
            }
        )
        .onPreferenceChange(AlertContentSizeKey.self) { onContentSize($0) }
        .frame(maxHeight: .infinity, alignment: .top)
        // The panel has a title bar for window behaviour only: it is
        // transparent, has no title and no buttons. Without this, SwiftUI still
        // inset the content by its height, so the gap above the icon was the
        // padding plus a title bar while the gap on the left was the padding
        // alone, and the panel was that much taller than it needed to be.
        .ignoresSafeArea()
    }
}

extension AlertRememberScope: Identifiable {
    public var id: String {
        switch self {
        case .anywhere: return "anywhere"
        case .thisHost: return "thisHost"
        case .domain(let level): return "domain:" + level
        case .thisAddressAndPort: return "thisAddressAndPort"
        }
    }
    var title: String {
        switch self {
        case .anywhere: return String(localized: "Any destination, without asking")
        case .thisHost: return String(localized: "This host")
        case .domain(let level): return String(localized: "\(level) and subdomains", comment: "An alert scope: a domain such as example.com and every name under it")
        case .thisAddressAndPort: return String(localized: "This address and port")
        }
    }
}
