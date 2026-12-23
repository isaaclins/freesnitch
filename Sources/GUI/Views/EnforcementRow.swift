import SwiftUI

/// What the enforcement switch says about itself, decided in one place so the
/// switch on Profiles and the notice on Rules cannot disagree (#874).
@MainActor
struct EnforcementCaption {
    let text: String
    /// True when something is wrong or waiting, not merely on or off.
    var needsAttention = false

    init(_ state: AppState, blocklistsInUse: Bool) {
        if let failure = state.enforcementFailure {
            self.init(text: failure, needsAttention: true)
        } else if state.enforcementChangePending {
            self.init(text: state.enforcementEnabled
                      ? String(localized: "Turning enforcement on…")
                      : String(localized: "Turning enforcement off…"))
        } else if !state.helperConnected {
            self.init(text: String(localized: "Approve the FreeFirewall helper to change this."))
        } else if state.enforcementOnlyLeftover {
            self.init(text: EnforcementControl.leftoverWarning, needsAttention: true)
        } else if EnforcementControl.showsDNSProxyLost(state) {
            self.init(text: DNSProxyLostMessage.caption(state.dnsProxyLostListeners), needsAttention: true)
        } else if state.enforcementEnabled, state.pfAnchorWaitsForRestart {
            self.init(text: EnforcementControl.restartCaption, needsAttention: true)
        } else if state.enforcementEnabled {
            self.init(text: String(localized: "On: rules and blocklists are in force."))
        } else if blocklistsInUse {
            self.init(text: String(localized: "Enforcement is off, so enabled blocklists are currently blocking nothing."))
        } else {
            self.init(text: String(localized: "Off: FreeFirewall is only watching."))
        }
    }

    private init(text: String, needsAttention: Bool = false) {
        self.text = text
        self.needsAttention = needsAttention
    }
}

/// The enforcement switch at the top of Profiles, above the blocklists it
/// turns on (#874). It covers every profile, so it sits over the whole page
/// and not inside one of them.
///
/// It shows what the helper reports, not what was last asked for: the switch
/// waits while a change is in flight, and a refusal puts it back and says why
/// right here. Writes go through `AppState`, the same path Settings uses.
struct EnforcementRow: View {
    @EnvironmentObject var state: AppState
    /// Whether the active profile uses any blocklist, so "off" can say that
    /// they are blocking nothing.
    let blocklistsInUse: Bool
    @State private var showingHelp = false

    static let blocklistExplanation = String(localized: "Blocklists filter DNS names only. They do not stop connections made to hardcoded IP addresses or names resolved by an app's own encrypted DNS, such as Chrome and Firefox DoH.")

    var body: some View {
        let caption = EnforcementCaption(state, blocklistsInUse: blocklistsInUse)
        HStack(spacing: 10) {
            Image(systemName: state.enforcementEnabled ? "shield.lefthalf.filled" : "shield.slash")
                .font(.title3)
                .foregroundStyle(tint(caption))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    Text(EnforcementControl.title).font(.body.weight(.semibold))
                    helpButton
                }
                Text(caption.text)
                    .font(.caption)
                    .foregroundStyle(caption.needsAttention ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Toggle(EnforcementControl.title, isOn: Binding(
                get: { state.enforcementEnabled },
                set: { newValue in
                    guard !state.enforcementChangePending else { return }
                    state.enforcementEnabled = newValue
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(state.enforcementChangePending || !state.helperConnected)
            .help(EnforcementControl.help)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func tint(_ caption: EnforcementCaption) -> Color {
        if state.enforcementChangePending { return .secondary }
        return state.enforcementEnabled && !caption.needsAttention ? .accentColor : .orange
    }

    private var helpButton: some View {
        Button { showingHelp.toggle() } label: {
            Image(systemName: "info.circle").imageScale(.small)
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.secondary)
        .help("About blocklists")
        .accessibilityLabel("About blocklists")
        // The width has to be set before fixedSize, or the text is measured
        // unwrapped and the popover clips its last lines.
        .popover(isPresented: $showingHelp, arrowEdge: .bottom) {
            Text(Self.blocklistExplanation)
                .font(.callout)
                .frame(width: 250, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .padding(14)
        }
    }
}

/// Rules depend on enforcement, so the Rules page still says when it is off or
/// in trouble. While everything is in force it says nothing (#874).
struct EnforcementNotice: View {
    @EnvironmentObject var state: AppState
    /// Opens the page that holds the switch.
    let openSwitch: () -> Void

    var body: some View {
        if let failure = problem {
            card(title: String(localized: "Enforcement needs attention"), detail: failure,
                 action: String(localized: "Open Profiles"), run: openSwitch)
        } else if state.helperConnected, !state.enforcementEnabled, !state.enforcementChangePending {
            card(title: String(localized: "Enforcement is off"),
                 detail: String(localized: "Blocklists do nothing while it is off, and rules only apply to new connections."),
                 action: String(localized: "Turn On")) { state.enforcementEnabled = true }
        }
    }

    /// A pending restart is not repeated here: it only holds back the IP
    /// blocklists, while the rules on this page already apply.
    private var problem: String? {
        if let failure = state.enforcementFailure { return failure }
        guard state.helperConnected, !state.enforcementChangePending else { return nil }
        if state.enforcementOnlyLeftover { return EnforcementControl.leftoverWarning }
        if EnforcementControl.showsDNSProxyLost(state) {
            return DNSProxyLostMessage.caption(state.dnsProxyLostListeners)
        }
        return nil
    }

    private func card(title: String, detail: String, action: String, run: @escaping () -> Void) -> some View {
        NoticeCard(title: title, detail: detail, icon: "shield.slash", tint: .orange,
                   actionTitle: action, action: run)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
    }
}
