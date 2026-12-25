import SwiftUI

/// The busiest apps in the menu bar panel, each with Allow and Deny, and its
/// busiest destinations one click deeper (#867).
///
/// Decisions go through the same `MonitorTreeController` and the same controls
/// as the Network Monitor, so a rule made here is the rule that row shows there.
struct MenubarActivityList: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var presence: MenubarPanelPresence
    let openMonitor: () -> Void
    @StateObject private var tree = MonitorTreeController()
    @State private var apps: [AppRow] = []
    @State private var expandedAppID: String?
    @State private var opened: MenubarActivityPicks.Opened?
    @State private var pendingClear: PendingClear?

    private struct AppRow: Identifiable {
        var stats: AppState.ProcessStats
        /// Settled when the app is first listed, so its Allow and Deny keep
        /// deciding the same thing while the panel is open.
        let monitorRow: MenubarActivityPicks.MonitorRow?
        /// The Monitor's row for the same app: what a rule made here names.
        var node: MonitorAppNode?
        var id: String { stats.id }
    }

    private struct PendingClear {
        let subject: String
        let target: MonitorRuleTarget
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if apps.isEmpty {
                Text("No traffic recorded yet.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 4)
            }
            ForEach(apps) { app in
                appRow(app)
                if expandedAppID == app.id, let node = app.node, let opened {
                    ForEach(opened.destinations) { destinationRow($0, in: node) }
                    if opened.hiddenCount > 0 {
                        MenubarRow(action: openMonitor) {
                            Text("\(opened.hiddenCount) more destinations.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.leading, 40)
                        }
                    }
                }
            }
            if let message = tree.errorMessage {
                MenubarFailureLine(message: message) { tree.errorMessage = nil }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 4)
            }
        }
        // Every opening starts over with the apps that are busiest then.
        .onReceive(presence.$isShown.removeDuplicates()) { if $0 { open() } }
        .onReceive(state.$connections) { if presence.isShown { tree.ingest(connections: $0) } }
        .onReceive(state.$topProcesses) { if presence.isShown { refreshApps(from: $0, nodes: tree.snapshot.apps) } }
        .onReceive(tree.$snapshot) { if presence.isShown { refreshApps(from: state.topProcesses, nodes: $0.apps) } }
        .onReceive(state.$rules) { tree.updateDecisions(rules: $0, profile: state.activeProfile) }
        .onReceive(state.$activeProfile) { tree.updateDecisions(rules: state.rules, profile: $0) }
        .confirmationDialog("Remove the rule for \(pendingClear?.subject ?? String(localized: "this row", comment: "Object of \"Remove the rule for …?\""))?",
                            isPresented: Binding(get: { pendingClear != nil },
                                                 set: { if !$0 { pendingClear = nil } }),
                            titleVisibility: .visible) {
            Button("Remove Rule", role: .destructive) {
                if let target = pendingClear?.target {
                    tree.errorMessage = nil
                    tree.clearDecision(for: target, state: state)
                }
                pendingClear = nil
            }
            Button("Cancel", role: .cancel) { pendingClear = nil }
        } message: {
            Text("The rule is deleted from FreeFirewall. This row goes back to no decision, and the next connection follows the current mode.")
        }
    }

    // MARK: Rows

    private func appRow(_ app: AppRow) -> some View {
        let target = app.node.flatMap { MonitorRuleTarget.app($0) }
        let subject = String(localized: "every connection from \(app.node?.ruleSubject ?? app.stats.name)", comment: "What a rule decision covers, completes \"Allow …\", \"Deny …\" and \"Remove the rule for …\"")
        return MenubarActivityRow(
            title: app.node?.displayName ?? app.stats.name,
            subtitle: app.monitorRow?.isSharedWebContent == true ? String(localized: "Shared web content") : nil,
            help: help(for: app),
            traffic: app.stats.total,
            disclosure: app.node == nil ? nil : MenubarActivityRow.Disclosure(
                isExpanded: expandedAppID == app.id,
                toggle: { toggle(app) }),
            decision: tree.decision(for: target),
            pending: tree.isPending(target),
            addressable: target?.isAddressable ?? false,
            subject: subject,
            onOpen: openMonitor,
            onDecide: { decide($0, target: target, app: app.node) },
            onClear: { pendingClear = target.map { PendingClear(subject: subject, target: $0) } }
        ) {
            if let node = app.node, node.isWebContent && node.iconPath == nil {
                Image(systemName: "safari")
                    .foregroundStyle(.secondary)
                    .frame(width: 18, height: 18)
            } else if let icon = app.node.flatMap({ MonitorAppIconCache.icon(for: $0) }) ?? app.stats.icon {
                Image(nsImage: icon).resizable().frame(width: 18, height: 18)
            } else {
                Image(systemName: "app.dashed")
                    .foregroundStyle(.secondary)
                    .frame(width: 18, height: 18)
            }
        }
    }

    private func help(for app: AppRow) -> String? {
        guard let node = app.node, let title = node.displayName else { return nil }
        guard node.isWebContent else { return String(localized: "Connections made by \(node.name)") }
        return node.iconPath == nil ? WebContentProcess.explanation : WebContentProcess.explanation(forApp: title)
    }

    private func destinationRow(_ destination: MonitorDestinationNode, in app: MonitorAppNode) -> some View {
        let target = MonitorRuleTarget.destination(destination, in: app)
        return MenubarActivityRow(
            title: destination.label,
            subtitle: destination.labelIsSeenName ? destination.remoteIP : nil,
            help: destination.decisionSubject,
            traffic: destination.traffic.total,
            isDestination: true,
            decision: tree.decision(for: target),
            pending: tree.isPending(target),
            addressable: target?.isAddressable ?? false,
            subject: app.ruleSubject(for: destination),
            onOpen: openMonitor,
            onDecide: { decide($0, target: target, app: app) },
            onClear: { pendingClear = target.map { PendingClear(subject: String(localized: "\(app.ruleSubject) to \(destination.decisionSubject)", comment: "App and destination a rule decision covers, completes \"Remove the rule for …\""), target: $0) } }
        ) {
            Image(systemName: destination.remoteHost == nil ? "number" : "globe")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 18)
        }
    }

    private func decide(_ action: RuleAction, target: MonitorRuleTarget?, app: MonitorAppNode?) {
        guard let target, let app else { return }
        tree.errorMessage = nil
        tree.apply(action, to: target, processName: app.name, teamID: app.teamID, state: state)
    }

    // MARK: What is shown

    private func open() {
        apps = []
        expandedAppID = DemoMode.expandedMenubarApp
        opened = nil
        pendingClear = nil
        tree.errorMessage = nil
        tree.ingest(connections: state.connections)
        refreshApps(from: state.topProcesses, nodes: tree.snapshot.apps)
    }

    /// Updates numbers in place. A row whose app went quiet keeps its last
    /// ones, so nothing below it moves up while the panel is open.
    private func refreshApps(from stats: [AppState.ProcessStats], nodes: [MonitorAppNode]) {
        let held = Dictionary(apps.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        apps = MenubarActivityPicks.filling(apps.map(\.id), from: stats.map(\.id)).compactMap { id in
            guard let current = stats.first(where: { $0.id == id }) ?? held[id]?.stats else { return nil }
            let monitorRow = held[id]?.monitorRow ?? current.monitorRow
            let node = nodes.first { $0.id == monitorRow?.id } ?? held[id]?.node
            return AppRow(stats: current, monitorRow: monitorRow, node: node)
        }
        refreshDestinations()
    }

    private func toggle(_ app: AppRow) {
        expandedAppID = expandedAppID == app.id ? nil : app.id
        opened = nil
        refreshDestinations()
    }

    private func refreshDestinations() {
        guard let node = apps.first(where: { $0.id == expandedAppID })?.node else { return }
        if opened == nil { opened = MenubarActivityPicks.Opened(node) } else { opened?.refresh(from: node) }
    }
}

/// One app or destination. The name opens the Network Monitor, as it always
/// did; only the two labelled controls decide anything.
private struct MenubarActivityRow<Icon: View>: View {
    struct Disclosure {
        let isExpanded: Bool
        let toggle: () -> Void
    }

    let title: String
    /// What a rule made here covers when the title alone says less: the
    /// address behind a seen name (#168), or every app's web content (#881).
    var subtitle: String?
    /// What the row stands for when its title is not the whole answer.
    var help: String?
    let traffic: Int64
    var isDestination = false
    var disclosure: Disclosure?
    let decision: Rule?
    let pending: Bool
    let addressable: Bool
    let subject: String
    let onOpen: () -> Void
    let onDecide: (RuleAction) -> Void
    let onClear: () -> Void
    @ViewBuilder let icon: () -> Icon
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 4) {
            disclosureButton
                .frame(width: isDestination ? 18 : 14)
            Button(action: onOpen) {
                HStack(spacing: 8) {
                    icon()
                    VStack(alignment: .leading, spacing: 0) {
                        Text(title)
                            .font(isDestination ? .callout : .body)
                            .truncationMode(isDestination ? .middle : .tail)
                        if let subtitle {
                            Text(subtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .truncationMode(.middle)
                        }
                    }
                    .lineLimit(1)
                    Spacer(minLength: 4)
                    // A decided row says so in the place of its traffic; both
                    // do not fit beside a name.
                    if decision == nil {
                        Text(PSFormat.bytes(traffic))
                            .font(isDestination ? .caption : .subheadline)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                            .fixedSize()
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(help ?? title)
            MonitorDecisionControls(decision: decision,
                                    pending: pending,
                                    addressable: addressable,
                                    subject: subject,
                                    compactBadge: true,
                                    onDecide: onDecide,
                                    onClear: onClear)
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 3)
        // Lighter than a menu item's highlight: the controls' own colours
        // carry the rule state and have to stay readable on it.
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(hovering ? AnyShapeStyle(.quaternary) : AnyShapeStyle(.clear))
        )
        .padding(.horizontal, 6)
        .onHover { hovering = $0 }
    }

    @ViewBuilder
    private var disclosureButton: some View {
        if let disclosure {
            Button(action: disclosure.toggle) {
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .rotationEffect(.degrees(disclosure.isExpanded ? 90 : 0))
                    .frame(width: 14, height: 20)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(disclosure.isExpanded ? "Hide Destinations" : "Show Destinations")
            .accessibilityLabel(disclosure.isExpanded ? "Hide Destinations" : "Show Destinations")
        } else {
            Color.clear.frame(height: 1)
        }
    }
}
