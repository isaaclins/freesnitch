import SwiftUI
import AppKit
import UniformTypeIdentifiers

/// Insights, per issue #23.
///
/// App-first (D6), names only from DNS answers this Mac saw (D5), unresolved
/// addresses as their own section and worded as a signal rather than a verdict
/// (D10), and rules that are proposals a human accepts one at a time (D2, D7).
/// Recording runs in every mode (D3), so this screen has to say plainly when
/// nothing is being blocked (D9).
struct InsightsView: View {
    @EnvironmentObject var state: AppState
    @StateObject private var model = InsightsViewModel()
    /// Only exists so the destination list has a selection for its context
    /// menu to key off. Nothing else reads it.
    @State private var selectedDestinationID: InsightsDestinationSummary.ID?
    /// The selected row in the apps-behind-a-destination list, for its footer
    /// and context menu (#435).
    @State private var selectedReachingAppID: InsightsAppSummary.ID?
    @State private var showingSourceNote = false
    /// The Rules page's own Add Rule sheet, started from a recorded
    /// destination (#446).
    @State private var ruleEditorRequest: RuleEditorRequest?
    @ObservedObject private var profileClient = ProfileClient.shared
    /// Insights was the only page without the recovery banner every other page
    /// carries, so a missing helper showed up here as a red string per query
    /// with nothing to press (#136).
    @ObservedObject var systemExtension: SystemExtensionManager

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            HelperBanner(systemExtension: systemExtension)
            notices
            content
                // An app picked under one address must not stay picked under
                // the next one, in the No Name pane or the Apps-tab sheet.
                .onChange(of: model.reachingKey) { _ in selectedReachingAppID = nil }
        }
        .onAppear { model.attach(state) }
        // The model attaches once, so a helper that comes back would leave the
        // switch on whatever it showed before the drop (#285).
        .onChange(of: state.helperConnected) { connected in
            if connected { model.refreshRecordingSetting() }
        }
        .sheet(item: $ruleEditorRequest) { request in
            RuleEditorView(initialApp: request.app,
                           existingRule: nil,
                           draft: request.draft,
                           profiles: profileClient.profiles,
                           activeProfileName: profileClient.activeProfileName,
                           onSave: { rule in model.add(rule) },
                           onEdit: { _ in })
        }
        .fileExporter(isPresented: $model.showingExporter,
                      document: model.exportFile,
                      contentType: model.exportFile?.contentType ?? .json,
                      defaultFilename: model.exportFile?.defaultFilename ?? "freefirewall-domains") { result in
            model.finishExport(result)
        }
        .alert("Delete all Insights history?", isPresented: $model.confirmingPurge) {
            Button("Cancel", role: .cancel) {}
            Button("Delete History", role: .destructive) { model.purge() }
        } message: {
            Text("This removes every recorded connection, every name lookup, every DNS answer and every daily rollup, including the database write-ahead log. It cannot be undone.")
        }
    }

    // MARK: Toolbar

    /// One bar, the way Activity Monitor does it: the section switcher on the
    /// left, the controls that scope what it shows on the right. It used to be
    /// a title block repeating the window title, over a second strip holding a
    /// full-width segmented control.
    private var toolbar: some View {
        HStack(spacing: 10) {
            FittedSegmentedControl(items: InsightsSection.allCases.map { .init(value: $0, label: segmentLabel($0)) },
                                   selection: $model.section,
                                   accessibilityLabel: String(localized: "Section"))
                .onChange(of: model.section) { _ in model.reload() }

            Spacer(minLength: 0)

            // Every app is one more helper query, so a long range can take a
            // moment: say it is working. Its room is always kept, so the bar
            // does not move mid-export (#443), and the menu stays usable.
            ZStack {
                if model.isExporting {
                    ProgressView()
                        .controlSize(.small)
                        .help("Collecting the domains for the export")
                }
            }
            .frame(width: 16, height: 16)

            Picker("Range", selection: $model.range) {
                ForEach(InsightsRange.allCases) { range in
                    Text(range.label).tag(range)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .fixedSize()
            .onChange(of: model.range) { _ in model.reload() }

            moreMenu
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(.bar)
    }

    /// Everything that is not about what the page shows right now: the
    /// recording switch, the export, the notes and Delete History. Side by
    /// side in the bar they were five controls competing with the four
    /// sections (#874). Recording being off is said on the page itself.
    private var moreMenu: some View {
        Menu {
            // A switch is named for what it does, not for the state it is in
            // (#136). Unknown is not on: when the helper can't read the
            // setting the switch waits for a read that works (#267).
            Toggle("Record history", isOn: Binding(get: { model.recordingEnabled ?? false },
                                                   set: { model.setRecording($0) }))
                .disabled(model.recordingEnabled == nil || model.recordingChangePending)
            Divider()
            // The domains each app reached in this range, for an inventory or a
            // DNS filter elsewhere (#195). Every app, not just the loaded page.
            Button("Export Domains as CSV\u{2026}") { model.export(.csv) }
                .disabled(model.isExporting)
            Button("Export Domains as JSON\u{2026}") { model.export(.json) }
                .disabled(model.isExporting)
            Divider()
            Button("Reload") { model.reload() }
            Button("About this data") { showingSourceNote = true }
            Divider()
            Button("Delete History…", role: .destructive) { model.confirmingPurge = true }
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .menuIndicator(.hidden)
        .fixedSize()
        .help("Recording, export and history")
        .accessibilityLabel("Recording, export and history")
        .popover(isPresented: $showingSourceNote, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                Text(model.sourceNote)
                Text(model.namingNote)
            }
            .font(.callout)
            .frame(width: 320, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
            .padding(14)
        }
    }

    /// D9's non-negotiable sentence, plus anything else this screen has to
    /// admit before you read a number off it. All three used to be coloured
    /// bands stacked across the top; they are notice cards now, and they only
    /// take space when there is something to say.
    @ViewBuilder private var notices: some View {
        let hasNotice = notBlockingMessage != nil || model.errorMessage != nil || model.ruleAddedMessage != nil
            || model.exportMessage != nil || model.recordingEnabled == false || showsRecordingUnreadable
        if hasNotice {
            VStack(spacing: 8) {
                if let message = notBlockingMessage {
                    NoticeCard(title: message, icon: "exclamationmark.shield", tint: .orange)
                }
                // The switch lives in a menu, so the page says when no new
                // history is coming in (#874).
                if model.recordingEnabled == false {
                    NoticeCard(title: String(localized: "History is not being recorded"),
                               icon: "record.circle", tint: .orange,
                               actionTitle: String(localized: "Record History"),
                               actionEnabled: !model.recordingChangePending) { model.setRecording(true) }
                } else if showsRecordingUnreadable {
                    NoticeCard(title: String(localized: "FreeFirewall could not read whether history is being recorded."),
                               icon: "record.circle", tint: .orange)
                }
                if let error = model.errorMessage {
                    NoticeCard(title: error, icon: "exclamationmark.triangle", tint: .red)
                }
                if let added = model.ruleAddedMessage {
                    NoticeCard(title: added, icon: "checkmark.circle", tint: .green)
                }
                if let exported = model.exportMessage {
                    // A cut-off list is saved, but it is not the whole picture.
                    NoticeCard(title: exported,
                               icon: model.exportIncomplete ? "exclamationmark.triangle" : "checkmark.circle",
                               tint: model.exportIncomplete ? .orange : .green)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
        }
    }

    /// A helper that is missing or failed to answer has its own banner or error
    /// card, and that explains this too. Said on its own only without one.
    private var showsRecordingUnreadable: Bool {
        model.recordingUnreadable && state.helperConnected && model.errorMessage == nil
    }

    /// The count of changed apps rides on the segment that shows them, the way
    /// Mail puts a count on the mailbox, instead of a banner that announced the
    /// number without offering a way to go and look (#89). It is not a real
    /// badge because `NSSegmentedControl` has no badge, so it is the count in
    /// the label, which costs no extra row and still disappears at zero.
    private func segmentLabel(_ section: InsightsSection) -> String {
        guard section == .findings, model.changedAppCount > 0 else { return section.shortLabel }
        return "\(section.shortLabel) (\(model.changedAppCount))"
    }

    private var notBlockingMessage: String? {
        if !state.enforcementEnabled {
            return String(localized: "Enforcement is off: blocklists do nothing, and rules only apply to new connections. Insights still records.")
        }
        switch state.mode {
        case .silentAllow:
            return String(localized: "FreeFirewall is in Silent Allow: every connection no rule covers is permitted, and your deny and ask rules still apply. Insights still records, and nothing on this screen is in force.")
        case .alert, .silentDeny:
            return nil
        }
    }

    // MARK: Sections

    @ViewBuilder private var content: some View {
        switch model.section {
        case .apps: appsSection
        case .log:
            InsightsLogView(range: model.range, reloadCount: model.reloadCount,
                            onAdd: { model.add($0) }, onNewRule: { newRule(for: $0) })
        case .unresolved: unresolvedSection
        case .proposals: proposalsSection
        case .findings: findingsSection
        }
    }

    // MARK: Apps and their destinations

    private var appsSection: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                sectionTitle(String(localized: "Apps"), subtitle: String(localized: "\(model.apps.count) recorded"))
                if model.apps.isEmpty && !model.isLoading {
                    emptyState(String(localized: "Nothing recorded in this range yet."))
                } else {
                    // A real List: system selection highlight and arrow keys.
                    // Styled as content, not as a sidebar: the only translucent
                    // band in the window is the window's own sidebar.
                    List(selection: appSelection) {
                        ForEach(model.apps) { app in
                            appRow(app)
                                .tag(app.id)
                        }
                    }
                    .listStyle(.inset)
                    // The selection-aware form is the one that works on a
                    // List: a plain per-row .contextMenu inside one of these
                    // never sees the right click, because the NSTableView
                    // under it takes the event first (#78).
                    .contextMenu(forSelectionType: InsightsAppSummary.ID.self) { ids in
                        if let id = ids.first, let app = model.apps.first(where: { $0.id == id }) {
                            appContextMenu(app)
                        }
                    }
                    listFooter(hasMore: model.hasMoreApps,
                               loaded: model.apps.count,
                               title: String(localized: "Load more apps"),
                               action: { model.loadMoreApps() })
                }
            }
            .frame(width: 280)

            Divider()

            VStack(alignment: .leading, spacing: 0) {
                if let app = model.selectedApp {
                    sectionTitle(app.displayName,
                                 subtitle: String(localized: "\(app.destinationCount) destinations, \(app.connectionCount) connections"))
                    if model.destinations.isEmpty && !model.isLoading {
                        emptyState(String(localized: "No destinations recorded for this app in this range."))
                    } else {
                        List(selection: $selectedDestinationID) {
                            ForEach(model.destinations) { destination in
                                destinationRow(destination, app: app)
                                    .tag(destination.id)
                            }
                        }
                        .listStyle(.inset)
                        .contextMenu(forSelectionType: InsightsDestinationSummary.ID.self) { ids in
                            if let id = ids.first,
                               let destination = model.destinations.first(where: { $0.id == id }) {
                                destinationContextMenu(destination, app: app)
                            }
                        }
                        destinationFooter(app: app)
                    }
                } else {
                    emptyState(String(localized: "Select an app to see what it talked to."))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .sheet(item: $model.sharedDestination) { destination in
            sharedDestinationSheet(destination)
        }
    }

    /// "Also contacted by 2 other apps" said how many and never which (#435).
    private func sharedDestinationSheet(_ destination: InsightsDestinationSummary) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionTitle(String(localized: "Apps that reached \(destination.displayName)"),
                         subtitle: String(localized: "\(destination.otherAppCount + 1) apps in this range"),
                         note: String(localized: "Apps that talk to the same server aren't necessarily related."))
            reachingAppsList(proposingFor: nil)
            Divider()
            HStack {
                Spacer()
                Button("Done") { model.sharedDestination = nil }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(width: 520, height: 380)
    }

    /// Selection lives in the view model, because picking an app is also what
    /// loads its destinations.
    private var appSelection: Binding<InsightsAppSummary.ID?> {
        Binding(get: { model.selectedApp?.id },
                set: { id in
                    guard let id, let app = model.apps.first(where: { $0.id == id }) else { return }
                    model.select(app)
                })
    }

    @ViewBuilder
    private func appRow(_ app: InsightsAppSummary) -> some View {
        HStack(spacing: 8) {
            if let icon = AppIcon.resolve(bundleId: app.processBundleId, path: app.processPath, name: app.displayName) {
                Image(nsImage: icon).resizable().frame(width: 20, height: 20)
                    .accessibilityHidden(true)
            } else {
                Image(systemName: "app.dashed").foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(app.displayName).font(.body).lineLimit(1)
                // One short line. Every count is on the tooltip, and the
                // totals head the list on the right (#874).
                HStack(spacing: 6) {
                    Text("\(app.destinationCount) destinations")
                        .foregroundStyle(.secondary)
                    if app.blockedCount > 0 {
                        Text("\(PSFormat.compactCount(app.blockedCount)) blocked")
                            .foregroundStyle(.red)
                            // In a narrow row the other count gives way.
                            .layoutPriority(1)
                            .help("FreeFirewall blocked \(app.blockedCount) connections from this app in this range.")
                    }
                }
                .font(.caption).lineLimit(1)
                .help("\(app.destinationCount) destinations, \(app.connectionCount) connections")
            }
            Spacer()
            Text(PSFormat.bytes(app.bytesIn + app.bytesOut))
                .font(.caption).foregroundStyle(.secondary).monospacedDigit()
        }
    }

    /// One line: what FreeFirewall did, where, how often and how much. The
    /// address, the exact split and the other apps are in the strip under the
    /// list for the selected row, so they are not repeated on every row (#874).
    /// The actions live there too: a button in a `List` row never receives the
    /// click in this app (#102, #106).
    private func destinationRow(_ destination: InsightsDestinationSummary, app: InsightsAppSummary) -> some View {
        HStack(spacing: 8) {
            decisionIcon(destination)
                .frame(width: 16)
            Text(destination.displayName).font(.body)
                .lineLimit(1).truncationMode(.middle)
                .help(destination.displayName)
            Spacer(minLength: 8)
            blockedLabel(destination)
                .font(.caption).monospacedDigit().fixedSize()
            Text("\(PSFormat.compactCount(destination.connectionCount)) connections")
                .font(.caption).foregroundStyle(.secondary).monospacedDigit().fixedSize()
            Text(PSFormat.bytes(destination.bytesIn + destination.bytesOut))
                .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                .frame(minWidth: 64, alignment: .trailing).fixedSize()
        }
        .padding(.vertical, 3)
    }

    /// What FreeFirewall did with the connections in this row (#447). Rows with
    /// no recorded decision (from before decisions were kept) show nothing,
    /// rather than a guess.
    @ViewBuilder
    private func decisionIcon(_ destination: InsightsDestinationSummary) -> some View {
        if let counts = destination.decisions {
            Group {
                switch counts.status(total: destination.connectionCount) {
                case .allowed:
                    Image(systemName: "checkmark").foregroundStyle(.green)
                        .accessibilityLabel("Allowed")
                case .blocked:
                    Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
                        .accessibilityLabel("Blocked")
                case .mixed:
                    Image(systemName: "xmark.octagon").foregroundStyle(.orange)
                        .accessibilityHidden(true)
                case .notBlocked:
                    Image(systemName: "checkmark").foregroundStyle(.green)
                        .accessibilityLabel("Not blocked")
                case .unfiltered:
                    Image(systemName: "minus").foregroundStyle(.secondary)
                        .accessibilityLabel("Not filtered")
                case .unknown:
                    Color.clear.accessibilityHidden(true)
                }
            }
            .help(Self.decisionParts(counts, total: destination.connectionCount).joined(separator: "\n"))
        } else {
            Color.clear.accessibilityHidden(true)
        }
    }

    /// Words only where something was blocked. "Allowed" on nearly every row
    /// hid the few rows that were not.
    @ViewBuilder
    private func blockedLabel(_ destination: InsightsDestinationSummary) -> some View {
        if let counts = destination.decisions {
            switch counts.status(total: destination.connectionCount) {
            case .blocked:
                Text("Blocked").foregroundStyle(.red).accessibilityHidden(true)
            case .mixed(let blocked, let total):
                Text("\(PSFormat.compactCount(blocked)) of \(PSFormat.compactCount(total)) blocked")
                    .foregroundStyle(.orange)
            case .allowed, .notBlocked, .unfiltered, .unknown:
                EmptyView()
            }
        }
    }

    /// The exact split behind the icon, including connections recorded
    /// before decisions were kept.
    static func decisionParts(_ counts: InsightsDecisionCounts, total: Int) -> [String] {
        var parts: [String] = []
        if counts.allowed > 0 { parts.append(String(localized: "\(counts.allowed) connections allowed")) }
        if counts.blocked > 0 { parts.append(String(localized: "\(counts.blocked) connections blocked")) }
        if counts.unfiltered > 0 {
            parts.append(String(localized: "\(counts.unfiltered) connections let through without a filtering decision (name lookups, local traffic, an alert nobody answered, or no rules loaded yet)"))
        }
        let unknown = total - counts.allowed - counts.blocked - counts.unfiltered
        if unknown > 0 {
            parts.append(String(localized: "\(unknown) connections recorded before FreeFirewall kept decisions"))
        }
        return parts
    }

    /// The selected destination in full, with what can be done about it. Says
    /// what it needs when nothing is selected instead of being silently inert
    /// (#106). Always the same height, so selecting a row moves nothing.
    @ViewBuilder
    private func destinationFooter(app: InsightsAppSummary) -> some View {
        if model.hasMoreDestinations && !model.isAtPageLimit(loaded: model.destinations.count) {
            HStack {
                Button("Load more destinations") { model.loadMoreDestinations() }
                    .controlSize(.small)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
        }
        Divider()
        HStack(spacing: 8) {
            if let destination = selectedDestination {
                let details = Self.destinationDetails(destination)
                VStack(alignment: .leading, spacing: 2) {
                    Text(destination.displayName)
                        .font(.callout.weight(.semibold))
                        .lineLimit(1).truncationMode(.middle)
                        .help(destination.displayName)
                    Text(details)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2)
                        .help(details)
                }
                .textSelection(.enabled)
            } else {
                Text("Select a destination to see its address or make a rule for it.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            if let shared = selectedSharedDestination {
                Button("Show Apps\u{2026}") {
                    selectedReachingAppID = nil
                    model.showApps(reaching: shared)
                }
                .fixedSize()
                .help("See every app that reached \(shared.displayName) in this range.")
            }
            Button("New Rule\u{2026}") {
                guard let destination = selectedDestination else { return }
                newRule(app: app, domain: destination.resolvedDomain, ip: destination.remoteIP)
            }
            .fixedSize()
            .disabled(selectedDestination == nil)
            .help(selectedDestination == nil
                  ? "Select a destination first."
                  : "Make a rule for the selected destination, with the app and address already filled in.")
        }
        .controlSize(.small)
        .padding(.horizontal, 12)
        .frame(height: 58)
        .background(.bar)
    }

    private var selectedDestination: InsightsDestinationSummary? {
        model.destinations.first { $0.id == selectedDestinationID }
    }

    private static func destinationDetails(_ destination: InsightsDestinationSummary) -> String {
        var parts: [String] = []
        if !destination.isNameKnown {
            parts.append(String(localized: "No DNS name seen"))
        } else if let ip = destination.remoteIP {
            parts.append(ip)
        }
        if let counts = destination.decisions {
            parts += decisionParts(counts, total: destination.connectionCount)
        }
        if let note = destination.correlationNote { parts.append(note) }
        return parts.joined(separator: " \u{00B7} ")
    }

    /// The selected destination when other apps reached it too.
    private var selectedSharedDestination: InsightsDestinationSummary? {
        guard let destination = selectedDestination, destination.otherAppCount > 0 else { return nil }
        return destination
    }

    /// One shape for "there is more where that came from", under the list
    /// rather than as its last row (#106).
    @ViewBuilder
    private func listFooter(hasMore: Bool, loaded: Int, title: String,
                            action: @escaping () -> Void) -> some View {
        if hasMore && !model.isAtPageLimit(loaded: loaded) {
            HStack {
                Button(title, action: action)
                    .controlSize(.small)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.bar)
        } else if hasMore {
            // Past the page limit the query returns nothing, so the button
            // stayed on screen and did nothing when pressed. A control that
            // cannot act is replaced by the reason it cannot (#136).
            HStack {
                Text("This is as far as one screen goes. Choose a shorter range to see the rest.")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.bar)
        }
    }

    private func incompleteNotice(_ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: "exclamationmark.circle")
            Text(text)
            Spacer(minLength: 0)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.bar)
    }

    /// The same call the button on the row makes, plus the two things a reader
    /// wants to take away from this screen (#78).
    @ViewBuilder
    private func destinationContextMenu(_ destination: InsightsDestinationSummary,
                                        app: InsightsAppSummary) -> some View {
        Button("New Rule\u{2026}") {
            newRule(app: app, domain: destination.resolvedDomain, ip: destination.remoteIP)
        }
        Button("Suggest a Rule\u{2026}") { model.proposeRule(for: destination, app: app) }
        if destination.otherAppCount > 0 {
            Button("Show Apps\u{2026}") {
                selectedReachingAppID = nil
                model.showApps(reaching: destination)
            }
        }
        Divider()
        CopyMenuItem(title: "Copy Destination", value: destination.displayName)
        CopyMenuItem(title: "Copy IP Address", value: destination.remoteIP)
    }

    /// Opens the Rules page's Add Rule sheet filled in from what Insights
    /// recorded. Nothing is added until the person presses Add (#446).
    private func newRule(app: InsightsAppSummary?, domain: String?, ip: String?) {
        openRuleEditor(RuleDraft(processPath: app?.processPath,
                                 processBundleId: app?.processBundleId,
                                 domain: domain,
                                 remoteIP: ip))
    }

    private func openRuleEditor(_ draft: RuleDraft, action: RuleAction? = nil) {
        guard state.helperConnected else {
            model.errorMessage = String(localized: "Approve the FreeFirewall helper before adding rules.")
            return
        }
        model.ruleAddedMessage = nil
        var draft = draft
        draft.action = action
        ruleEditorRequest = RuleEditorRequest(app: nil, rule: nil, draft: draft)
    }

    /// The same sheet for a line of the log, set to the opposite of what
    /// happened to it (#888).
    private func newRule(for entry: InsightsLogEntry) {
        let name = PFHostValidator.kind(for: entry.blockedName) == .ip ? nil : entry.blockedName
        openRuleEditor(RuleDraft(processPath: entry.processPath, processBundleId: entry.processBundleId,
                                 domain: name, remoteIP: entry.remoteIP ?? entry.destination),
                       action: entry.decisions.blocked > 0 ? .allow : .deny)
    }

    @ViewBuilder
    private func appContextMenu(_ app: InsightsAppSummary) -> some View {
        CopyMenuItem(title: "Copy App Name", value: app.displayName)
        CopyMenuItem(title: "Copy Bundle ID", value: app.processBundleId)
        if RowActions.canReveal(path: app.processPath) {
            Button("Reveal in Finder") { RowActions.revealInFinder(path: app.processPath) }
        }
    }

    // MARK: Unresolved addresses

    private var unresolvedSection: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                sectionTitle(String(localized: "Addresses reached without a name lookup"),
                             subtitle: String(localized: "\(model.unresolved.count) in this range"),
                             note: InsightsUnresolvedDestination.signalWording)
                if model.unresolved.isEmpty && !model.isLoading {
                    emptyState(String(localized: "Every recorded address had a DNS answer in this range."))
                } else {
                    // Selectable, copyable and actionable, like the Apps list. It
                    // used to be plain text: the one thing a reader could want to
                    // do with a suspicious address, turn it into a rule, was not
                    // offered anywhere on the tab (#124). Selecting a row shows
                    // every app behind it on the right, because "Reached by 3
                    // apps" named none of them past 14 days (#435).
                    List(selection: unresolvedSelection) {
                        ForEach(model.unresolved) { entry in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 8) {
                                    Text(entry.remoteIP).font(.body.monospaced()).lineLimit(1)
                                    Spacer()
                                    Text("\(PSFormat.compactCount(entry.connectionCount)) connections")
                                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                                }
                                Text(Self.reachedBy(entry))
                                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                            .padding(.vertical, 2)
                            .tag(entry.id)
                        }
                    }
                    .listStyle(.inset)
                    .contextMenu(forSelectionType: String.self) { ids in
                        unresolvedContextMenu(ids)
                    }
                    .onCopyCommand {
                        guard let id = model.selectedUnresolved?.id else { return [] }
                        return [NSItemProvider(object: id as NSString)]
                    }
                    listFooter(hasMore: model.hasMoreUnresolved,
                               loaded: model.unresolved.count,
                               title: String(localized: "Load more addresses"),
                               action: { model.loadMoreUnresolved() })
                }
            }
            .frame(width: 320)

            Divider()

            VStack(alignment: .leading, spacing: 0) {
                if let entry = model.selectedUnresolved {
                    sectionTitle(entry.remoteIP,
                                 subtitle: Self.unresolvedSummary(entry))
                    reachingAppsList(proposingFor: entry)
                } else {
                    emptyState(String(localized: "Select an address to see which apps reached it."))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var unresolvedSelection: Binding<String?> {
        Binding(get: { model.selectedUnresolved?.id },
                set: { id in
                    guard let id, let entry = model.unresolved.first(where: { $0.id == id }) else { return }
                    selectedReachingAppID = nil
                    model.selectUnresolved(entry)
                })
    }

    private static func unresolvedSummary(_ entry: InsightsUnresolvedDestination) -> String {
        let bytes = PSFormat.bytes(entry.bytesIn + entry.bytesOut)
        guard let lastSeen = entry.lastSeen else {
            return String(localized: "Reached by \(entry.appCount) apps, \(entry.connectionCount) connections, \(bytes)")
        }
        return String(localized: "Reached by \(entry.appCount) apps, \(entry.connectionCount) connections, \(bytes), last seen \(lastSeen.formatted(.relative(presentation: .named)))")
    }

    /// Every app behind one destination, each with its own count and the
    /// executable it ran from. Shared by the No Name pane and the Apps tab's
    /// sheet. With `entry`, the footer drafts an address rule for the selected
    /// app, the same proposal the context menu used to offer by name only.
    @ViewBuilder
    private func reachingAppsList(proposingFor entry: InsightsUnresolvedDestination?) -> some View {
        if let error = model.reachingError {
            emptyState(error)
        } else if model.reachingApps.isEmpty && !model.isLoading {
            emptyState(String(localized: "No app recorded for this destination in this range."))
        } else {
            List(selection: $selectedReachingAppID) {
                ForEach(model.reachingApps) { app in
                    reachingAppRow(app).tag(app.id)
                }
            }
            .listStyle(.inset)
            .contextMenu(forSelectionType: InsightsAppSummary.ID.self) { ids in
                if let id = ids.first, let app = model.reachingApps.first(where: { $0.id == id }) {
                    if let entry {
                        Button("New Rule for \(app.displayName)\u{2026}") {
                            newRule(app: app, domain: nil, ip: entry.remoteIP)
                        }
                        Button("Suggest a Rule for \(app.displayName)\u{2026}") {
                            model.proposeRule(forUnresolved: entry, app: app)
                        }
                        Divider()
                    }
                    appContextMenu(app)
                }
            }
            HStack(spacing: 8) {
                if let entry {
                    Button("New Rule\u{2026}") {
                        guard let id = selectedReachingAppID,
                              let app = model.reachingApps.first(where: { $0.id == id }) else { return }
                        newRule(app: app, domain: nil, ip: entry.remoteIP)
                    }
                    .controlSize(.small)
                    .disabled(selectedReachingAppID == nil)
                    .help(selectedReachingAppID == nil
                          ? "Select an app first."
                          : "Make a rule for the selected app and this address, already filled in.")
                }
                Spacer(minLength: 8)
                if model.hasMoreReachingApps && !model.isAtPageLimit(loaded: model.reachingApps.count) {
                    Button("Load more apps") { model.loadMoreReachingApps() }
                        .controlSize(.small)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.bar)
        }
    }

    private func reachingAppRow(_ app: InsightsAppSummary) -> some View {
        HStack(alignment: .top, spacing: 8) {
            if let icon = AppIcon.resolve(bundleId: app.processBundleId, path: app.processPath, name: app.displayName) {
                Image(nsImage: icon).resizable().frame(width: 20, height: 20)
                    .accessibilityHidden(true)
            } else {
                Image(systemName: "app.dashed").foregroundStyle(.secondary).frame(width: 20, height: 20)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(app.displayName).font(.body).lineLimit(1)
                    Spacer()
                    Text(app.connectionCount == 1 ? "1 connection"
                         : "\(PSFormat.compactCount(app.connectionCount)) connections")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                if let detail = app.processPath ?? app.processBundleId {
                    Text(detail)
                        .font(.caption.monospaced()).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                        .help(detail)
                        .textSelection(.enabled)
                }
            }
        }
        .padding(.vertical, 3)
    }

    /// One way of naming who reached an address. Three rows said "reached by
    /// Telegram" and the fourth said "3 apps" (#124).
    private static func reachedBy(_ entry: InsightsUnresolvedDestination) -> String {
        guard !entry.appNames.isEmpty else {
            return String(localized: "Reached by \(entry.appCount) apps")
        }
        let named = entry.appNames.joined(separator: ", ")
        let remaining = entry.appCount - entry.appNames.count
        guard remaining > 0 else { return String(localized: "Reached by \(named)") }
        return String(localized: "Reached by \(named) and \(remaining) more")
    }

    @ViewBuilder
    private func unresolvedContextMenu(_ ids: Set<String>) -> some View {
        // Rules for one app live in the pane on the right, which lists every
        // app behind the address. Matching the five sampled names against the
        // loaded app list offered nothing past 14 days (#435).
        if let id = ids.first, let entry = model.unresolved.first(where: { $0.id == id }) {
            // A rule for every app from the address itself; one for a single
            // app is made from the list on the right (#446).
            Button("New Rule for Any App\u{2026}") {
                newRule(app: nil, domain: nil, ip: entry.remoteIP)
            }
            Divider()
            CopyMenuItem(title: "Copy Address", value: entry.remoteIP)
        }
    }

    // MARK: Changed behaviour

    private var findingsSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionTitle(String(localized: "New since an app update"),
                         subtitle: String(localized: "a change, not proof of anything"),
                         note: String(localized: "Places an app started connecting to after it was updated. New versions often add new servers, so this is a pointer, not an alarm. When FreeFirewall can't tell an app's version, it says so instead of guessing."))
            if model.findingsIncomplete {
                // The helper stopped reading before the end of the range, so
                // say so instead of passing a partial list off as all (#574).
                incompleteNotice(String(localized: "This range has more apps and destinations than FreeFirewall reads for this list, so some changes may be missing. Choose a shorter range to see them all."))
            }
            if model.findings.isEmpty && !model.isLoading {
                if !model.findingsIncomplete {
                    emptyState(String(localized: "No changed destinations in this range."))
                }
            } else {
                // A scroll view of cards, not a table: each finding carries its
                // own action, and a button inside a `List` row never receives
                // the click here (#106).
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                    ForEach(model.findings) { finding in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 8) {
                                    Text(finding.displayName).font(.body.weight(.semibold))
                                    Text(finding.destination).font(.body)
                                        .lineLimit(1).truncationMode(.middle)
                                }
                                // Plain secondary text: an unknown version is a
                                // missing fact, not a warning (#125).
                                Text(Self.findingDetails(finding))
                                    .font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 8)
                            if let proposal = finding.proposedRule() {
                                Button("Suggest a Rule\u{2026}") { model.proposeRule(for: proposal) }
                                    .controlSize(.small)
                                    .fixedSize()
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        Divider()
                    }
                    }
                }
                listFooter(hasMore: model.hasMoreFindings,
                           loaded: model.findings.count,
                           title: String(localized: "Load more changes"),
                           action: { model.loadMoreFindings() })
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private static func findingDetails(_ finding: InsightsBehaviourFinding) -> String {
        [finding.versionKnown ? finding.versionLabel : finding.wording,
         String(localized: "\(finding.connectionCount) connections"),
         finding.evidence].joined(separator: " \u{00B7} ")
    }

    // MARK: Proposals

    private var proposalsSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            sectionTitle(String(localized: "Suggested rules"),
                         subtitle: String(localized: "none are active"),
                         note: String(localized: "Rules FreeFirewall suggests from what it recorded, each for one app and one destination. Nothing changes until you accept a suggestion, one at a time."))
            if let message = model.acceptMessage {
                Label(message, systemImage: "checkmark.circle")
                    .font(.callout)
                    .foregroundStyle(.green)
                    .padding(.horizontal, 12).padding(.bottom, 6)
            }
            if model.proposals.isEmpty && !model.isLoading {
                emptyState(String(localized: "No suggestions in this range."))
            } else {
                // Each proposal is a card with its own decision to make, and a
                // decision has to be clickable: inside a `List` row it was not
                // (#106).
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(model.proposals) { proposal in
                            proposalRow(proposal)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                            Divider()
                        }
                    }
                }
                listFooter(hasMore: model.hasMoreProposals,
                           loaded: model.proposalsCursor.nextOffset,
                           title: String(localized: "Load more suggestions"),
                           action: { model.loadMoreProposals() })
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    /// What the rule would do on the left, the decision on the right. The
    /// buttons go under the text only where the window is too narrow (#874).
    private func proposalRow(_ proposal: InsightsProposedRule) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    proposalText(proposal).fixedSize()
                    Spacer(minLength: 8)
                    proposalActions(proposal).fixedSize()
                }
                VStack(alignment: .leading, spacing: 5) {
                    proposalText(proposal)
                    proposalActions(proposal)
                }
            }
            if proposal.requiresExplicitIPChoice {
                Label("No DNS name was ever seen for this address, so this rule can only pin the address itself. Addresses rotate, and a pinned rule silently stops matching when they do. Accept it only if you want that.",
                      systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func proposalText(_ proposal: InsightsProposedRule) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("\(proposal.appDisplayName) may not reach \(proposal.destinationLabel)").font(.body)
            Text(Self.proposalDetails(proposal))
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private static func proposalDetails(_ proposal: InsightsProposedRule) -> String {
        var parts = [String(localized: "\(proposal.connectionCount) connections")]
        if proposal.otherAppCount > 0 {
            parts.append(String(localized: "also contacted by \(proposal.otherAppCount) other apps"))
        }
        return parts.joined(separator: " \u{00B7} ")
    }

    @ViewBuilder
    private func proposalActions(_ proposal: InsightsProposedRule) -> some View {
        if model.accepted.contains(proposal.id) {
            Label("Added to your rules", systemImage: "checkmark.circle")
                .font(.callout).foregroundStyle(.green)
        } else {
            HStack(spacing: 8) {
                // Accepting writes a rule through the helper, so it is
                // disabled while nothing can answer, and says why (#98).
                Button(proposal.requiresExplicitIPChoice
                       ? "Block this address for \(proposal.appDisplayName) anyway"
                       : "Block for \(proposal.appDisplayName)") {
                    model.accept(proposal, widened: false)
                }
                .help(state.helperConnected
                      ? "Adds this rule to \(Profile.quoted(state.activeProfile))."
                      : "Approve the FreeFirewall helper to add rules.")
                if proposal.isDomainScoped {
                    Button("Block for every app") { model.accept(proposal, widened: true) }
                        .help(state.helperConnected
                              ? "Adds this rule for every app."
                              : "Approve the FreeFirewall helper to add rules.")
                }
            }
            .controlSize(.small)
            .disabled(!state.helperConnected)
        }
    }

    // MARK: Shared pieces

    /// A group header, not a second toolbar: the title, the count that scopes
    /// it, and the policy sentence a section is required to carry.
    private func sectionTitle(_ title: String, subtitle: String, note: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(title).font(.headline)
                Text(subtitle).font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                if model.isLoading { ProgressView().controlSize(.small) }
            }
            if let note {
                // Explanatory text is capped at a readable measure instead of
                // running the full width of the window.
                Text(note)
                    .font(.footnote).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 620, alignment: .leading)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    /// Centred and muted, the way macOS shows a list with nothing in it.
    private func emptyState(_ text: String) -> some View {
        VStack {
            Spacer()
            Text(text)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 24)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

}

// MARK: - Ranges and sections

enum InsightsRange: String, CaseIterable, Identifiable, Hashable {
    case day
    case week
    case twoWeeks
    case quarter
    case year

    var id: String { rawValue }

    var label: String {
        switch self {
        case .day: return String(localized: "Last 24 hours")
        case .week: return String(localized: "Last 7 days")
        case .twoWeeks: return String(localized: "Last 14 days")
        case .quarter: return String(localized: "Last 90 days")
        case .year: return String(localized: "Last 365 days")
        }
    }

    var seconds: TimeInterval {
        switch self {
        case .day: return 24 * 60 * 60
        case .week: return 7 * 24 * 60 * 60
        case .twoWeeks: return 14 * 24 * 60 * 60
        case .quarter: return 90 * 24 * 60 * 60
        case .year: return 365 * 24 * 60 * 60
        }
    }
}

enum InsightsSection: String, CaseIterable, Identifiable, Hashable {
    case apps
    case log
    case unresolved
    case proposals
    case findings

    var id: String { rawValue }

    /// `FREESNITCH_DEMO_INSIGHTS_SECTION=findings` opens a demo on that
    /// section, so a screenshot run can show it without a click.
    static var initial: InsightsSection {
        guard InsightsDemoData.isEnabled,
              let raw = ProcessInfo.processInfo.environment["FREESNITCH_DEMO_INSIGHTS_SECTION"],
              let section = InsightsSection(rawValue: raw) else { return .apps }
        return section
    }

    var label: String {
        switch self {
        case .apps: return String(localized: "Apps")
        case .log: return String(localized: "Log")
        case .unresolved: return String(localized: "Addresses reached without a name lookup")
        case .proposals: return String(localized: "Suggested rules")
        case .findings: return String(localized: "New since an app update")
        }
    }

    /// What the segmented control shows. The full label is a sentence and would
    /// force the switcher to the width of the window; the section header below
    /// still spells it out.
    var shortLabel: String {
        switch self {
        case .apps: return String(localized: "Apps")
        case .log: return String(localized: "Log")
        case .unresolved: return String(localized: "No Name")
        case .proposals: return String(localized: "Suggestions")
        case .findings: return String(localized: "New Since Update")
        }
    }
}

// MARK: - View model

@MainActor
final class InsightsViewModel: ObservableObject {
    private static let pageSize = InsightsPaging.pageSize

    @Published var range: InsightsRange = .week
    @Published var section: InsightsSection = InsightsSection.initial
    @Published var apps: [InsightsAppSummary] = []
    @Published var destinations: [InsightsDestinationSummary] = []
    @Published var unresolved: [InsightsUnresolvedDestination] = []
    @Published var proposals: [InsightsProposedRule] = []
    @Published var findings: [InsightsBehaviourFinding] = []
    @Published var overview: InsightsOverview?
    @Published var selectedApp: InsightsAppSummary?
    /// The No Name row whose apps fill the right-hand pane (#435).
    @Published var selectedUnresolved: InsightsUnresolvedDestination?
    /// The apps behind one destination, each with its own count: the No Name
    /// pane and the Apps tab's "Show Apps" sheet both read it. `reachingKey`
    /// says which destination they belong to, so a late reply for another
    /// one is dropped instead of shown under the wrong address (#435).
    @Published var reachingApps: [InsightsAppSummary] = []
    @Published private(set) var reachingKey: String?
    @Published var hasMoreReachingApps = false
    /// Why the list above could not be shown, said where the list would be:
    /// the main banner sits under the Apps tab's sheet.
    @Published var reachingError: String?
    /// The Apps-tab destination whose apps the sheet is showing.
    @Published var sharedDestination: InsightsDestinationSummary?
    /// nil while the helper hasn't said, or when it could not read the
    /// setting (#267). Never assumed to be on.
    @Published private(set) var recordingEnabled: Bool?
    /// A recording change is waiting for the helper's answer (#285).
    @Published private(set) var recordingChangePending = false
    private var recordingSwitch = InsightsRecordingSwitch()
    /// The helper answered, and the answer was that it couldn't read the
    /// setting. Separate from nil so first load isn't shown as a failure.
    @Published private(set) var recordingUnreadable = false
    @Published var isLoading = false
    /// Counts reloads, so the Log, which keeps its own list, reloads too.
    @Published private(set) var reloadCount = 0
    @Published var errorMessage: String?
    @Published var acceptMessage: String?
    /// Says a rule made with New Rule… went in, on whichever tab it was made.
    @Published var ruleAddedMessage: String?
    @Published var accepted: Set<UUID> = []
    @Published var confirmingPurge = false
    @Published var showingExporter = false
    @Published private(set) var exportFile: InsightsExportFile?
    @Published private(set) var isExporting = false
    @Published var exportMessage: String?
    @Published private(set) var exportIncomplete = false
    @Published var hasMoreApps = false
    @Published var hasMoreDestinations = false
    @Published var hasMoreUnresolved = false
    @Published var hasMoreProposals = false
    @Published var hasMoreFindings = false
    /// The helper stopped reading the range before its end (#574).
    @Published var findingsIncomplete = false
    @Published private(set) var source: InsightsDataSource = .rawEvents

    var changedAppCount: Int { Set(findings.map(\.appIdentity)).count }

    private weak var state: AppState?
    private var attached = false

    func attach(_ state: AppState) {
        self.state = state
        guard !attached else { return }
        attached = true
        reload()
    }

    var sourceNote: String {
        switch recordingEnabled {
        case true?: return String(localized: "\(source.explanation) Recording is on and runs in every mode.")
        case false?: return String(localized: "\(source.explanation) Recording is off and runs in every mode.")
        case nil: return recordingUnreadable
            ? String(localized: "\(source.explanation) Whether recording is on could not be read.")
            : source.explanation
        }
    }

    var namingNote: String {
        InsightsOverview.namingNote(for: overview)
    }

    // MARK: Loading

    func reload() {
        errorMessage = nil
        acceptMessage = nil
        ruleAddedMessage = nil
        exportMessage = nil
        reloadCount += 1
        if InsightsDemoData.isEnabled {
            loadDemoData()
            return
        }
        loadOverview()
        if section != .findings {
            findings = []
            findingsIncomplete = false
            loadFindings(offset: 0)
        }
        switch section {
        case .apps:
            apps = []
            destinations = []
            // The apps' reply asks for the first destinations page only once
            // the list is empty; a late page of the old one must not fill it.
            destinationsGate.restart()
            loadApps(offset: 0)
        case .log:
            break
        case .unresolved:
            unresolved = []
            // The Apps tab's sheet shares this list; don't show its apps under
            // the No Name address while that list reloads.
            reachingGeneration += 1
            reachingKey = nil
            reachingApps = []
            loadUnresolved(offset: 0)
        case .proposals:
            proposals = []
            loadProposals(offset: 0)
        case .findings:
            findings = []
            findingsIncomplete = false
            loadFindings(offset: 0)
        }
    }

    func select(_ app: InsightsAppSummary) {
        selectedApp = app
        destinations = []
        if InsightsDemoData.isEnabled {
            destinations = InsightsDemoData.destinations(for: app.appIdentity)
            return
        }
        loadDestinations(offset: 0)
    }

    /// Demo mode has no helper, so every query returns nothing and this screen
    /// cannot be reviewed or screenshotted before it ships. Guarded by the same
    /// environment variable as the rest of the demo harness, so an installed
    /// copy never sees it.
    private func loadDemoData() {
        isLoading = false
        recordingSwitch.helperReported(true)
        syncRecording()
        hasMoreApps = false
        hasMoreDestinations = false
        hasMoreUnresolved = false
        hasMoreProposals = false
        hasMoreFindings = false
        findingsIncomplete = InsightsDemoData.findingsIncomplete
        hasMoreReachingApps = false
        apps = InsightsDemoData.apps
        unresolved = InsightsDemoData.unresolved
        proposals = InsightsDemoData.proposals
        findings = InsightsDemoData.findings
        if selectedApp == nil { selectedApp = apps.first }
        destinations = InsightsDemoData.destinations(for: selectedApp?.appIdentity ?? "")
        if let entry = selectedUnresolved.flatMap({ old in unresolved.first { $0.id == old.id } }) ?? unresolved.first {
            selectUnresolved(entry)
        }
    }

    // MARK: The apps behind one destination (#435)

    func selectUnresolved(_ entry: InsightsUnresolvedDestination) {
        selectedUnresolved = entry
        loadReachingApps(key: entry.remoteIP, excludesLookups: true, offset: 0)
    }

    /// The Apps tab's "also contacted by N other apps" note, opened up.
    func showApps(reaching destination: InsightsDestinationSummary) {
        sharedDestination = destination
        if InsightsDemoData.isEnabled {
            reachingKey = destination.destinationKey
            reachingApps = InsightsDemoData.apps(reaching: destination.destinationKey,
                                                 owner: destination.appIdentity,
                                                 otherApps: destination.otherAppCount,
                                                 connections: destination.connectionCount)
            return
        }
        loadReachingApps(key: destination.destinationKey, excludesLookups: false, offset: 0)
    }

    func loadMoreReachingApps() {
        guard let key = reachingKey else { return }
        loadReachingApps(key: key, excludesLookups: reachingExcludesLookups, offset: reachingApps.count)
    }

    private var reachingExcludesLookups = false
    /// Bumped by every new list, so a reply for an earlier one (same address
    /// opened from the other screen, or a page of a list since reloaded) is
    /// dropped exactly.
    private var reachingGeneration = 0

    private func loadReachingApps(key: String, excludesLookups: Bool, offset: Int) {
        if offset == 0 {
            reachingGeneration += 1
            reachingKey = key
            reachingExcludesLookups = excludesLookups
            reachingApps = []
            hasMoreReachingApps = false
            reachingError = nil
        }
        if InsightsDemoData.isEnabled {
            reachingApps = InsightsDemoData.apps(reaching: key)
            return
        }
        guard let helper = state?.helper,
              let request = query(.apps, list: .reachingApps, offset: offset, destinationKey: key,
                                  excludesLookups: excludesLookups) else { return }
        isLoading = true
        let generation = reachingGeneration
        helper.insightsReport(request) { [weak self] report, error in
            guard let self else { return }
            // A reply for a list the reader has already left must not end the
            // loading state of the one they are looking at now.
            guard self.reachingGeneration == generation else { return }
            self.isLoading = false
            guard let report else { self.reachingError = error ?? String(localized: "The helper didn't answer."); return }
            // A helper from before the destination filter ignores it, sends
            // every app and never echoes the key; listing those under this
            // address would be wrong.
            guard report.destinationKey == key else {
                self.reachingError = String(localized: "FreeFirewall's background helper hasn't been updated yet. Quit and reopen FreeFirewall to see which apps reached this address.")
                return
            }
            self.source = report.source
            self.pin(.reachingApps, from: report, for: request)
            self.reachingApps = offset == 0 ? report.apps : Self.appending(report.apps, to: self.reachingApps)
            self.hasMoreReachingApps = report.hasMore
        }
    }

    /// One per list, so a page that comes back after its list was reloaded
    /// is dropped instead of added under the new first page (#577).
    private var appsGate = InsightsReplyGate()
    private var destinationsGate = InsightsReplyGate()
    private var unresolvedGate = InsightsReplyGate()
    private var findingsGate = InsightsReplyGate()
    private var proposalsGate = InsightsReplyGate()
    /// Counts the suggestions the helper sent, not the ones kept on screen,
    /// so the next page starts right after the last row it sent (#743).
    private(set) var proposalsCursor = InsightsPageCursor()
    /// The offset of the Suggestions page still waiting for its answer.
    private var proposalsPageInFlight: Int?

    func loadMoreApps() { loadApps(offset: apps.count) }
    func loadMoreDestinations() { loadDestinations(offset: destinations.count) }
    func loadMoreUnresolved() { loadUnresolved(offset: unresolved.count) }
    func loadMoreProposals() { loadProposals(offset: proposalsCursor.nextOffset) }
    func loadMoreFindings() { loadFindings(offset: findings.count) }

    /// Whether the next page of one list would be refused. The view asks so it
    /// can say so rather than offering a button that returns nothing (#136).
    /// Each list is judged by its own length, never by another list's (#575).
    func isAtPageLimit(loaded: Int) -> Bool {
        InsightsPaging.isAtLimit(loaded: loaded)
    }

    /// The lists that load page by page.
    private enum PagedList: Hashable {
        case apps, destinations, unresolved, proposals, findings, reachingApps
    }

    private var pageWindows = InsightsPageWindows<PagedList>()

    /// A first page starts a new window for its list; the pages after it
    /// reuse that one. `list` is nil for a one-off query such as the overview.
    private func query(_ kind: InsightsQueryKind, list: PagedList?, offset: Int, appIdentity: String? = nil,
                       destinationKey: String? = nil, excludesLookups: Bool? = nil) -> InsightsQuery? {
        guard InsightsPaging.allowsPage(at: offset) else { return nil }
        let window = pageWindows.window(for: list, offset: offset, range: range.seconds)
        return InsightsQuery(kind: kind,
                             appIdentity: appIdentity,
                             destinationKey: destinationKey,
                             excludesLookups: excludesLookups,
                             since: window.since,
                             until: window.until,
                             limit: Self.pageSize,
                             offset: offset,
                             recordedThrough: window.recordedThrough,
                             namesRecordedThrough: window.namesRecordedThrough)
    }

    private func pin(_ list: PagedList, from report: InsightsReport, for request: InsightsQuery) {
        pageWindows.pin(list, from: report, for: request)
    }

    private static func appending<Row: Identifiable>(_ page: [Row], to rows: [Row]) -> [Row] {
        InsightsPageWindows<PagedList>.appending(page, to: rows)
    }

    private func loadApps(offset: Int) {
        if offset == 0 { appsGate.restart() }
        guard let helper = state?.helper, let request = query(.apps, list: .apps, offset: offset) else { return }
        isLoading = true
        let ticket = appsGate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.appsGate.accepts(ticket) else { return }
            self.isLoading = false
            guard let report else { self.errorMessage = error; return }
            self.source = report.source
            self.pin(.apps, from: report, for: request)
            self.apps = offset == 0 ? report.apps : Self.appending(report.apps, to: self.apps)
            self.hasMoreApps = report.hasMore
            // App-first: land on something rather than an empty right pane.
            if self.selectedApp == nil, let first = self.apps.first {
                self.selectedApp = first
            }
            if self.selectedApp != nil, self.destinations.isEmpty {
                self.loadDestinations(offset: 0)
            }
        }
    }

    private func loadDestinations(offset: Int) {
        if offset == 0 { destinationsGate.restart() }
        guard let helper = state?.helper,
              let app = selectedApp,
              let request = query(.destinations, list: .destinations, offset: offset,
                                  appIdentity: app.appIdentity) else { return }
        isLoading = true
        let ticket = destinationsGate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.destinationsGate.accepts(ticket) else { return }
            self.isLoading = false
            guard let report else { self.errorMessage = error; return }
            self.source = report.source
            self.pin(.destinations, from: report, for: request)
            self.destinations = offset == 0
                ? report.destinations : Self.appending(report.destinations, to: self.destinations)
            self.hasMoreDestinations = report.hasMore
        }
    }

    private func loadUnresolved(offset: Int) {
        if offset == 0 { unresolvedGate.restart() }
        guard let helper = state?.helper, let request = query(.unresolved, list: .unresolved, offset: offset) else { return }
        isLoading = true
        let ticket = unresolvedGate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.unresolvedGate.accepts(ticket) else { return }
            self.isLoading = false
            guard let report else { self.errorMessage = error; return }
            self.source = report.source
            self.pin(.unresolved, from: report, for: request)
            self.unresolved = offset == 0 ? report.unresolved : Self.appending(report.unresolved, to: self.unresolved)
            self.hasMoreUnresolved = report.hasMore
            // Like the Apps tab: land on a row rather than an empty pane, and
            // keep the one the reader picked when it is still in the list.
            guard offset == 0 else { return }
            let kept = self.selectedUnresolved.flatMap { old in self.unresolved.first { $0.id == old.id } }
            if let entry = kept ?? self.unresolved.first {
                self.selectUnresolved(entry)
            } else {
                self.selectedUnresolved = nil
                self.reachingKey = nil
                self.reachingApps = []
            }
        }
    }

    /// The offset of the "load more" request still waiting for its answer. A
    /// second click for the same page would come back with nothing new and
    /// hide the button before the end (#231).
    private var findingsPageInFlight: Int?

    private func loadFindings(offset: Int) {
        if offset == 0 {
            findingsGate.restart()
            // The old list's page will be dropped, so it no longer holds the button back.
            findingsPageInFlight = nil
        }
        if offset > 0 && findingsPageInFlight == offset { return }
        guard let helper = state?.helper, let request = query(.findings, list: .findings, offset: offset) else { return }
        isLoading = true
        findingsPageInFlight = offset
        let ticket = findingsGate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.findingsGate.accepts(ticket) else { return }
            self.isLoading = false
            if self.findingsPageInFlight == offset { self.findingsPageInFlight = nil }
            guard let report else { self.errorMessage = error; return }
            self.source = report.source
            self.pin(.findings, from: report, for: request)
            // A helper from before #231 ignored the offset and sent the first
            // page again; never list the same finding twice.
            let known = offset == 0 ? [] : Set(self.findings.map(\.id))
            let fresh = report.findings.filter { !known.contains($0.id) }
            self.findings = offset == 0 ? report.findings : self.findings + fresh
            // A page that brought nothing new cannot be followed by one that
            // does, so the button goes instead of staying and doing nothing.
            self.hasMoreFindings = report.hasMore && (offset == 0 || !fresh.isEmpty)
            self.findingsIncomplete = report.incomplete
        }
    }

    private func loadProposals(offset: Int) {
        if offset == 0 {
            proposalsGate.restart()
            proposalsCursor = InsightsPageCursor()
            proposalsPageInFlight = nil
        }
        // A second click while a page loads would bring the same page back,
        // add nothing, and read on to a page nobody asked for (#231, #743).
        if offset > 0 && proposalsPageInFlight != nil { return }
        guard let helper = state?.helper, let request = query(.proposals, list: .proposals, offset: offset) else { return }
        isLoading = true
        proposalsPageInFlight = offset
        let ticket = proposalsGate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.proposalsGate.accepts(ticket) else { return }
            self.isLoading = false
            if self.proposalsPageInFlight == offset { self.proposalsPageInFlight = nil }
            guard let report else { self.errorMessage = error; return }
            self.source = report.source
            // Do not keep proposing something the user already decided. The
            // helper remains the authority at acceptance time, but filtering
            // here keeps the screen honest while preserving the bounded query.
            let novel = report.proposals.filter { !self.isCoveredByExistingRule($0) }
            self.pin(.proposals, from: report, for: request)
            let before = offset == 0 ? 0 : self.proposals.count
            self.proposals = offset == 0 ? novel : Self.appending(novel, to: self.proposals)
            // The helper drops pairs no rule could match, so the next page
            // starts past every pair it read, not every suggestion it sent (#777).
            self.proposalsCursor.record(received: report.pageAdvance, at: offset)
            self.hasMoreProposals = report.hasMore
            // A page that added nothing (all covered by rules) must not stall
            // paging: read on until something shows or the helper runs out.
            if self.proposalsCursor.continuesAfterEmptyPage(added: self.proposals.count - before,
                                                            hasMore: report.hasMore) {
                self.loadProposals(offset: self.proposalsCursor.nextOffset)
            }
        }
    }

    private func loadOverview() {
        guard let helper = state?.helper, let request = query(.overview, list: nil, offset: 0) else { return }
        // The switch's state comes from this report: when the helper can't
        // read the setting the report fails with the reason, and the switch
        // shows that it doesn't know instead of showing on (#267).
        helper.insightsReport(request) { [weak self] report, error in
            guard let self else { return }
            guard let report else {
                // The old overview no longer describes the history the other
                // queries are showing: drop it so its DNS count can't say no
                // names were recorded beside names that just resolved (#289).
                self.overview = nil
                self.recordingSwitch.helperReported(nil)
                self.syncRecording()
                self.recordingUnreadable = true
                if let error, self.errorMessage == nil { self.errorMessage = error }
                return
            }
            self.overview = report.overview
            self.recordingUnreadable = false
            self.recordingSwitch.helperReported(report.recordingEnabled)
            self.syncRecording()
        }
    }

    // MARK: Export (#195)

    /// The screen's page size: each destination row costs the helper extra
    /// lookups, and a bigger page could run past its 10 second answer limit.
    private static let exportPageSize = 50

    func export(_ format: InsightsExportFormat) {
        guard !isExporting else { return }
        errorMessage = nil
        exportMessage = nil
        isExporting = true
        let now = Date()
        let since = now.addingTimeInterval(-range.seconds)
        Task { @MainActor in
            defer { self.isExporting = false }
            let collected: InsightsDomainExport
            if InsightsDemoData.isEnabled {
                collected = InsightsDomainExport(
                    generatedAt: now, rangeStart: since, rangeEnd: now, source: .rawEvents, complete: true,
                    apps: InsightsDemoData.apps.map {
                        InsightsDomainExport.App(summary: $0, destinations: InsightsDemoData.destinations(for: $0.appIdentity))
                    })
            } else {
                switch await self.collectExport(since: since, until: now) {
                case .success(let result): collected = result
                case .failure(let failure):
                    self.errorMessage = String(localized: "Could not export the domains: \(failure.message)")
                    return
                }
            }
            guard !collected.apps.isEmpty else {
                self.errorMessage = String(localized: "Nothing was recorded in this range, so there is nothing to export.")
                return
            }
            do {
                let data = format == .csv ? collected.csv() : try collected.json()
                self.exportFile = InsightsExportFile(data: data, format: format, complete: collected.complete)
                self.showingExporter = true
            } catch {
                self.errorMessage = String(localized: "Could not export the domains: \(error.localizedDescription)")
            }
        }
    }

    func finishExport(_ result: Result<URL, Error>) {
        guard let file = exportFile else { return }
        exportFile = nil
        switch result {
        case .success(let url):
            let name = url.lastPathComponent
            exportIncomplete = !file.complete
            exportMessage = file.complete
                ? String(localized: "Saved the domains to \(name).")
                : String(localized: "Saved the domains to \(name). This range holds too much history for one file, so some apps or destinations are missing. Choose a shorter range for a complete list.")
        case .failure(let error):
            // Cancelling the save panel is not a failure worth a banner.
            if (error as? CocoaError)?.code == .userCancelled { return }
            errorMessage = String(localized: "Could not export the domains: \(error.localizedDescription)")
        }
    }

    /// Pages through every app in the range and every destination of each.
    private func collectExport(since: Date, until: Date) async -> Result<InsightsDomainExport, InsightsDomainExport.Failure> {
        guard let helper = state?.helper else {
            return .failure(.init(message: String(localized: "The helper is not connected.")))
        }
        return await InsightsDomainExport.collect(since: since, until: until, pageSize: Self.exportPageSize) { request in
            await withCheckedContinuation { continuation in
                helper.insightsReport(request) { report, error in continuation.resume(returning: (report, error)) }
            }
        }
    }

    // MARK: Actions

    /// The switch shows the asked-for value only while the change is out.
    /// Every ending is visible: applied reloads, refused says why and goes
    /// back, and a lost answer says so and asks the helper what it has now,
    /// rather than leaving a guess on screen (#285).
    func setRecording(_ enabled: Bool) {
        guard let helper = state?.helper, let id = recordingSwitch.begin(enabled) else { return }
        syncRecording()
        helper.setInsightsRecordingEnabled(enabled) { [weak self] result in
            guard let self, let followup = self.recordingSwitch.finish(id, result) else { return }
            self.syncRecording()
            switch followup {
            case .reload:
                self.reload()
            case .notice(let message):
                self.errorMessage = message
            case .noticeAndReread(let message):
                self.errorMessage = message
                self.refreshRecordingSetting()
            }
        }
    }

    /// Asks the helper for the switch's value again, for a change whose
    /// answer was lost and for a helper that just reconnected (#285).
    func refreshRecordingSetting() {
        guard !InsightsDemoData.isEnabled else { return }
        loadOverview()
    }

    private func syncRecording() {
        recordingEnabled = recordingSwitch.shown
        recordingChangePending = recordingSwitch.isPending
    }

    func purge() {
        state?.purgeInsightsHistory { [weak self] ok, message in
            guard let self else { return }
            guard ok else {
                self.errorMessage = message ?? String(localized: "The helper refused the purge.")
                return
            }
            self.accepted = []
            self.selectedApp = nil
            self.selectedUnresolved = nil
            self.reload()
        }
    }

    /// The destination view's shortcut into a proposal: same shape as the ones
    /// on the proposals tab, still a proposal.
    func proposeRule(for destination: InsightsDestinationSummary, app: InsightsAppSummary) {
        let proposal = InsightsProposedRule(appIdentity: app.appIdentity,
                                            appDisplayName: app.displayName,
                                            processBundleId: app.processBundleId,
                                            processPath: app.processPath,
                                            domain: destination.resolvedDomain,
                                            remoteIP: destination.remoteIP,
                                            connectionCount: destination.connectionCount,
                                            otherAppCount: destination.otherAppCount,
                                            lastSeen: destination.lastSeen)
        guard !isCoveredByExistingRule(proposal) else {
            acceptMessage = String(localized: "A rule already covers \(proposal.destinationLabel) for \(proposal.appDisplayName).")
            return
        }
        if !proposals.contains(where: { $0.id == proposal.id }) {
            proposals.insert(proposal, at: 0)
        }
        section = .proposals
    }

    /// A proposal built from an address with no DNS answer. It can only ever be
    /// address-pinned, which the proposal card already says out loud. `app`
    /// comes from the apps behind this address, so its count is its own.
    func proposeRule(forUnresolved entry: InsightsUnresolvedDestination, app: InsightsAppSummary) {
        let proposal = InsightsProposedRule(appIdentity: app.appIdentity,
                                            appDisplayName: app.displayName,
                                            processBundleId: app.processBundleId,
                                            processPath: app.processPath,
                                            domain: nil,
                                            remoteIP: entry.remoteIP,
                                            connectionCount: app.connectionCount,
                                            otherAppCount: max(0, entry.appCount - 1),
                                            lastSeen: entry.lastSeen)
        proposeRule(for: proposal)
    }

    func proposeRule(for proposal: InsightsProposedRule) {
        guard !isCoveredByExistingRule(proposal) else {
            acceptMessage = String(localized: "A rule already covers \(proposal.destinationLabel) for \(proposal.appDisplayName).")
            return
        }
        if !proposals.contains(where: { $0.id == proposal.id }) { proposals.insert(proposal, at: 0) }
        section = .proposals
    }

    private func isCoveredByExistingRule(_ proposal: InsightsProposedRule) -> Bool {
        guard let rules = state?.rules else { return false }
        return proposal.isCovered(by: rules)
    }

    /// A rule the person made and checked in the Add Rule sheet, sent the
    /// same way the Rules page sends one.
    func add(_ rule: Rule) {
        guard let state else { return }
        state.helper.addRule(rule) { [weak self] ok, message in
            guard let self else { return }
            guard ok else {
                self.errorMessage = message ?? String(localized: "The helper rejected the rule and did not say why.")
                return
            }
            self.errorMessage = nil
            let destination = rule.displayDestination
            // Whole sentences, so a translation can reorder the verb and the app.
            if let who = rule.isWebContent ? WebContentProcess.inlineName : rule.processName ?? rule.processBundleId {
                switch rule.action {
                case .allow: self.ruleAddedMessage = String(localized: "Added a rule to allow \(destination) for \(who).")
                case .deny: self.ruleAddedMessage = String(localized: "Added a rule to block \(destination) for \(who).")
                case .ask: self.ruleAddedMessage = String(localized: "Added a rule to ask before connecting to \(destination) for \(who).")
                }
            } else {
                switch rule.action {
                case .allow: self.ruleAddedMessage = String(localized: "Added a rule to allow \(destination) for every app.")
                case .deny: self.ruleAddedMessage = String(localized: "Added a rule to block \(destination) for every app.")
                case .ask: self.ruleAddedMessage = String(localized: "Added a rule to ask before connecting to \(destination) for every app.")
                }
            }
            state.refreshRules()
        }
    }

    /// D2: this is the only path from a proposal to a rule, and a person is
    /// standing on it.
    func accept(_ proposal: InsightsProposedRule, widened: Bool) {
        guard let state else { return }
        let rule = widened
            ? proposal.widenedRule(profile: state.activeProfile)
            : proposal.rule(profile: state.activeProfile)
        guard let rule else {
            errorMessage = String(localized: "That suggestion cannot be widened, because no DNS name is known for the destination.")
            return
        }
        state.helper.addRule(rule) { [weak self] ok, message in
            guard let self else { return }
            guard ok else {
                self.errorMessage = message ?? String(localized: "The helper rejected the suggested rule.")
                return
            }
            self.accepted.insert(proposal.id)
            self.acceptMessage = widened
                ? String(localized: "Added a rule blocking \(proposal.destinationLabel) for every app.")
                : String(localized: "Added a rule blocking \(proposal.destinationLabel) for \(proposal.appDisplayName).")
            state.refreshRules()
        }
    }
}


// MARK: - Domain export file (#195)

enum InsightsExportFormat {
    case csv
    case json
}

/// The bytes are built before the save panel opens, so the panel only writes.
struct InsightsExportFile: FileDocument {
    static var readableContentTypes: [UTType] { [.commaSeparatedText, .json] }

    let data: Data
    let format: InsightsExportFormat
    let complete: Bool

    var contentType: UTType { format == .csv ? .commaSeparatedText : .json }
    var defaultFilename: String { "freefirewall-domains" }

    init(data: Data, format: InsightsExportFormat, complete: Bool) {
        self.data = data
        self.format = format
        self.complete = complete
    }

    init(configuration: ReadConfiguration) throws {
        throw CocoaError(.fileReadUnsupportedScheme)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
