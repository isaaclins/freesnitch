import SwiftUI

/// Single connections and name lookups, newest first, with the blocklist or
/// rule behind each block and what can be done about it (#888). Grouped by
/// name it ranks what was blocked most.
struct InsightsLogView: View {
    @EnvironmentObject var state: AppState
    @ObservedObject private var profileClient = ProfileClient.shared
    @StateObject private var model = InsightsLogModel()
    let range: InsightsRange
    let reloadCount: Int
    /// Rules go through the page, which says when one was added.
    let onAdd: (Rule) -> Void
    let onNewRule: (InsightsLogEntry) -> Void
    /// A demo opens with its first line selected, so a picture shows the strip.
    @State private var selection: InsightsLogEntry.ID? = InsightsDemoData.isEnabled
        ? InsightsDemoData.log(InsightsLogFilter(groupedByName: InsightsDemoData.logGrouped)).first?.id : nil

    var body: some View {
        VStack(spacing: 0) {
            filterBar
            Divider()
            content
            footer
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear { load() }
        .onChange(of: range) { load(range: $0) }
        .onChange(of: reloadCount) { _ in load() }
        .onChange(of: model.filter) { new in load(filter: new, typing: true) }
    }

    private func load(range: InsightsRange? = nil, filter: InsightsLogFilter? = nil, typing: Bool = false) {
        model.load(helper: state.helper, seconds: (range ?? self.range).seconds,
                   filter: filter ?? model.filter, after: typing ? 0.25 : 0)
    }

    // MARK: Filters

    private var filterBar: some View {
        HStack(spacing: 10) {
            PaneSearchField(text: Binding(get: { model.filter.search ?? "" },
                                          set: { model.filter.search = $0.isEmpty ? nil : String($0.prefix(InsightsLimits.maxLogSearchLength)) }),
                            placeholder: String(localized: "Search names and apps"),
                            focusToken: 0)
                .frame(minWidth: 120, maxWidth: 240, minHeight: 22, maxHeight: 22)
                .accessibilityLabel("Search names and apps")
            Picker("Show", selection: $model.filter.decision) {
                Text("Everything").tag(FlowDecision?.none)
                Text("Blocked").tag(FlowDecision?.some(.blocked))
                Text("Allowed").tag(FlowDecision?.some(.allowed))
                Text("Not filtered").tag(FlowDecision?.some(.unfiltered))
            }
            .labelsHidden().fixedSize()
            .disabled(model.filter.blocklist != nil)
            Picker("Blocked by", selection: Binding(get: { model.filter.blocklist }, set: { list in
                // A list only ever blocks, so the other choice follows it.
                var filter = model.filter
                filter.blocklist = list
                filter.decision = list == nil ? nil : .blocked
                model.filter = filter
            })) {
                Text("Any blocklist").tag(String?.none)
                Divider()
                ForEach(listNames, id: \.self) { Text(verbatim: $0).tag(String?.some($0)) }
            }
            .labelsHidden().frame(maxWidth: 160, alignment: .leading)
            .help("Show only what one blocklist blocked")
            Spacer(minLength: 0)
            Toggle("Group by Name", isOn: $model.filter.groupedByName)
                .toggleStyle(.checkbox).fixedSize()
                .help("One row per name, the most blocked first")
            Button { load() } label: { Image(systemName: "arrow.clockwise") }
                .help("Reload").accessibilityLabel("Reload")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    /// Every list by name, and the chosen one even after it was removed.
    private var listNames: [String] {
        var names = Set((profileClient.snapshot?.blocklists ?? []).map(\.name))
        if let chosen = model.filter.blocklist { names.insert(chosen) }
        return names.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    // MARK: Rows

    @ViewBuilder private var content: some View {
        if let error = model.errorMessage {
            message(error)
        } else if model.rows.isEmpty && model.isLoading {
            ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.rows.isEmpty {
            message(model.filter == InsightsLogFilter(groupedByName: model.filter.groupedByName)
                    ? String(localized: "Nothing recorded in this range yet.")
                    : String(localized: "Nothing in the log matches."))
        } else {
            GeometryReader { area in
                // Room for the longest app title once the names don't need it.
                let appWidth: CGFloat = area.size.width >= 850 ? 240 : 130
                List(selection: $selection) {
                    ForEach(model.rows) { row($0, appWidth: appWidth).tag($0.id) }
                }
                .listStyle(.inset)
                .onCopyCommand {
                    guard let entry = selected else { return [] }
                    return [NSItemProvider(object: entry.destination as NSString)]
                }
                .contextMenu(forSelectionType: InsightsLogEntry.ID.self) { ids in
                    if let entry = model.rows.first(where: { ids.contains($0.id) }) { contextMenu(entry) }
                }
            }
        }
    }

    private func message(_ text: String) -> some View {
        Text(text)
            .font(.callout).foregroundStyle(.secondary)
            .multilineTextAlignment(.center).padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func row(_ entry: InsightsLogEntry, appWidth: CGFloat) -> some View {
        HStack(spacing: 8) {
            if entry.kind != .group {
                Text(Self.shortTime(entry.time))
                    .font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
                    .frame(width: 108, alignment: .leading)
            }
            statusIcon(entry).frame(width: 16)
            Text(entry.destination)
                .lineLimit(1).truncationMode(.middle).help(entry.destination)
                .frame(maxWidth: .infinity, alignment: .leading)
            if entry.kind != .group {
                Text(Self.appTitle(entry) ?? String(localized: "Name lookup"))
                    .help(Self.isWebContent(entry) ? WebContentProcess.explanation : Self.appTitle(entry) ?? "")
                    .font(.callout).foregroundStyle(entry.appName == nil ? .secondary : .primary)
                    .lineLimit(1).frame(width: appWidth, alignment: .leading)
            }
            Text(Self.reason(entry) ?? "")
                .font(.caption).foregroundStyle(entry.decisions.blocked > 0 ? .red : .secondary)
                .lineLimit(1).truncationMode(.tail)
                .frame(width: 190, alignment: .trailing)
            if entry.kind == .group {
                countLabel(entry)
                    .font(.caption).monospacedDigit().lineLimit(1)
                    .frame(width: 130, alignment: .trailing)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func statusIcon(_ entry: InsightsLogEntry) -> some View {
        switch entry.status {
        case .allowed: Image(systemName: "checkmark").foregroundStyle(.green).accessibilityLabel("Allowed")
        case .notBlocked: Image(systemName: "checkmark").foregroundStyle(.green).accessibilityLabel("Not blocked")
        case .blocked: Image(systemName: "xmark.octagon.fill").foregroundStyle(.red).accessibilityLabel("Blocked")
        case .mixed: Image(systemName: "xmark.octagon").foregroundStyle(.orange).accessibilityHidden(true)
        case .unfiltered: Image(systemName: "minus").foregroundStyle(.secondary).accessibilityLabel("Not filtered")
        case .unknown: Color.clear.accessibilityHidden(true)
        }
    }

    @ViewBuilder private func countLabel(_ entry: InsightsLogEntry) -> some View {
        switch entry.status {
        case .blocked:
            Text("\(PSFormat.compactCount(entry.count)) blocked").foregroundStyle(.red)
        case .mixed(let blocked, let total):
            Text("\(PSFormat.compactCount(blocked)) of \(PSFormat.compactCount(total)) blocked").foregroundStyle(.orange)
        default:
            Text("\(entry.count) requests").foregroundStyle(.secondary)
        }
    }

    // MARK: Words

    /// The time today, with the day in front of it before that.
    private static func shortTime(_ time: Date) -> String {
        Calendar.current.isDateInToday(time)
            ? time.formatted(date: .omitted, time: .standard)
            : time.formatted(.dateTime.day().month(.abbreviated).hour().minute())
    }

    /// The app as the Network Monitor names it: a helper process under its
    /// app, and Apple's shared web process as web content.
    static func appTitle(_ entry: InsightsLogEntry) -> String? {
        entry.appName.map { MonitorAppPresentation.of(processName: $0, path: entry.processPath)?.title ?? $0 }
    }

    private static func isWebContent(_ entry: InsightsLogEntry) -> Bool {
        entry.appName != nil && WebContentProcess.matches(processName: entry.appName, path: entry.processPath)
    }

    /// Who decided, short enough for a row. Nil where the icon says it all.
    static func reason(_ entry: InsightsLogEntry) -> String? {
        switch entry.cause {
        case .blocklist:
            guard let first = entry.blocklists.first else { return String(localized: "Blocklist") }
            let more = entry.blocklists.count - 1
            return more > 0 ? String(localized: "\(first) and \(more) more") : first
        case .rule: return entry.detail.map { String(localized: "Your rule \($0)") } ?? String(localized: "Your rule")
        case .mode: return String(localized: "Silent Deny")
        case .alert: return String(localized: "Denied in an alert")
        case .privateAddress: return String(localized: "DNS rebind protection")
        case .unanswered: return String(localized: "No answer")
        case nil:
            switch entry.status {
            case .blocked: return entry.kind == .group ? nil : String(localized: "Blocked")
            case .unfiltered: return String(localized: "Not filtered")
            default: return nil
            }
        }
    }

    /// Everything known about the selected line.
    static func details(_ entry: InsightsLogEntry) -> String {
        var parts: [String] = []
        if entry.kind != .group { parts.append(appTitle(entry) ?? String(localized: "Name lookup")) }
        let time = entry.time.formatted(date: .abbreviated, time: .standard)
        parts.append(entry.kind == .group ? String(localized: "Last seen \(time)") : time)
        if let ip = entry.remoteIP, ip != entry.destination { parts.append(ip) }
        switch entry.cause {
        case .blocklist:
            let lists = entry.blocklists.isEmpty ? String(localized: "Blocklist") : entry.blocklists.formatted(.list(type: .and))
            parts.append(String(localized: "Blocked by \(lists)"))
            if let listed = entry.detail { parts.append(String(localized: "Listed as \(listed)")) }
        case .privateAddress:
            parts.append(String(localized: "DNS rebind protection"))
            if let address = entry.detail { parts.append(String(localized: "Points to \(address)")) }
        default:
            if let reason = reason(entry) { parts.append(reason) }
        }
        if let target = entry.target { parts.append(String(localized: "Leads to \(target)")) }
        return parts.joined(separator: " \u{00B7} ")
    }

    // MARK: Actions

    private var selected: InsightsLogEntry? { model.rows.first { $0.id == selection } }

    /// Same height with and without a selection, so nothing moves.
    @ViewBuilder private var footer: some View {
        if model.hasMore {
            HStack {
                if InsightsPaging.isAtLimit(loaded: model.rows.count) {
                    Text("This is as far as one screen goes. Search or filter to find older ones.")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Button("Load more") { model.loadMore(helper: state.helper) }
                        .controlSize(.small).disabled(model.isLoading)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12).padding(.vertical, 6)
        }
        Divider()
        HStack(spacing: 8) {
            if let entry = selected {
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.destination).font(.callout.weight(.semibold))
                        .lineLimit(1).truncationMode(.middle).help(entry.destination)
                    Text(Self.details(entry)).font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).help(Self.details(entry))
                }
                .textSelection(.enabled)
            } else {
                Text("Select a line to see why it was blocked, or to allow or block it. The log goes back 14 days.")
                    .font(.callout).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 8)
            if let entry = selected { quickAction(entry).fixedSize() }
            Button("New Rule\u{2026}") { if let entry = selected { onNewRule(entry) } }
                .fixedSize().disabled(selected == nil)
                .help(selected == nil ? "Select a line first." : "Make a rule for the selected name, already filled in.")
        }
        .controlSize(.small)
        .padding(.horizontal, 12).frame(height: 58)
        .background(.bar)
    }

    /// One click for the opposite of what happened, where one rule for the
    /// exact name does it. Anything else starts from New Rule.
    @ViewBuilder private func quickAction(_ entry: InsightsLogEntry) -> some View {
        if entry.canAllowAnyway {
            let rule = Self.allowRule(entry)
            Button("Allow Anyway") { onAdd(rule) }
                .disabled(!state.helperConnected || Self.hasSameRule(rule, in: state.rules))
                .help("Add a rule that lets every app reach \(entry.blockedName) anyway.")
        } else if let rule = Self.blockRule(entry, profile: state.activeProfile) {
            Button { onAdd(rule) } label: {
                // Named after the process the rule is for: a rule made from a
                // helper's row doesn't cover the rest of its app.
                if let app = rule.isWebContent ? WebContentProcess.inlineName : rule.processName {
                    Text("Block for \(app)")
                } else {
                    Text("Block for every app")
                }
            }
            .help(rule.isWebContent ? WebContentProcess.explanation : "")
            .disabled(!state.helperConnected || Self.hasSameRule(rule, in: state.rules))
        }
    }

    static func allowRule(_ entry: InsightsLogEntry) -> Rule {
        BlocklistDomain.allowAnywayRule(for: entry.blockedName,
                                        listName: entry.cause == .privateAddress ? "DNS rebind protection"
                                            : entry.blocklists.isEmpty ? "a blocklist" : entry.blocklists.joined(separator: ", "))
    }

    /// Only for something that got through under a known name: an address is
    /// often shared, so blocking one is left to New Rule.
    static func blockRule(_ entry: InsightsLogEntry, profile: String) -> Rule? {
        guard entry.decisions.blocked == 0, PFHostValidator.kind(for: entry.destination) == .hostname else { return nil }
        let proposal = InsightsProposedRule(appIdentity: entry.processBundleId ?? entry.processPath ?? "",
                                            appDisplayName: entry.appName ?? "",
                                            processBundleId: entry.processBundleId, processPath: entry.processPath,
                                            domain: entry.destination, remoteIP: nil,
                                            connectionCount: entry.count, otherAppCount: 0, lastSeen: entry.time)
        var rule = entry.appName == nil ? proposal.widenedRule(profile: profile) : proposal.rule(profile: profile)
        rule?.notes = "Added from the Insights log."
        return rule
    }

    /// The rule is there already, so the button has done its work.
    static func hasSameRule(_ rule: Rule, in rules: [Rule]) -> Bool {
        rules.contains {
            $0.enabled && $0.direction != .incoming && $0.action == rule.action && $0.remoteHost == rule.remoteHost
                && $0.processName == rule.processName && $0.processPath == rule.processPath
                && $0.processBundleId == rule.processBundleId && $0.remotePort == nil
                && ($0.expiresAt.map { $0 > Date() } ?? true)
        }
    }

    @ViewBuilder private func contextMenu(_ entry: InsightsLogEntry) -> some View {
        quickAction(entry)
        Button("New Rule\u{2026}") { onNewRule(entry) }
        Divider()
        CopyMenuItem(title: "Copy Destination", value: entry.destination)
        CopyMenuItem(title: "Copy IP Address", value: entry.remoteIP)
    }
}

@MainActor
final class InsightsLogModel: ObservableObject {
    @Published var filter = InsightsLogFilter(groupedByName: InsightsDemoData.logGrouped)
    @Published private(set) var rows: [InsightsLogEntry] = []
    @Published private(set) var hasMore = false
    @Published private(set) var isLoading = false
    @Published private(set) var errorMessage: String?

    private enum List: Hashable { case log }
    private var windows = InsightsPageWindows<List>()
    private var gate = InsightsReplyGate()
    private var waiting: Task<Void, Never>?
    /// What the rows on screen were read with; their next page uses the same.
    private var seconds: TimeInterval = 0
    private var loadedFilter = InsightsLogFilter()

    /// Reads the first page. `delay` lets someone finish typing first.
    func load(helper: HelperClient, seconds: TimeInterval, filter: InsightsLogFilter, after delay: TimeInterval) {
        waiting?.cancel()
        waiting = Task { [weak self] in
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            guard !Task.isCancelled, let self else { return }
            self.seconds = seconds
            self.loadedFilter = filter
            if let search = filter.search?.trimmingCharacters(in: .whitespacesAndNewlines), !search.isEmpty {
                self.loadedFilter.searchFindsWebContent = WebContentProcess.title.localizedCaseInsensitiveContains(search)
            }
            self.gate.restart()
            self.page(at: 0, helper: helper)
        }
    }

    func loadMore(helper: HelperClient) {
        guard !isLoading else { return }
        page(at: rows.count, helper: helper)
    }

    private func page(at offset: Int, helper: HelperClient) {
        guard InsightsPaging.allowsPage(at: offset) else { return }
        if InsightsDemoData.isEnabled {
            rows = InsightsDemoData.log(loadedFilter)
            return
        }
        let window = windows.window(for: .log, offset: offset, range: seconds)
        let request = InsightsQuery(kind: .log, since: window.since, until: window.until,
                                    limit: InsightsPaging.pageSize, offset: offset,
                                    recordedThrough: window.recordedThrough,
                                    namesRecordedThrough: window.namesRecordedThrough, log: loadedFilter)
        isLoading = true
        let ticket = gate.ticket
        helper.insightsReport(request) { [weak self] report, error in
            guard let self, self.gate.accepts(ticket) else { return }
            self.isLoading = false
            guard let report else {
                self.errorMessage = error ?? String(localized: "The helper didn't answer.")
                // The message takes the list's place, so no hidden line stays
                // selected under it.
                self.rows = []
                self.hasMore = false
                return
            }
            self.errorMessage = nil
            self.windows.pin(.log, from: report, for: request)
            self.rows = offset == 0 ? report.log : InsightsPageWindows<List>.appending(report.log, to: self.rows)
            self.hasMore = report.hasMore
        }
    }
}
