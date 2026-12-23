import SwiftUI

/// One blocklist, opened from Profiles: what is on it, a search of its own,
/// and the two things to do about a wrong name, allow it anyway or take it off
/// the list. This used to be a second kind of content on the Rules page (#874).
struct BlocklistNamesSheet: View {
    @EnvironmentObject var state: AppState
    @ObservedObject private var profileClient = ProfileClient.shared
    @Environment(\.dismiss) private var dismiss
    /// The list as it was when the sheet opened. `current` follows the helper.
    let opened: BlocklistInfo
    /// Moved by the Find command.
    let searchFocusToken: Int
    @State private var searchText = ""
    /// What the pane below shows, which is the matches while a search is
    /// running, so the header and the footer agree (#135).
    @State private var matchCount: Int?
    @State private var editing: BlocklistInfo?
    @State private var addedRuleFor: String?
    @State private var errorTitle = ""
    @State private var errorMessage = ""
    @State private var showingError = false

    private var current: BlocklistInfo {
        profileClient.snapshot?.blocklists.first { $0.id == opened.id } ?? opened
    }

    var body: some View {
        VStack(spacing: 0) {
            PaneHeader(current.name, count: matchCount ?? current.entryCount) {
                PaneSearchField(text: $searchText,
                                placeholder: String(localized: "Search \(current.name)"),
                                focusToken: searchFocusToken)
                    .frame(width: 220, height: 22)
                    .accessibilityLabel("Search this blocklist")
            }
            Divider()
            BlocklistEntriesView(blocklist: current,
                                 searchText: searchText,
                                 onAllow: allowAnyway,
                                 onRemoveEntry: remove,
                                 onCountChange: { matchCount = $0 })
            Divider()
            HStack(spacing: 8) {
                Button("Edit\u{2026}") { editing = current }
                    .disabled(!profileClient.isAvailable)
                if let addedRuleFor {
                    Label("Added a rule that allows \(addedRuleFor).", systemImage: "checkmark.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(width: 620, height: 520)
        .onChange(of: searchText) { _ in matchCount = nil }
        .sheet(item: $editing) { BlocklistEditorView(blocklist: $0) }
        .alert(errorTitle, isPresented: $showingError) {
            Button("OK", role: .cancel) { showingError = false }
        } message: {
            Text(errorMessage)
        }
    }

    /// One name allowed even though a list carries it. It is an ordinary allow
    /// rule with a high priority, and its notes say where it came from.
    private func allowAnyway(_ domain: String) {
        addedRuleFor = nil
        state.helper.addRule(BlocklistDomain.allowAnywayRule(for: domain, listName: current.name)) { ok, message in
            guard ok else {
                showError(String(localized: "Could not add the rule"),
                          message ?? String(localized: "The helper rejected it and did not say why."))
                return
            }
            addedRuleFor = domain
            state.refreshRules()
        }
    }

    /// The helper can refuse this, for example once the list holds as many hand
    /// edits as it can keep. The name is then still on the list (#221).
    private func remove(_ domain: String) {
        let name = current.name
        profileClient.removeBlocklistEntries(opened.id, domains: [domain]) { ok, message in
            guard !ok else { return }
            showError(String(localized: "Could not remove \(domain) from \(name)"),
                      message ?? String(localized: "The helper rejected the change and did not say why."))
        }
    }

    private func showError(_ title: String, _ detail: String) {
        errorTitle = title
        errorMessage = detail
        showingError = true
    }
}
