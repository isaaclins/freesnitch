import SwiftUI

/// Adding a list of your own, and changing any list, including the ones that
/// shipped with the app (#97).
///
/// A blocklist used to be something FreeFirewall handed you: twelve sources, on
/// or off, take it or leave it. One wrong name on one of them and the only
/// remedy was to switch the whole list off. This is the editor: a name, a
/// source that can be a URL or nothing at all, and the entries themselves,
/// which can be added to and taken away from.
///
/// Edits are stored beside the list rather than inside it, so a refresh of the
/// source cannot silently undo them, and Reset puts the list back to exactly
/// what its source says.
struct BlocklistEditorView: View {
    @ObservedObject private var profileClient = ProfileClient.shared
    @Environment(\.dismiss) private var dismiss

    /// The list being edited, or nil when creating one.
    var blocklist: BlocklistInfo?

    @State private var name = ""
    @State private var sourceKind: SourceKind = .url
    @State private var url = ""
    @State private var entryText = ""
    @State private var newEntries = ""
    @State private var errorMessage: String?
    @State private var showingResetConfirmation = false
    /// True from the moment the helper is asked until it answers. The sheet
    /// used to close on the way out, so a refusal landed in a published error
    /// that only the Profiles page renders, behind whatever is open on top of
    /// it (#135).
    @State private var isSaving = false
    /// The name the list at `url` gives itself (#856). It fills the Name field
    /// only while that field is empty or still holds the last one filled in,
    /// so a name the user typed is never replaced.
    @State private var filledName = ""
    @State private var titleLookup: Task<Void, Never>?
    @State private var isReadingTitle = false
    /// The last address read, so leaving its field doesn't read it again.
    @State private var readSource: URL?
    @FocusState private var focusedField: Field?

    private enum Field { case name, url }

    enum SourceKind: String, CaseIterable, Identifiable {
        case url
        case typed
        var id: String { rawValue }
        var title: String {
            switch self {
            case .url: return String(localized: "Download from a URL")
            case .typed: return String(localized: "Type the entries")
            }
        }
    }

    private var isCreating: Bool { blocklist == nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isCreating ? "Add Blocklist" : "Edit \(blocklist?.name ?? String(localized: "Blocklist"))")
                .font(.headline)
            Form {
                if !isCreating {
                    Section {
                        TextField("Name", text: $name)
                    }
                }
                if isCreating {
                    Section {
                        Picker("Source", selection: $sourceKind) {
                            ForEach(SourceKind.allCases) { kind in
                                Text(kind.title).tag(kind)
                            }
                        }
                        .pickerStyle(.radioGroup)
                        if sourceKind == .url {
                            // A label, not only a placeholder: VoiceOver read the
                            // sample address as the field's name, as a link.
                            TextField("URL", text: $url,
                                      prompt: Text(verbatim: "https://example.org/hosts.txt"))
                                .focused($focusedField, equals: .url)
                            // Has to match what `BlocklistManager.parse` reads (#857).
                            // A plain String, so the samples are not read as Markdown.
                            Text(String(localized: "Reads one name per line, hosts files and ||example.org^ (AdBlock). Subdomains are blocked too. Wildcards like *.example.org have no effect."))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            entriesEditor(text: $entryText,
                                          caption: "One name per line. FreeFirewall keeps these itself; nothing is downloaded.")
                        }
                    }
                    // Below the source, because the source can fill it in.
                    Section {
                        TextField("Name", text: $name,
                                  prompt: sourceKind == .url && errorMessage == nil ? Text("From the list's title") : nil)
                            .focused($focusedField, equals: .name)
                    }
                } else {
                    Section {
                        if hasSource {
                            TextField("Source", text: $url)
                            Text("Refreshing re-downloads this source. Your own additions and removals are kept.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            LabeledContent("Source", value: String(localized: "Typed by you"))
                        }
                    }
                    Section("Add entries") {
                        entriesEditor(text: $newEntries,
                                      caption: "One name per line. These stay on the list through every refresh.")
                    }
                    Section {
                        Button("Reset to what shipped", role: .destructive) {
                            showingResetConfirmation = true
                        }
                        .disabled(!profileClient.isAvailable)
                        Text("Removes your additions and restores anything you deleted, at the next refresh.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
            if let errorMessage {
                Text(errorMessage)
                    .font(.callout)
                    .foregroundStyle(Color.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if isReadingTitle {
                    ProgressView()
                        .controlSize(.small)
                    Text("Reading the list's title\u{2026}")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if isSaving {
                    ProgressView()
                        .controlSize(.small)
                    Text("Waiting for the helper\u{2026}")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if !profileClient.isAvailable {
                    Text("Approve the FreeFirewall helper to change blocklists.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSaving)
                Button(isCreating ? "Add" : "Save") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSaving
                              || !profileClient.isAvailable
                              || (cleanName.isEmpty && !canReadTitle))
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear { load() }
        .onDisappear { titleLookup?.cancel() }
        .onChange(of: url) { [url] newURL in urlChanged(from: url, to: newURL) }
        .onChange(of: focusedField) { [focusedField] newField in
            if focusedField == .url, newField != .url { readTitle() }
        }
        .onChange(of: sourceKind) { _ in
            errorMessage = nil
            forgetFilledName()
        }
        .onChange(of: name) { newName in
            // The user is typing a name after all: they finish it and press
            // Add themselves, so a lookup must not add the list halfway.
            if isReadingTitle, !newName.isEmpty { stopReadingTitle() }
            // A message asking for a name is answered by typing one.
            if isCreating { errorMessage = nil }
        }
        .confirmationDialog("Reset \(blocklist?.name ?? String(localized: "this list"))?",
                            isPresented: $showingResetConfirmation,
                            titleVisibility: .visible) {
            Button("Reset", role: .destructive) {
                guard let blocklist else { return }
                isSaving = true
                profileClient.resetBlocklistEntries(blocklist.id) { ok, message in
                    finish(ok, message)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Your additions and removals for this list are forgotten. The list goes back to exactly what its source says.")
        }
    }

    private var cleanName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Whether Add can still get a name when the field is empty.
    private var canReadTitle: Bool {
        isCreating && sourceKind == .url && !url.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private var hasSource: Bool {
        !(blocklist?.url ?? "").trimmingCharacters(in: .whitespaces).isEmpty
    }

    private func entriesEditor(text: Binding<String>, caption: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            TextEditor(text: text)
                .font(.body.monospaced())
                .frame(height: 120)
                .accessibilityLabel("Entries")
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .strokeBorder(Color(nsColor: .separatorColor))
                )
            Text(caption)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func load() {
        guard let blocklist else { return }
        name = blocklist.name
        url = blocklist.url
    }

    /// A pasted address arrives in one step and is complete, so it is read at
    /// once. A typed one is read when the user leaves the field or presses
    /// Add, so no half-typed host is ever contacted.
    private func urlChanged(from old: String, to new: String) {
        guard isCreating else { return }
        errorMessage = nil
        forgetFilledName()
        if BlocklistTitle.isPaste(from: old, to: new) { readTitle() }
    }

    private func stopReadingTitle() {
        titleLookup?.cancel()
        titleLookup = nil
        isReadingTitle = false
    }

    /// Stops a running lookup and takes back a name that came from another
    /// address.
    private func forgetFilledName() {
        stopReadingTitle()
        readSource = nil
        if !filledName.isEmpty, name == filledName { name = "" }
        filledName = ""
    }

    /// Reads the list's title into an empty Name field, or says why there is
    /// none. `thenAdd` is Add waiting for that name.
    private func readTitle(thenAdd: Bool = false) {
        guard isCreating, sourceKind == .url, !isSaving, cleanName.isEmpty,
              let source = try? BlocklistURLValidator.validate(url.trimmingCharacters(in: .whitespaces)) else { return }
        // Leaving the field asks for what is already here or on its way. Add
        // asks again, because the first try may have failed.
        if !thenAdd, titleLookup != nil || readSource == source { return }
        titleLookup?.cancel()
        isReadingTitle = true
        titleLookup = Task { @MainActor in
            let result = await BlocklistTitle.fetch(from: source)
            guard !Task.isCancelled else { return }
            titleLookup = nil
            isReadingTitle = false
            readSource = source
            switch result {
            case .title(let title):
                if cleanName.isEmpty {
                    name = title
                    filledName = title
                }
                if thenAdd { create(named: cleanName) }
            case .untitled:
                errorMessage = String(localized: "This list doesn't say what it's called. Type a name for it.")
                // After a paste the user may still be in the address.
                if thenAdd { focusedField = .name }
            case .unreadable:
                errorMessage = String(localized: "This address couldn't be read. Check it, or type a name to add the list anyway.")
            }
        }
    }

    /// One request per change, each waiting for the helper before the next one
    /// is sent, and the sheet stays up until the last of them answers.
    private typealias Step = (@escaping (Bool, String?) -> Void) -> Void

    private func save() {
        errorMessage = nil
        if let blocklist {
            saveEdits(to: blocklist, named: cleanName)
        } else {
            create(named: cleanName)
        }
    }

    private func create(named cleanName: String) {
        switch sourceKind {
        case .url:
            let trimmedURL = url.trimmingCharacters(in: .whitespaces)
            do {
                _ = try BlocklistURLValidator.validate(trimmedURL)
            } catch {
                errorMessage = error.localizedDescription
                return
            }
            guard !cleanName.isEmpty else {
                readTitle(thenAdd: true)
                return
            }
            stopReadingTitle()
            isSaving = true
            profileClient.addCustomBlocklist(name: cleanName, url: trimmedURL, profileName: nil) { ok, message in
                finish(ok, message)
            }
        case .typed:
            let domains = BlocklistDomain.normaliseText(entryText)
            guard !domains.isEmpty else {
                errorMessage = String(localized: "None of those lines is a domain name.")
                return
            }
            isSaving = true
            profileClient.addLocalBlocklist(name: cleanName, domains: domains, profileName: nil) { ok, message in
                finish(ok, message)
            }
        }
    }

    private func saveEdits(to blocklist: BlocklistInfo, named cleanName: String) {
        var steps: [Step] = []
        if cleanName != blocklist.name {
            steps.append { done in profileClient.renameBlocklist(blocklist.id, name: cleanName, completion: done) }
        }
        let trimmedURL = url.trimmingCharacters(in: .whitespaces)
        if hasSource, trimmedURL != blocklist.url {
            do {
                _ = try BlocklistURLValidator.validate(trimmedURL)
            } catch {
                errorMessage = error.localizedDescription
                return
            }
            steps.append { done in profileClient.updateBlocklistURL(blocklist.id, url: trimmedURL, completion: done) }
        }
        if !newEntries.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let domains = BlocklistDomain.normaliseText(newEntries)
            guard !domains.isEmpty else {
                errorMessage = String(localized: "None of those lines is a domain name.")
                return
            }
            steps.append { done in profileClient.addBlocklistEntries(blocklist.id, domains: domains, completion: done) }
        }
        guard !steps.isEmpty else {
            dismiss()
            return
        }
        isSaving = true
        run(steps, from: 0)
    }

    private func run(_ steps: [Step], from index: Int) {
        guard index < steps.count else {
            finish(true, nil)
            return
        }
        let step = steps[index]
        step { ok, message in
            guard ok else {
                finish(false, message)
                return
            }
            run(steps, from: index + 1)
        }
    }

    private func finish(_ ok: Bool, _ message: String?) {
        isSaving = false
        guard ok else {
            errorMessage = message ?? String(localized: "The helper refused the change and did not say why.")
            return
        }
        dismiss()
    }
}
