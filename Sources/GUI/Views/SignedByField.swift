import AppKit
import SwiftUI

/// The rule details' "Signed by" row (#406): the developer's name when an app
/// signed by the rule's team is on this Mac ("Google LLC"), with the team id
/// as its tooltip and in its context menu; otherwise "Apple", "Team <id>" or
/// "Not known yet", as before.
struct SignedByField: View {
    let team: String?
    let bundleId: String
    let processPath: String?

    /// The last name found, with the team it belongs to. It is only shown
    /// while the row still shows that team, so a lookup that finishes after
    /// the selection moved on can never put one developer's name on another
    /// team's rule, and a rule of the same team shows its name at once.
    @State private var found: (team: String, name: String)?

    private var developer: String? { Self.shownName(found, for: team) }

    /// The name to show for `team`: only one found for that same team.
    static func shownName(_ found: (team: String, name: String)?, for team: String?) -> String? {
        guard let found, let team, found.team == team else { return nil }
        return found.name
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("Signed by")
            Spacer(minLength: 8)
            if let developer, let team {
                CopyableValue(
                    value: developer,
                    help: RuleSigningTeam.label(team) + "\n" + String(localized: "Copy \(developer)")
                )
                .contextMenu {
                    Button("Copy Name") { copy(developer) }
                    Button("Copy Team ID") { copy(team) }
                }
            } else {
                CopyableValue(value: RuleSigningTeam.label(team))
            }
        }
        .task(id: LookupKey(team: team, bundleId: bundleId, processPath: processPath)) {
            guard let team, DeveloperName.isTeamId(team) else { return }
            let candidates = Self.candidatePaths(bundleId: bundleId, processPath: processPath)
            let name = await DeveloperNameCache.shared.name(team: team, candidates: candidates)
            guard !Task.isCancelled, let name else { return }
            found = (team, name)
        }
    }

    private struct LookupKey: Hashable {
        let team: String?
        let bundleId: String
        let processPath: String?
    }

    /// Where code signed by the team may be: the rule's own path first (a
    /// helper tool may be signed by another team than the app around it), then
    /// the app around it, then every copy of the bundle id Launch Services
    /// knows. Each one is only believed if its signature is the team's
    /// (`DeveloperName`).
    @MainActor
    static func candidatePaths(bundleId: String, processPath: String?) -> [String] {
        var paths: [String] = []
        if let path = processPath, !path.isEmpty {
            paths.append(path)
            if !path.hasSuffix(".app"), let app = CodeSigningIdentity.enclosingAppPath(forExecutablePath: path) {
                paths.append(app)
            }
        }
        if #available(macOS 12.0, *) {
            paths += NSWorkspace.shared.urlsForApplications(withBundleIdentifier: bundleId).map(\.path)
        }
        var seen = Set<String>()
        return Array(paths.filter { seen.insert($0).inserted }.prefix(DeveloperNameCache.maxCandidates))
    }

    private func copy(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }
}

/// Developer names already read, by team. A team's name is the same on every
/// app it signs, so one lookup serves all its rules. Only names found are
/// kept: an app installed later is found the next time the rule is shown.
actor DeveloperNameCache {
    static let shared = DeveloperNameCache()
    /// Teams kept; a real rule set names far fewer.
    static let maxTeams = 256
    /// Paths checked per lookup.
    static let maxCandidates = 8

    private var names: [String: String] = [:]
    private let lookup: @Sendable (String, String) -> String?

    init(lookup: @escaping @Sendable (String, String) -> String? = { DeveloperName.name(team: $0, codeAt: $1) }) {
        self.lookup = lookup
    }

    func name(team: String, candidates: [String]) async -> String? {
        if let known = names[team] { return known }
        for path in candidates.prefix(Self.maxCandidates) {
            guard !Task.isCancelled else { return nil }
            if let found = lookup(team, path) {
                if names.count >= Self.maxTeams { names.removeAll(keepingCapacity: true) }
                names[team] = found
                return found
            }
        }
        return nil
    }
}
