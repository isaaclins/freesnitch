import Foundation

/// What a user changed about a blocklist, kept apart from what the source says.
///
/// A downloaded list is replaced wholesale on every refresh, so an edit written
/// into the downloaded copy would live until the next refresh and then vanish
/// without a word. The edits are therefore stored beside the list and reapplied
/// after every download: effective = downloaded, plus `added`, minus `removed`
/// (#97). That also makes "reset to what shipped" a single deletion rather than
/// a second download of the original.
///
/// A list with no source URL is entirely `added`: that is what a hand-written
/// list is.
public struct BlocklistEdits: Codable, Sendable, Equatable {
    public var added: [String]
    public var removed: [String]

    /// A hand-edited list is a hand-sized thing. The cap is what keeps one
    /// command inside the transport's byte limit and one list out of the
    /// territory where this feature would need a different design.
    public static let maximumEntries = 2_000

    public init(added: [String] = [], removed: [String] = []) {
        self.added = added
        self.removed = removed
    }

    public var isEmpty: Bool { added.isEmpty && removed.isEmpty }

    /// What a list blocks: what its source carried, plus `added`, minus `removed`.
    public func applied(to source: Set<String>) -> Set<String> {
        var set = source
        set.formUnion(added)
        set.subtract(removed)
        return set
    }
}

/// One place that decides what a blocklist entry is.
///
/// The helper's parser accepts whole hosts files; this accepts one name typed
/// by a person, or `*.` and a name for its subdomains only, and rejects
/// anything that would silently never match, like a `*` anywhere else.
public enum BlocklistDomain {
    public static let maximumLength = 253

    /// Returns the normalised name, or nil when it is not one.
    public static func normalise(_ raw: String) -> String? {
        var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return nil }
        // A pasted URL is a common and harmless mistake, so the host is taken
        // out of it rather than refused.
        if let range = host.range(of: "://") { host = String(host[range.upperBound...]) }
        if let slash = host.firstIndex(of: "/") { host = String(host[..<slash]) }
        if let colon = host.firstIndex(of: ":") { host = String(host[..<colon]) }
        // Downloaded lists carry `*.example.org` entries, and removing one has
        // to name exactly that entry, not example.org (#866).
        let wildcard = host.hasPrefix("*.") ? "*." : ""
        host.removeFirst(wildcard.count)
        while host.hasPrefix(".") { host.removeFirst() }
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty, host.utf8.count <= maximumLength else { return nil }
        // A bare label is no entry, but "*.zip" names everything below zip.
        guard host.contains(".") || !wildcard.isEmpty else { return nil }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-_")
        guard host.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        guard host != "localhost", host != "broadcasthost" else { return nil }
        return wildcard + host
    }

    /// Normalises a block of typed or pasted text into distinct names, keeping
    /// the order they were written in.
    public static func normaliseAll<S: Sequence>(_ raw: S) -> [String] where S.Element == String {
        var seen: Set<String> = []
        var out: [String] = []
        for line in raw {
            guard let host = normalise(line) else { continue }
            guard seen.insert(host).inserted else { continue }
            out.append(host)
        }
        return out
    }

    public static func normaliseText(_ text: String) -> [String] {
        normaliseAll(text.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == " " }).map(String.init))
    }
}

extension BlocklistDomain {
    /// The rule "Allow Anyway" adds for one name on a list: an ordinary allow
    /// rule with a high priority, in every profile, that says in its notes
    /// where it came from. The DNS proxy lets a name through its blocklist
    /// whenever an enabled rule like this covers the lookup, even if a broader
    /// allow decided it first (#217). It names the exact host, so subdomains
    /// of a listed name stay blocked. For a `*.example.org` entry it covers
    /// example.org and every name below it, as in any rule (#199).
    public static func allowAnywayRule(for domain: String, listName: String) -> Rule {
        Rule(processName: nil,
             remoteHost: domain,
             direction: .outgoing,
             action: .allow,
             scope: .domain,
             priority: 90,
             profile: Profile.alwaysName,
             notes: "Allowed despite \(listName).",
             enabled: true)
    }
}
