import Foundation

extension PublicSuffixList {
    /// The list shipped in the app bundle, read once on first use. Nil when
    /// the file is missing or unreadable: the alert then offers no domain
    /// level at all. An empty list must never stand in for it, because with no
    /// rules every name's top level alone is the suffix, and `amazonaws.com`
    /// or `github.io` would be offered as if one owner had them.
    static let bundled: PublicSuffixList? = {
        guard let url = Bundle.main.url(forResource: "public_suffix_list", withExtension: "dat"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return PublicSuffixList(text: text)
    }()
}
