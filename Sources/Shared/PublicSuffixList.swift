import Foundation

/// Mozilla's Public Suffix List (Resources/public_suffix_list.dat): the names
/// under which anyone can register their own, such as `com`, `co.uk`,
/// `github.io` or an S3 endpoint.
///
/// A connection alert offers to remember an answer for a domain and its
/// subdomains, at any level from the host down to its registrable domain. The
/// list is where those levels stop, so one click can never cover a name that
/// many owners share. Both the ICANN and the private sections count.
///
/// Matching follows https://github.com/publicsuffix/list/wiki/Format: the
/// longest matching rule wins, an exception rule (`!www.ck`) wins over every
/// other, a wildcard (`*.ck`) matches one label, and with no match the top
/// level alone is the suffix.
public struct PublicSuffixList: Sendable {
    private var rules: Set<String> = []
    private var wildcards: Set<String> = []
    private var exceptions: Set<String> = []

    /// Reads the list's text format: one rule per line, comments start with
    /// `//`, and only the text up to the first whitespace counts. Rules with
    /// non-ASCII labels are stored in their `xn--` form, the form DNS reports.
    public init(text: String) {
        for line in text.split(whereSeparator: \.isNewline) {
            guard let token = line.split(whereSeparator: \.isWhitespace).first,
                  !token.hasPrefix("//") else { continue }
            var rule = String(token)
            if rule.hasPrefix("!") {
                rule.removeFirst()
                exceptions.insert(Self.asciiName(rule))
            } else if rule.hasPrefix("*.") {
                rule.removeFirst(2)
                wildcards.insert(Self.asciiName(rule))
            } else {
                rules.insert(Self.asciiName(rule))
            }
        }
    }

    /// The name one level below the public suffix, which its owner registered:
    /// `example.com` for `api.cdn.example.com`, `bbc.co.uk` for
    /// `news.bbc.co.uk`. Nil for a public suffix itself, a single label, an IP
    /// address, or a name that is not a valid host name.
    ///
    /// Names come back in the host's own form (lowercased): a Unicode host
    /// gives Unicode levels, an `xn--` host gives `xn--` levels, so a level is
    /// always a parent of the host as written and a rule for it matches the
    /// names the flow reports.
    public func registrableDomain(of host: String) -> String? {
        guard let (labels, written) = Self.labels(of: host) else { return nil }
        let suffixCount = publicSuffixLabelCount(labels)
        guard labels.count > suffixCount else { return nil }
        return written.suffix(suffixCount + 1).joined(separator: ".")
    }

    /// The domains an answer for `host` can cover with their subdomains,
    /// nearest first: every parent of the host down to its registrable domain,
    /// or the host itself when it is its registrable domain. Empty when the
    /// host has no registrable domain.
    public func domainLevels(of host: String) -> [String] {
        guard let (labels, written) = Self.labels(of: host),
              let registrable = registrableDomain(of: host) else { return [] }
        let registrableCount = registrable.split(separator: ".").count
        guard labels.count > registrableCount else { return [registrable] }
        return (1...(labels.count - registrableCount)).map { dropped in
            written.dropFirst(dropped).joined(separator: ".")
        }
    }

    /// The level of `host` a typed name stands for, in the host's own form,
    /// or nil when it is not one of `domainLevels(of:)`. Case, a final root
    /// dot and `xn--` versus Unicode spelling do not matter; anything else
    /// does, so `co.uk`, `github.io`, an unrelated name or a name that only
    /// ends in the same letters (`ample.com` for `example.com`) is never one.
    public func domainLevel(matching typed: String, of host: String) -> String? {
        let wanted = Self.asciiName(lowercasedHostName(typed.trimmingCharacters(in: .whitespaces)))
        guard !wanted.isEmpty else { return nil }
        return domainLevels(of: host).first { Self.asciiName($0) == wanted }
    }

    /// How many of the trailing labels are the public suffix.
    private func publicSuffixLabelCount(_ labels: [String]) -> Int {
        // An exception names a registrable domain: its suffix is everything
        // but its first label. It wins over every other rule.
        for start in labels.indices {
            if exceptions.contains(labels[start...].joined(separator: ".")) {
                return labels.count - start - 1
            }
        }
        // Longest first, so the first match is the prevailing rule.
        for start in labels.indices {
            let candidate = labels[start...].joined(separator: ".")
            if rules.contains(candidate) { return labels.count - start }
            if start + 1 < labels.count,
               wildcards.contains(labels[(start + 1)...].joined(separator: ".")) {
                return labels.count - start
            }
        }
        return 1
    }

    /// The labels of a host name as DNS compares them (`xn--` form) and as
    /// written (lowercased), or nil for an address or a name with an empty
    /// label.
    private static func labels(of host: String) -> (ascii: [String], written: [String])? {
        let name = lowercasedHostName(host)
        guard !name.isEmpty, !isAddress(name) else { return nil }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.allSatisfy({ !$0.isEmpty }) else { return nil }
        return (labels.map(asciiLabel), labels)
    }

    private static func isAddress(_ text: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, text, &v4) == 1 || inet_pton(AF_INET6, text, &v6) == 1
    }

    /// The `xn--` form of a dotted name, lowercased.
    public static func asciiName(_ name: String) -> String {
        name.lowercased()
            .split(separator: ".", omittingEmptySubsequences: false)
            .map { asciiLabel(String($0)) }
            .joined(separator: ".")
    }

    private static func asciiLabel(_ label: String) -> String {
        guard label.unicodeScalars.contains(where: { !$0.isASCII }) else { return label }
        return "xn--" + Punycode.encode(label)
    }
}

/// RFC 3492 Punycode, encoding only: the list's non-ASCII rules are turned
/// into the `xn--` labels DNS carries. Input is expected lowercased.
public enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700
    private static let initialBias = 72, initialN = 128

    public static func encode(_ input: String) -> String {
        let scalars = input.unicodeScalars.map { Int($0.value) }
        var output = scalars.filter { $0 < 0x80 }.map { Character(UnicodeScalar(UInt8($0))) }
        let basicCount = output.count
        var handled = basicCount
        if basicCount > 0 { output.append("-") }

        var n = initialN, delta = 0, bias = initialBias
        while handled < scalars.count {
            let m = scalars.filter { $0 >= n }.min()!
            delta += (m - n) * (handled + 1)
            n = m
            for c in scalars {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                        if q < t { break }
                        output.append(digit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(digit(q))
                    bias = adapt(delta, handled + 1, handled == basicCount)
                    delta = 0
                    handled += 1
                }
            }
            delta += 1
            n += 1
        }
        return String(output)
    }

    private static func digit(_ d: Int) -> Character {
        Character(UnicodeScalar(UInt8(d < 26 ? d + 97 : d + 22)))
    }

    private static func adapt(_ delta: Int, _ count: Int, _ first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / count
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}

extension PublicSuffixList {
    /// The list shipped in the app bundle, read once on first use. The app
    /// finds it in its own resources; the helper and the command line tool,
    /// which live inside the same bundle, find it there too, so all three
    /// offer and accept the same domain levels.
    ///
    /// Nil when the file is missing or unreadable: then no domain level is
    /// offered or accepted at all. An empty list must never stand in for it,
    /// because with no rules every name's top level alone is the suffix, and
    /// `amazonaws.com` or `github.io` would be treated as if one owner had
    /// them.
    public static let bundled: PublicSuffixList? = {
        let candidates = [
            Bundle.main.url(forResource: "public_suffix_list", withExtension: "dat"),
            AppBundleIdentity.containingAppURL?
                .appendingPathComponent("Contents/Resources/public_suffix_list.dat"),
        ]
        for case let url? in candidates {
            if let text = try? String(contentsOf: url, encoding: .utf8) {
                return PublicSuffixList(text: text)
            }
        }
        return nil
    }()
}
