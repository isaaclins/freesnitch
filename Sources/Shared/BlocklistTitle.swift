import Foundation

/// The name a blocklist gives itself, so nobody has to type it (#856).
///
/// Adblock, hosts and plain-domain lists share one convention: a comment line
/// near the top that reads "Title: ...". Only that line counts. A list's first
/// comment is just as often a sentence, a date or a licence, and a wrong name
/// is worse than an empty field.
public enum BlocklistTitle {
    /// The title sits in the header, so this much of the list is enough and
    /// the rest is never downloaded.
    public static let maximumHeaderBytes = 16 * 1024
    /// Longer than any real title, and well under the 256 bytes a stored name
    /// may have even when every character takes several bytes.
    public static let maximumLength = 60

    public static func parse(_ header: String) -> String? {
        var title: String?
        FeedText.forEachLine(in: header) { raw in
            // Some lists start with a byte order mark.
            let line = raw.trimmingCharacters(in: .whitespaces.union(CharacterSet(charactersIn: "\u{FEFF}")))
            if line.isEmpty || line.hasPrefix("[") { return true }
            // The header ends where the entries start.
            guard line.hasPrefix("#") || line.hasPrefix("!") else { return false }
            let comment = line.drop { $0 == "#" || $0 == "!" || $0 == " " || $0 == "\t" }
            guard let label = comment.range(of: "title:", options: [.caseInsensitive, .anchored]) else { return true }
            title = clean(comment[label.upperBound...])
            return title == nil
        }
        return title
    }

    public enum Lookup: Equatable, Sendable {
        case title(String)
        /// The list was read and doesn't name itself.
        case untitled
        /// Nothing usable came back: offline, a dead address, an error page.
        case unreadable
    }

    /// Reads the start of the list at `url`. `timeout` also bounds a server
    /// that keeps sending, only very slowly.
    public static func fetch(from url: URL, timeout: TimeInterval = 10) async -> Lookup {
        // The limit for the whole download is the session's: macOS holds back
        // the first bytes of a list without a content type, so a check made as
        // bytes arrive would run far too late.
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: configuration)
        // Leaving early must also stop the rest of the list from arriving.
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("FreeFirewall/0.1", forHTTPHeaderField: "User-Agent")
        guard let (bytes, response) = try? await session.bytes(for: request, delegate: SecureRedirects()) else { return .unreadable }
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else { return .unreadable }
        var data = Data()
        do {
            for try await byte in bytes {
                data.append(byte)
                if data.count >= maximumHeaderBytes { break }
            }
        } catch {
            return .unreadable
        }
        // The cut can land inside a character, so this decodes leniently.
        return parse(String(decoding: data, as: UTF8.self)).map { .title($0) } ?? .untitled
    }

    /// Whether an edit put in more than one character at once, as a paste does
    /// and typing never does, also when it replaced a longer text.
    public static func isPaste(from old: String, to new: String) -> Bool {
        let kept = zip(old, new).prefix { $0 == $1 }.count
        let tail = zip(old.dropFirst(kept).reversed(), new.dropFirst(kept).reversed()).prefix { $0 == $1 }.count
        return new.count - kept - tail > 1
    }

    /// The app may load plain HTTP elsewhere, so a redirect that leaves HTTPS
    /// has to be refused here.
    static func mayFollowRedirect(from old: URL?, to new: URL?) -> Bool {
        old?.scheme?.lowercased() != "https" || new?.scheme?.lowercased() == "https"
    }

    private final class SecureRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? {
            mayFollowRedirect(from: response.url, to: request.url) ? request : nil
        }
    }

    /// One line of visible text. The list's author wrote it, so control and
    /// text-direction characters, which could disguise it, are dropped.
    private static func clean(_ raw: Substring) -> String? {
        let hidden = CharacterSet.controlCharacters.union(.illegalCharacters).union(.newlines)
        let visible = String(String.UnicodeScalarView(raw.unicodeScalars.filter { $0 == "\t" || !hidden.contains($0) }))
        let words = visible.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        var name = String(words.prefix(maximumLength))
        while name.utf8.count > 256 { name.removeLast() }
        name = name.trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }
}
