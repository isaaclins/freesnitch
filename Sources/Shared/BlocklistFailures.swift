import Foundation

// Why a blocklist download failed, in two forms (#505).
//
// The helper records and sends the English text: it is what the command-line
// tool prints, what saved feed settings already carry, and what an older app
// talking to this helper (or this app talking to an older helper) gets. The
// app turns each known reason back into its own translated sentence, so a
// Russian app does not show "HTTP 404" or "feed body is not UTF-8" in the
// middle of a Russian sentence. Only a reason nobody here wrote, such as a
// system networking error, is shown as it came.

/// Why one IP or CIDR feed did not load, or did not load in full.
public enum IPFeedFailure: Equatable, Sendable {
    case http(status: Int)
    case tooLarge(byteLimit: Int)
    case notUTF8
    case notHTTPS
    /// Earlier feeds already filled the combined range limit; nothing of this
    /// feed was loaded.
    case rangeLimitReachedBefore
    /// The combined range limit was reached partway through this feed.
    case rangeLimitReachedPartway
    /// The download never answered (the refresh lost track of it).
    case notRead
    /// Anything else, kept exactly as the helper wrote it.
    case other(String)

    /// Reads a reason the helper recorded. Text that is not one of the known
    /// reasons is kept whole as `.other`.
    public init(helperText: String) {
        switch helperText {
        case Self.notUTF8.helperText: self = .notUTF8
        case Self.notHTTPS.helperText: self = .notHTTPS
        case Self.rangeLimitReachedBefore.helperText: self = .rangeLimitReachedBefore
        case Self.rangeLimitReachedPartway.helperText: self = .rangeLimitReachedPartway
        case Self.notRead.helperText: self = .notRead
        default:
            if let status = Self.number(in: helperText, prefix: "HTTP ", suffix: ""),
               Self.http(status: status).helperText == helperText {
                self = .http(status: status)
            } else if let limit = Self.number(in: helperText, prefix: "feed is larger than the ", suffix: " byte limit"),
                      Self.tooLarge(byteLimit: limit).helperText == helperText {
                self = .tooLarge(byteLimit: limit)
            } else {
                self = .other(helperText)
            }
        }
    }

    /// The English reason the helper stores, logs and sends.
    public var helperText: String {
        switch self {
        case .http(let status): return "HTTP \(status)"
        case .tooLarge(let limit): return "feed is larger than the \(limit) byte limit"
        case .notUTF8: return "feed body is not UTF-8"
        case .notHTTPS: return "feed URL is not an https URL"
        case .rangeLimitReachedBefore:
            return "combined IP blocklist range limit reached by earlier feeds; this feed was not loaded"
        case .rangeLimitReachedPartway:
            return "combined IP blocklist range limit reached; feed tail was not loaded"
        case .notRead: return "feed was not read"
        case .other(let text): return text
        }
    }

    /// The reason in the app's language. It follows a colon in the feed's
    /// status line ("Not loaded, so it blocks nothing: …"), so it starts in
    /// lower case where the language allows it and has no full stop.
    public var localizedReason: String {
        switch self {
        case .http(let status):
            return String(localized: "the server answered with HTTP error \(status)",
                          comment: "Why an address feed failed; follows a colon. The number is an HTTP status code such as 404.")
        case .tooLarge(let limit):
            let size = ByteCountFormatter.string(fromByteCount: Int64(limit), countStyle: .file)
            return String(localized: "the feed is larger than the \(size) limit",
                          comment: "Why an address feed failed; follows a colon. The value is a size such as 33.6 MB.")
        case .notUTF8:
            return String(localized: "the feed is not plain text in UTF-8",
                          comment: "Why an address feed failed; follows a colon.")
        case .notHTTPS:
            return String(localized: "the feed address does not start with https://",
                          comment: "Why an address feed failed; follows a colon.")
        case .rangeLimitReachedBefore:
            return String(localized: "the feeds above it already fill the address limit",
                          comment: "Why an address feed was not loaded; follows a colon.")
        case .rangeLimitReachedPartway:
            return String(localized: "the address limit was reached partway through this feed",
                          comment: "Why only part of an address feed was loaded; follows a colon.")
        case .notRead:
            return String(localized: "the download did not finish",
                          comment: "Why an address feed failed; follows a colon.")
        case .other(let text):
            return text
        }
    }

    private static func number(in text: String, prefix: String, suffix: String) -> Int? {
        guard text.hasPrefix(prefix), text.hasSuffix(suffix),
              text.count > prefix.count + suffix.count else { return nil }
        let digits = text.dropFirst(prefix.count).dropLast(suffix.count)
        guard digits.allSatisfy(\.isASCII), digits.allSatisfy(\.isNumber) else { return nil }
        return Int(digits)
    }
}

/// Why the last download of one domain list failed (#513). Stored on the list
/// as `helperText`; the app shows `localizedReason`, as for address feeds.
public enum DomainListFailure: Equatable, Sendable {
    case http(status: Int)
    case tooLarge(byteLimit: Int)
    case tooManyNames(limit: Int)
    case notUTF8
    case invalidURL
    /// The download arrived but could not be saved.
    case notSaved
    /// The download failed without a reason (only the test seam says this).
    case failed
    /// Anything else, such as a system networking error, kept as written.
    case other(String)

    public init(helperText: String) {
        switch helperText {
        case Self.notUTF8.helperText: self = .notUTF8
        case Self.invalidURL.helperText: self = .invalidURL
        case Self.notSaved.helperText: self = .notSaved
        case Self.failed.helperText: self = .failed
        default:
            if let status = Self.number(in: helperText, prefix: "HTTP ", suffix: ""),
               Self.http(status: status).helperText == helperText {
                self = .http(status: status)
            } else if let limit = Self.number(in: helperText, prefix: "list is larger than the ", suffix: " byte limit"),
                      Self.tooLarge(byteLimit: limit).helperText == helperText {
                self = .tooLarge(byteLimit: limit)
            } else if let limit = Self.number(in: helperText, prefix: "list has more than ", suffix: " names"),
                      Self.tooManyNames(limit: limit).helperText == helperText {
                self = .tooManyNames(limit: limit)
            } else {
                self = .other(helperText)
            }
        }
    }

    /// The English reason the helper stores and the command line prints.
    public var helperText: String {
        switch self {
        case .http(let status): return "HTTP \(status)"
        case .tooLarge(let limit): return "list is larger than the \(limit) byte limit"
        case .tooManyNames(let limit): return "list has more than \(limit) names"
        case .notUTF8: return "list is not UTF-8 text"
        case .invalidURL: return "list address is not a valid URL"
        case .notSaved: return "download could not be saved"
        case .failed: return "download failed"
        case .other(let text): return text
        }
    }

    /// The reason in the app's language. It follows a colon on the list's
    /// row, so it starts in lower case where the language allows and has no
    /// full stop.
    public var localizedReason: String {
        switch self {
        case .http(let status):
            return String(localized: "the server answered with HTTP error \(status)",
                          comment: "Why an address feed failed; follows a colon. The number is an HTTP status code such as 404.")
        case .tooLarge(let limit):
            let size = ByteCountFormatter.string(fromByteCount: Int64(limit), countStyle: .file)
            return String(localized: "the list is larger than the \(size) limit",
                          comment: "Why a domain blocklist failed; follows a colon. The value is a size such as 134.2 MB.")
        case .tooManyNames(let limit):
            return String(localized: "the list has more than \(limit) names",
                          comment: "Why a domain blocklist failed; follows a colon.")
        case .notUTF8:
            return String(localized: "the list is not plain text in UTF-8",
                          comment: "Why a domain blocklist failed; follows a colon.")
        case .invalidURL:
            return String(localized: "the list's address is not valid",
                          comment: "Why a domain blocklist failed; follows a colon.")
        case .notSaved:
            return String(localized: "the download could not be saved",
                          comment: "Why a domain blocklist's download was not kept; follows a colon.")
        case .failed:
            return String(localized: "the download did not finish",
                          comment: "Why an address feed failed; follows a colon.")
        case .other(let text):
            return text
        }
    }

    private static func number(in text: String, prefix: String, suffix: String) -> Int? {
        guard text.hasPrefix(prefix), text.hasSuffix(suffix),
              text.count > prefix.count + suffix.count else { return nil }
        let digits = text.dropFirst(prefix.count).dropLast(suffix.count)
        guard digits.allSatisfy(\.isASCII), digits.allSatisfy(\.isNumber) else { return nil }
        return Int(digits)
    }
}

/// An enabled address feed whose download failed in a refresh (#497).
public struct FailedAddressFeed: Codable, Sendable, Equatable {
    public var name: String
    /// Whether it still blocks the addresses of its last good download.
    /// One that never downloaded, or whose address changed, blocks
    /// nothing until it downloads (fail open).
    public var keptLastDownload: Bool

    public init(name: String, keptLastDownload: Bool) {
        self.name = name
        self.keptLastDownload = keptLastDownload
    }
}

/// What one domain list download round left undone: the lists that could not
/// be downloaded or saved, and whether the address feed settings were saved.
/// The helper sends it encoded to an app that asks for it, and as English text
/// (`failureMessage`) to the command-line tool and older apps.
public struct BlocklistRefreshOutcome: Codable, Sendable, Equatable {
    /// Enabled lists whose download failed. Their last saved entries are
    /// still what blocks for them.
    public var failedLists: [String]
    /// Enabled lists that downloaded but whose names could not be saved
    /// (#278). Nothing of that download blocks: the saved copy, count and
    /// time stay as they were, and that saved copy is what blocks.
    public var unsavedLists: [String]
    /// Enabled address feeds whose download failed (#497).
    public var failedFeeds: [FailedAddressFeed]
    /// The address feeds' settings (switches, counts, update times) could
    /// not be saved (#628). What is enforced now is right, but after a
    /// restart the feeds come back as they were last saved.
    public var feedsNotSaved: Bool

    public init(failedLists: [String], unsavedLists: [String] = [], failedFeeds: [FailedAddressFeed] = [],
                feedsNotSaved: Bool = false) {
        self.failedLists = failedLists
        self.unsavedLists = unsavedLists
        self.failedFeeds = failedFeeds
        self.feedsNotSaved = feedsNotSaved
    }

    public var isComplete: Bool { failedLists.isEmpty && unsavedLists.isEmpty && failedFeeds.isEmpty && !feedsNotSaved }

    /// A few short English sentences for the command-line tool and older apps,
    /// or nil when every enabled list downloaded and was saved.
    public var failureMessage: String? {
        guard !isComplete else { return nil }
        var parts: [String] = []
        if !failedLists.isEmpty {
            parts.append("Could not download \(failedLists.sorted().joined(separator: ", ")).")
        }
        if !unsavedLists.isEmpty {
            let names = unsavedLists.sorted().joined(separator: ", ")
            parts.append(unsavedLists.count == 1
                ? "Downloaded \(names) but could not save it."
                : "Downloaded \(names) but could not save them.")
        }
        let count = failedLists.count + unsavedLists.count
        if count > 0 {
            parts.append(count == 1
                ? "Its last saved entries are still blocked."
                : "Their last saved entries are still blocked.")
        }
        // One sentence for the feeds that still block their last download
        // and one for those that block nothing, so the user can tell which
        // addresses are still covered.
        let (kept, empty) = Self.feedNames(failedFeeds)
        if !kept.isEmpty {
            let names = kept.joined(separator: ", ")
            parts.append(kept.count == 1
                ? "Could not download the address feed \(names). It still blocks the addresses from its last download."
                : "Could not download the address feeds \(names). They still block the addresses from their last download.")
        }
        if !empty.isEmpty {
            let names = empty.joined(separator: ", ")
            parts.append(empty.count == 1
                ? "Could not download the address feed \(names). It blocks nothing until it downloads."
                : "Could not download the address feeds \(names). They block nothing until they download.")
        }
        if feedsNotSaved {
            parts.append("The address feed settings could not be saved, so after a restart the feeds come back as they were last saved.")
        }
        return parts.joined(separator: " ")
    }

    /// The same sentences in the app's language. List names are the user's
    /// own and stay as they are.
    public var localizedFailureMessage: String? {
        guard !isComplete else { return nil }
        let list: ([String]) -> String = { $0.sorted().formatted(.list(type: .and)) }
        var parts: [String] = []
        if !failedLists.isEmpty {
            parts.append(String(localized: "Could not download \(list(failedLists)).",
                                comment: "The value is one or more blocklist names."))
        }
        if !unsavedLists.isEmpty {
            let names = list(unsavedLists)
            parts.append(unsavedLists.count == 1
                ? String(localized: "Downloaded \(names) but could not save it.",
                         comment: "The value is one blocklist name.")
                : String(localized: "Downloaded \(names) but could not save them.",
                         comment: "The value is several blocklist names."))
        }
        let count = failedLists.count + unsavedLists.count
        if count > 0 {
            parts.append(count == 1
                ? String(localized: "Its last saved entries are still blocked.")
                : String(localized: "Their last saved entries are still blocked."))
        }
        let (kept, empty) = Self.feedNames(failedFeeds)
        if !kept.isEmpty {
            let names = list(kept)
            parts.append(kept.count == 1
                ? String(localized: "Could not download the address feed \(names). It still blocks the addresses from its last download.",
                         comment: "The value is one address feed name.")
                : String(localized: "Could not download the address feeds \(names). They still block the addresses from their last download.",
                         comment: "The value is several address feed names."))
        }
        if !empty.isEmpty {
            let names = list(empty)
            parts.append(empty.count == 1
                ? String(localized: "Could not download the address feed \(names). It blocks nothing until it downloads.",
                         comment: "The value is one address feed name.")
                : String(localized: "Could not download the address feeds \(names). They block nothing until they download.",
                         comment: "The value is several address feed names."))
        }
        if feedsNotSaved {
            parts.append(String(localized: "The address feed settings could not be saved, so after a restart the feeds come back as they were last saved."))
        }
        return parts.joined(separator: " ")
    }

    /// Failed feed names, sorted: those still blocking their last download,
    /// then those blocking nothing.
    private static func feedNames(_ feeds: [FailedAddressFeed]) -> (kept: [String], empty: [String]) {
        (feeds.filter(\.keptLastDownload).map(\.name).sorted(),
         feeds.filter { !$0.keptLastDownload }.map(\.name).sorted())
    }
}
