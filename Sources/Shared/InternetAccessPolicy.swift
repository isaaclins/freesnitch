import Foundation

public struct InternetAccessPolicy: Hashable, Sendable {
    public struct Connection: Hashable, Sendable {
        public let host: String
        public let purpose: String
        public let denyConsequences: String?
        public let relevance: String
        public let isIncoming: Bool
        public let networkProtocol: String?
        public let port: String?

        public init(
            host: String,
            purpose: String,
            denyConsequences: String? = nil,
            relevance: String = "Default",
            isIncoming: Bool = false,
            networkProtocol: String? = nil,
            port: String? = nil
        ) {
            self.host = host
            self.purpose = purpose
            self.denyConsequences = denyConsequences
            self.relevance = relevance
            self.isIncoming = isIncoming
            self.networkProtocol = networkProtocol
            self.port = port
        }
    }

    public struct Service: Hashable, Sendable {
        public let name: String
        public let purpose: String
        public let identifier: String?

        public init(name: String, purpose: String, identifier: String? = nil) {
            self.name = name
            self.purpose = purpose
            self.identifier = identifier
        }
    }

    public let developerName: String?
    public let applicationDescription: String
    public let website: String?
    public let connections: [Connection]
    public let services: [Service]

    public init(
        developerName: String? = nil,
        applicationDescription: String,
        website: String? = nil,
        connections: [Connection] = [],
        services: [Service] = []
    ) {
        self.developerName = developerName
        self.applicationDescription = applicationDescription
        self.website = website
        self.connections = connections
        self.services = services
    }

    public func matchingConnections(for remoteHost: String?) -> [Connection] {
        guard let host = Self.normalizedHost(remoteHost) else {
            let exactDomainMatches = connections.filter { connection in
                Self.hostValues(for: connection.host).contains(where: Self.isUnscopedExactMatch)
            }
            if !exactDomainMatches.isEmpty {
                return Self.ordered(exactDomainMatches)
            }
            return Self.ordered(connections.filter { connection in
                Self.hostValues(for: connection.host).contains { $0 == "*" }
            })
        }

        let exactMatches = connections.filter { connection in
            Self.hostValues(for: connection.host).contains { token in
                Self.isExactHostMatch(token, host: host)
            }
        }
        if !exactMatches.isEmpty {
            return exactMatches
        }

        let domainMatches = connections.filter { connection in
            Self.hostValues(for: connection.host).contains { token in
                Self.isDomainMatch(token, host: host)
            }
        }
        if !domainMatches.isEmpty {
            return Self.ordered(domainMatches)
        }

        return Self.ordered(connections.filter { connection in
            Self.hostValues(for: connection.host).contains { $0 == "*" }
        })
    }

    private static func normalizedHost(_ value: String?) -> String? {
        guard let value else { return nil }
        let host = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return host.isEmpty ? nil : host
    }

    private static func hostValues(for value: String) -> [String] {
        value.split(separator: ",").map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }.filter { !$0.isEmpty }
    }

    private static func isUnscopedExactMatch(_ token: String) -> Bool {
        token == "=*" || token.hasPrefix("=*.")
    }

    private static func isExactHostMatch(_ token: String, host: String) -> Bool {
        guard token != "*", !token.hasPrefix("*."), !token.hasPrefix("="), !token.contains("/") else { return false }
        return token == host
    }

    private static func isDomainMatch(_ token: String, host: String) -> Bool {
        if token.hasPrefix("*.") {
            let domain = String(token.dropFirst(2))
            return !domain.isEmpty && (host == domain || host.hasSuffix("." + domain))
        }
        return token.contains("/") && matchesIPv4CIDR(token, host: host)
    }

    private static func matchesIPv4CIDR(_ value: String, host: String) -> Bool {
        let parts = value.split(separator: "/", maxSplits: 1).map(String.init)
        guard parts.count == 2,
              let prefixLength = Int(parts[1]),
              (0...32).contains(prefixLength),
              let network = ipv4Value(parts[0]),
              let address = ipv4Value(host) else { return false }
        let mask: UInt32 = prefixLength == 0 ? 0 : UInt32.max << UInt32(32 - prefixLength)
        return network & mask == address & mask
    }

    private static func ipv4Value(_ value: String) -> UInt32? {
        let components = value.split(separator: ".")
        guard components.count == 4 else { return nil }
        var result: UInt32 = 0
        for component in components {
            guard let octet = UInt32(component), octet <= 255 else { return nil }
            result = (result << 8) | octet
        }
        return result
    }

    private static func ordered(_ values: [Connection]) -> [Connection] {
        values.enumerated().sorted { lhs, rhs in
            let lhsRank = lhs.element.relevance.caseInsensitiveCompare("Essential") == .orderedSame ? 0 : 1
            let rhsRank = rhs.element.relevance.caseInsensitiveCompare("Essential") == .orderedSame ? 0 : 1
            return lhsRank == rhsRank ? lhs.offset < rhs.offset : lhsRank < rhsRank
        }.map { $0.element }
    }
}

public final class InternetAccessPolicyLoader: @unchecked Sendable {
    public static let shared = InternetAccessPolicyLoader()

    /// The largest policy file read (#250). Real ones are a few KB; any app
    /// can ship its own, so a bigger one is refused before it is read or
    /// parsed, and the inspector shows no policy section for that app.
    public static let maxPolicyFileBytes = 256 * 1024
    /// Entries kept from a policy's Connections and Services lists. The
    /// inspector shows only the connections that match one host, so a few
    /// hundred is far more than any real policy declares.
    public static let maxConnections = 256
    public static let maxServices = 64
    /// Longest text kept from any one field, in UTF-16 code units (so at
    /// most a few KB, whatever the characters); longer text is cut, not
    /// dropped, except a host list, which is skipped (see parseConnections).
    public static let maxFieldLength = 2_000
    /// All text kept from one policy, in UTF-16 code units. A binary plist
    /// can point every field of every entry at one long string while the
    /// file itself stays small, so the per-field and per-list limits alone
    /// would still let one policy keep megabytes; parsing stops once this is
    /// spent.
    public static let maxPolicyTextLength = 64 * 1024
    /// App bundles whose policy (or lack of one) stays cached. The least
    /// recently used one goes first, so selecting rules for many apps keeps
    /// the cache at this size.
    public static let maxCachedBundles = 64

    private enum FileFormat {
        case plist
        case json
    }

    /// What a policy file looked like when it was read: a file that is
    /// added, removed, edited in place, replaced or made readable reads
    /// differently.
    private struct FileStamp: Equatable {
        let size: Int64
        let modified: Date?
        let fileNumber: Int64
        let permissions: Int
        let owner: Int
        let group: Int
    }

    private struct CacheEntry {
        let stamps: [FileStamp?]
        let policy: InternetAccessPolicy?
        var lastUsed: UInt64
    }

    private static let files: [(String, FileFormat)] = [
        ("InternetAccessPolicy.plist", .plist),
        ("InternetAccessPolicy.json", .json)
    ]

    private let lock = NSLock()
    private var cache: [String: CacheEntry] = [:]
    private var useCounter: UInt64 = 0
    private let readPolicy: (String) -> InternetAccessPolicy?

    private init() {
        readPolicy = { Self.readPolicy(from: Self.policyFileURLs(forBundlePath: $0)) }
    }

    /// A loader with its own cache, for tests that count reads.
    init(reader: @escaping (String) -> InternetAccessPolicy?) {
        readPolicy = reader
    }

    var cachedBundleCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return cache.count
    }

    public func policy(forProcessPath processPath: String?) -> InternetAccessPolicy? {
        guard let processPath, let bundlePath = Self.enclosingBundlePath(for: processPath) else { return nil }

        let urls = Self.policyFileURLs(forBundlePath: bundlePath)
        let stamps = urls.map(Self.stamp(of:))

        lock.lock()
        defer { lock.unlock() }
        // A cached answer, a missing or broken file included, only stands while
        // the policy files are unchanged. Correcting, adding or removing one
        // reads it again on the next selection, without a restart (#281).
        useCounter &+= 1
        if var cached = cache[bundlePath], cached.stamps == stamps {
            cached.lastUsed = useCounter
            cache[bundlePath] = cached
            return cached.policy
        }

        let policy = readPolicy(bundlePath)
        if cache[bundlePath] == nil, cache.count >= Self.maxCachedBundles,
           let oldest = cache.min(by: { $0.value.lastUsed < $1.value.lastUsed })?.key {
            cache.removeValue(forKey: oldest)
        }
        cache[bundlePath] = CacheEntry(stamps: stamps, policy: policy, lastUsed: useCounter)
        return policy
    }

    private static func policyFileURLs(forBundlePath bundlePath: String) -> [(URL, FileFormat)] {
        let resourcesURL = URL(fileURLWithPath: bundlePath, isDirectory: true)
            .appendingPathComponent("Contents/Resources", isDirectory: true)
        return files.map { (resourcesURL.appendingPathComponent($0.0), $0.1) }
    }

    private static func stamp(of file: (URL, FileFormat)) -> FileStamp? {
        // Follow a symlinked policy file to what the bounded read will open.
        let path = file.0.resolvingSymlinksInPath().path
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: path) else { return nil }
        return FileStamp(
            size: (attributes[.size] as? NSNumber)?.int64Value ?? -1,
            modified: attributes[.modificationDate] as? Date,
            fileNumber: (attributes[.systemFileNumber] as? NSNumber)?.int64Value ?? -1,
            permissions: (attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1,
            owner: (attributes[.ownerAccountID] as? NSNumber)?.intValue ?? -1,
            group: (attributes[.groupOwnerAccountID] as? NSNumber)?.intValue ?? -1
        )
    }

    private static func enclosingBundlePath(for processPath: String) -> String? {
        let path = URL(fileURLWithPath: processPath).standardizedFileURL.path
        if path.hasSuffix(".app") {
            return path
        }
        guard let range = path.range(of: ".app/", options: .backwards) else { return nil }
        return URL(fileURLWithPath: String(path[..<range.upperBound]), isDirectory: true).standardizedFileURL.path
    }

    private static func readPolicy(from files: [(URL, FileFormat)]) -> InternetAccessPolicy? {
        for (url, format) in files {
            guard let data = readBoundedFile(atPath: url.path, limit: maxPolicyFileBytes),
                  let policy = parse(data, format: format) else { continue }
            return policy
        }
        return nil
    }

    /// Reads a regular file of at most `limit` bytes, or nothing. A larger
    /// file, or one that is not a regular file (a FIFO would block the read
    /// forever), is refused after reading at most `limit + 1` bytes.
    static func readBoundedFile(atPath path: String, limit: Int) -> Data? {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG,
              info.st_size <= off_t(limit) else { return nil }
        // One byte past the limit: a file that grew after fstat is caught too.
        guard let data = try? handle.read(upToCount: limit + 1) ?? Data(),
              data.count <= limit else { return nil }
        return data
    }


    /// The text left to keep from the policy being parsed.
    private final class TextBudget {
        var remaining = InternetAccessPolicyLoader.maxPolicyTextLength
        var isSpent: Bool { remaining <= 0 }

        /// A string field, cut to `maxFieldLength` and to what is left of
        /// the budget. NSString's length and substring are measured in UTF-16
        /// units and never walk past the cut, so a long field costs no more
        /// than a short one.
        func take(_ value: Any?) -> String? {
            guard let value = value as? String, remaining > 0 else { return nil }
            let string = value as NSString
            let limit = min(InternetAccessPolicyLoader.maxFieldLength, remaining)
            var kept = value
            if string.length > limit {
                // Never end on the first half of a surrogate pair.
                let end = CFStringIsSurrogateHighCharacter(string.character(at: limit - 1)) ? limit - 1 : limit
                kept = string.substring(to: end)
            }
            remaining -= max(1, (kept as NSString).length)
            // Empty text stays empty, as before; text cut down to nothing is missing.
            return kept.isEmpty && !value.isEmpty ? nil : kept
        }
    }

    private static func parse(_ data: Data, format: FileFormat) -> InternetAccessPolicy? {
        let object: Any
        do {
            switch format {
            case .plist:
                object = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
            case .json:
                object = try JSONSerialization.jsonObject(with: data, options: [])
            }
        } catch {
            return nil
        }

        // Read as NSDictionary and look keys up one by one: bridging to a
        // Swift dictionary would hash every key of an entry, and a binary
        // plist can give one shared entry thousands of keys.
        let budget = TextBudget()
        guard let dictionary = object as? NSDictionary,
              let applicationDescription = budget.take(dictionary["ApplicationDescription"]) else { return nil }
        let developerName = budget.take(dictionary["DeveloperName"])
        let website = budget.take(dictionary["Website"])

        return InternetAccessPolicy(
            developerName: developerName,
            applicationDescription: applicationDescription,
            website: website,
            connections: parseConnections(dictionary["Connections"], budget: budget),
            services: parseServices(dictionary["Services"], budget: budget)
        )
    }

    /// Looks at no more than the first `maxConnections` raw entries, valid or
    /// not, so a list of many broken entries costs no more than a short one.
    private static func parseConnections(_ value: Any?, budget: TextBudget) -> [InternetAccessPolicy.Connection] {
        guard let entries = value as? NSArray else { return [] }
        var result: [InternetAccessPolicy.Connection] = []
        for index in 0..<min(entries.count, maxConnections) {
            if budget.isSpent { break }
            // A host list longer than one field, or than the text left in the
            // budget, is skipped, not cut: a cut list would end in a partial
            // host that matches the wrong name.
            guard let entry = entry(entries[index]),
                  let rawHost = entry["Host"] as? NSString,
                  rawHost.length <= min(maxFieldLength, budget.remaining),
                  let host = budget.take(rawHost),
                  let purpose = budget.take(entry["Purpose"]) else { continue }
            let relevance = (entry["Relevance"] as? String).map {
                ($0 as NSString).length <= 64 && $0.trimmingCharacters(in: .whitespacesAndNewlines)
                    .caseInsensitiveCompare("Essential") == .orderedSame
            } ?? false
            result.append(InternetAccessPolicy.Connection(
                host: host,
                purpose: purpose,
                denyConsequences: budget.take(entry["DenyConsequences"]),
                relevance: relevance ? "Essential" : "Default",
                isIncoming: boolValue(entry["IsIncoming"]),
                networkProtocol: budget.take(entry["NetworkProtocol"]),
                port: budget.take(entry["Port"])
            ))
        }
        return result
    }

    private static func parseServices(_ value: Any?, budget: TextBudget) -> [InternetAccessPolicy.Service] {
        guard let entries = value as? NSArray else { return [] }
        var result: [InternetAccessPolicy.Service] = []
        for index in 0..<min(entries.count, maxServices) {
            if budget.isSpent { break }
            guard let entry = entry(entries[index]),
                  let name = budget.take(entry["Name"]),
                  let purpose = budget.take(entry["Purpose"]) else { continue }
            result.append(InternetAccessPolicy.Service(
                name: name,
                purpose: purpose,
                identifier: budget.take(entry["Identifier"])
            ))
        }
        return result
    }

    /// An entry has at most eight known keys; one with far more is not a
    /// real policy entry and is skipped without looking at its keys.
    private static let maxEntryKeys = 32

    private static func entry(_ value: Any) -> NSDictionary? {
        guard let entry = value as? NSDictionary, entry.count <= maxEntryKeys else { return nil }
        return entry
    }

    private static func boolValue(_ value: Any?) -> Bool {
        if let value = value as? Bool {
            return value
        }
        if let value = value as? NSNumber {
            return value.boolValue
        }
        return false
    }
}
