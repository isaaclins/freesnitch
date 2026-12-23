import Foundation

/// Collects settled name lookups and writes them to the Insights log a moment
/// later, off the DNS path (#888).
///
/// One visit to a site asks for a name's IPv4, IPv6 and HTTPS records at once.
/// Lookups of one name with the same outcome that settle within one round
/// count as one, or every request would show up three times.
final class DNSLookupLog: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: [DNSLookup] = []
    private var scheduled = false
    private let queue = DispatchQueue(label: "io.isaaclins.freesnitch.dns-lookup-log", qos: .utility)
    private let delay: TimeInterval
    private let listNames: ([String]) -> [String]
    private let save: ([DNSLookup]) throws -> Void
    /// A flood past this in one round is not written down; DNS never waits.
    static let maxPending = 4096

    /// `listNames` names the enabled blocklists that have any of the entries.
    init(delay: TimeInterval = 1, listNames: @escaping ([String]) -> [String],
         save: @escaping ([DNSLookup]) throws -> Void) {
        self.delay = delay
        self.listNames = listNames
        self.save = save
    }

    func add(_ lookup: DNSLookup) {
        lock.lock()
        defer { lock.unlock() }
        guard pending.count < Self.maxPending else { return }
        pending.append(lookup)
        guard !scheduled else { return }
        scheduled = true
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.flush() }
    }

    private func flush() {
        lock.lock()
        let batch = pending
        pending = []
        scheduled = false
        lock.unlock()
        var seen = Set<DNSLookup>()
        var lookups: [DNSLookup] = []
        for var lookup in batch {
            let key = DNSLookup(observedAt: .distantPast, domain: lookup.domain, blocked: lookup.blocked,
                                cause: lookup.cause, detail: lookup.detail, target: lookup.target)
            guard seen.insert(key).inserted else { continue }
            if lookup.cause == .blocklist {
                lookup.blocklists = listNames(DNSPolicy.coveringEntries(of: lookup.target ?? lookup.domain))
            }
            lookups.append(lookup)
        }
        do { try save(lookups) }
        catch { PSLog.error(PSLog.helper, "Name lookups could not be saved to the log: \(error: error)") }
    }
}
