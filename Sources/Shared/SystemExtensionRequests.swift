import Foundation

/// Which system extension request the app is waiting on, so each answer from
/// macOS is read as the answer to the request it belongs to (#395).
///
/// The app sends three kinds of request: the activation at launch, the
/// deactivation of an uninstall, and the properties query that checks what is
/// left afterwards. macOS answers each one on its own delegate call, and an
/// activation that waits for approval can be answered long after an uninstall
/// sent its deactivation. Keeping only "the kind sent last" read that late
/// activation answer as the deactivation's.
///
/// Only the request sent last is answered: a newer request replaces the older
/// one, and anything macOS still says about the older one is ignored. A late
/// answer to the launch activation, approved or failed, then no longer passes
/// for the uninstall's: it can't fail the uninstall or show a wrong state.
///
/// Holds the object an answer comes through (the app gives each request its
/// own delegate), so an answer is matched by identity, and an old one's
/// address can't be reused by a new one while it is kept.
/// Pure and free of system calls so the harness can run it.
public struct SystemExtensionRequests {
    public enum Kind: Equatable, Sendable {
        case activation
        case deactivation
        case properties
    }

    private var current: (request: AnyObject, kind: Kind)?

    public init() {}

    /// The request just sent. Any request sent before it no longer counts.
    public mutating func submitted(_ request: AnyObject, kind: Kind) {
        current = (request, kind)
    }

    /// Stops waiting on the request sent last, so nothing macOS still says
    /// about it counts. Returns its kind, or nil when none was waiting.
    ///
    /// The uninstall withdraws the launch activation before it removes the
    /// filter settings: an approval landing then must not turn the filter on
    /// again in the middle of the uninstall (#684).
    @discardableResult
    public mutating func withdraw() -> Kind? {
        defer { current = nil }
        return current?.kind
    }

    /// The kind of the request this answer belongs to, or nil when it belongs
    /// to a request that was replaced since (or was never sent from here) and
    /// must be ignored.
    public func kind(answering request: AnyObject) -> Kind? {
        guard let current, current.request === request else { return nil }
        return current.kind
    }
}
