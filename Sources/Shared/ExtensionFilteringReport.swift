import Foundation

/// What the app tells the helper about the network extension: whether it is
/// filtering with rules right now (#181).
///
/// pf can't tell apps, hostnames or questions apart, so a deny for every app
/// that sits behind such a rule blocks what the user allowed. While the
/// extension filters, the helper leaves those denies to it.
public enum ExtensionFilteringReport {
    /// The answer to send while the filter is on, or nil to leave the last
    /// one standing.
    ///
    /// A dropped link or a failed call says nothing by itself: the filter is
    /// restarted or macOS replaced its process, and the app is about to
    /// register again. Reporting "not filtering" for that moment would make
    /// pf cut the connections the user allowed. It counts only once the
    /// attempts are used up, or the extension answered the rules it was sent
    /// (`answered`) and still holds none.
    public static func decide(holdsRules: Bool, answered: Bool, gaveUpReconnecting: Bool) -> Bool? {
        if holdsRules { return true }
        return answered || gaveUpReconnecting ? false : nil
    }
}
