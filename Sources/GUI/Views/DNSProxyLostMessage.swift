import Foundation

/// What the DNS pane says while pf holds the rules but the DNS proxy lost a
/// 127.0.0.1 listener (#500). Kept apart from SettingsView, with no UI in it,
/// so a harness can check the wording for both resolver setups.
enum DNSProxyLostMessage {
    /// "Used by this Mac" and the line under it. With the Mac's DNS server set
    /// to this Mac the listener that survived still answers, so lookups are
    /// partly filtered, not all failing: this has to win over the "nothing
    /// is listening" message the pane shows for a proxy that is fully down.
    static func usage(routesThroughProxy: Bool) -> (status: String, detail: String) {
        if routesThroughProxy {
            return (String(localized: "Partly", comment: "Whether this Mac uses the DNS proxy, while one of its listeners failed"),
                    String(localized: "This Mac's DNS server is FreeSnitch, but the DNS proxy is not fully running, so some lookups may fail or go unfiltered. Turn enforcement off and on again in General to restart it."))
        }
        return (String(localized: "No", comment: "Whether this Mac uses the DNS proxy"),
                String(localized: "The DNS proxy is not fully running. Turn enforcement off and on again in General to restart it."))
    }
}
