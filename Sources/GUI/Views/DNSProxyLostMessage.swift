import Foundation

/// What the app says while pf holds the rules but the DNS proxy lost a
/// 127.0.0.1 listener (#500). Kept apart from the views, with no UI in it, so
/// a harness can check every wording. A partial failure reads as "not fully
/// running": the listeners that survived still answer and filter. Only when
/// all four failed does it read as not running.
enum DNSProxyLostMessage {
    /// Every listener the proxy opens (UDP and TCP on 127.0.0.1 and ::1)
    /// failed, so nothing of FreeFirewall answers lookups.
    static func isComplete(_ failures: [DNSListenerFailure]) -> Bool {
        let down = Set(failures.map { "\($0.transport.lowercased()) \($0.address)" })
        return ["127.0.0.1", "::1"].allSatisfy { address in
            ["udp", "tcp"].allSatisfy { down.contains("\($0) \(address)") }
        }
    }

    /// The line under the switch in Settings.
    static func warning(_ failures: [DNSListenerFailure]) -> String {
        isComplete(failures)
            ? String(localized: "The DNS proxy is not running, so lookups aren't filtered. Turn this off and on again to restart it.")
            : String(localized: "The DNS proxy is not fully running, so some lookups aren't filtered. Turn this off and on again to restart it.")
    }

    /// The caption under the switch in the Rules sidebar.
    static func caption(_ failures: [DNSListenerFailure]) -> String {
        isComplete(failures)
            ? String(localized: "On, but the DNS proxy is not running. Turn this off and on again to restart it.")
            : String(localized: "On, but the DNS proxy is not fully running. Turn this off and on again to restart it.")
    }

    /// The DNS pane's status row.
    static func status(_ failures: [DNSListenerFailure]) -> String {
        isComplete(failures) ? String(localized: "Not running") : String(localized: "Not fully running")
    }

    /// "Used by this Mac" and the line under it. With the Mac's DNS server set
    /// to this Mac a listener that survived still answers, so lookups are
    /// partly filtered; with all four down nothing answers and names cannot be
    /// looked up. Either way this wins over the pane's message for a proxy
    /// that was stopped, which tells the user to turn enforcement on although
    /// it already is.
    static func usage(routesThroughProxy: Bool, failures: [DNSListenerFailure]) -> (status: String, detail: String) {
        if routesThroughProxy, !isComplete(failures) {
            return (String(localized: "Partly", comment: "Whether this Mac uses the DNS proxy, while one of its listeners failed"),
                    String(localized: "This Mac's DNS server is FreeFirewall, but the DNS proxy is not fully running, so some lookups may fail or go unfiltered. Turn enforcement off and on again in General to restart it."))
        }
        if routesThroughProxy {
            return (String(localized: "No", comment: "Whether this Mac uses the DNS proxy"),
                    String(localized: "This Mac's DNS server is set to this Mac, but the FreeFirewall DNS proxy is not running. Unless another DNS app answers there, names cannot be looked up. Turn enforcement off and on again in General to restart it, or set the DNS server back in System Settings > Network."))
        }
        return (String(localized: "No", comment: "Whether this Mac uses the DNS proxy"),
                isComplete(failures)
                    ? String(localized: "The DNS proxy is not running. Turn enforcement off and on again in General to restart it.")
                    : String(localized: "The DNS proxy is not fully running. Turn enforcement off and on again in General to restart it."))
    }
}
