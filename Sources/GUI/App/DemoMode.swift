import AppKit

/// `FREESNITCH_DEMO=1`: the app shows sample data for screenshots and review.
///
/// A demo can run on a Mac where FreeFirewall is really installed, under the same
/// bundle id. It must leave that install alone: no reads or saves of the real
/// content filter configuration (#388), no system extension requests, no helper
/// registration, repair or removal, no login item change and no files removed
/// (#389). Every place that does one of those checks this first.
///
/// Only debug builds have a demo. A demo marks the helper connected and
/// enforcement on without either being true, so a release build started with
/// FREESNITCH_DEMO=1 would show protection it does not give (#296). Release
/// builds ignore the variable and start normally. Scripts/screenshots.sh
/// builds Debug, so reviews keep working.
enum DemoMode {
    #if DEBUG
    static let buildHasDemo = true
    #else
    static let buildHasDemo = false
    #endif

    static let isOn = buildHasDemo && ProcessInfo.processInfo.environment["FREESNITCH_DEMO"] == "1"

    /// `FREESNITCH_DEMO_BACKGROUND=1`: the demo opens its screens without
    /// coming to the front, so the Mac can be used while Scripts/screenshots.sh
    /// runs (#943). Without it a demo comes to the front like the real app.
    static let staysInBackground = isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_BACKGROUND"] == "1"

    /// Brings the app to the front. A demo in the background stays behind and
    /// only tells `window` it is the one in use, so it is drawn with the
    /// colours of an active window instead of the grey of an inactive one.
    /// That takes these calls and the window answering yes to `isKeyWindow`.
    @MainActor static func activateApp(showing window: NSWindow? = nil) {
        guard staysInBackground else { return NSApp.activate(ignoringOtherApps: true) }
        window?.becomeKey()
        window?.becomeMain()
    }

    /// A popover opened from the menu bar takes the keyboard even while the
    /// app stays behind, so whatever is being typed elsewhere went into the
    /// demo. AppKit offers no setting for that: in a demo in the background its
    /// popover windows answer that they cannot take it. Debug builds only.
    static func keepKeyboardAwayFromPopovers() {
        #if DEBUG
        guard staysInBackground, let popoverWindow = NSClassFromString("_NSPopoverWindow") else { return }
        let refuse: @convention(block) (AnyObject) -> Bool = { _ in false }
        class_replaceMethod(popoverWindow, #selector(getter: NSWindow.canBecomeKey),
                            imp_implementationWithBlock(refuse), "c@:")
        #endif
    }

    /// `FREESNITCH_DEMO_APPEARANCE=dark|light` pins the look for screenshots,
    /// whatever the reviewing Mac's own setting is. Nil: follow the Mac.
    static var pinnedAppearance: NSAppearance? {
        guard isOn else { return nil }
        switch ProcessInfo.processInfo.environment["FREESNITCH_DEMO_APPEARANCE"] {
        case "dark": return NSAppearance(named: .darkAqua)
        case "light": return NSAppearance(named: .aqua)
        default: return nil
        }
    }

    /// `FREESNITCH_DEMO_VPN=1`: a sample Tailscale connection that handles
    /// DNS, for reviewing what the app says about VPNs (#424). Without it a
    /// demo shows no VPN, so the reviewer's own tunnel stays out of pictures.
    static let showsVPN = isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_VPN"] == "1"
    /// `FREESNITCH_DEMO_PF_LEFTOVER=1`: enforcement reads on only because a
    /// helper start could not clear the rules a previous helper left in pf,
    /// for reviewing what the app says then (#510).
    static let showsPFLeftover = isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_PF_LEFTOVER"] == "1"
    /// `FREESNITCH_DEMO_HELPER_RESTART=1`: the helper still runs the build
    /// from before an update and FreeFirewall's automatic restart is under way,
    /// for reviewing what the helper banner says then (#547).
    static let showsHelperUpdateRestart = isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_HELPER_RESTART"] == "1"
    /// `FREESNITCH_DEMO_HELPER_SLOW=1`: the helper did not return the rules in
    /// time while the network extension filters with the ones it has, for
    /// reviewing what the banner and the menu bar say then (#863).
    static let showsSlowHelper = isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_HELPER_SLOW"] == "1"
    static let sampleVPN = ActiveVPN(name: "Tailscale", interface: "utun4",
                                     dnsServers: ["100.100.100.100", "fd7a:115c:a1e0::53"],
                                     matchDomains: [], handlesAllLookups: true)

    /// `FREESNITCH_DEMO_DNS=192.168.1.20,9.9.9.9`: the DNS servers a demo
    /// reports for this Mac, for reviewing what Settings says about them
    /// (#205). Without it a demo shows 192.168.1.1.
    static var sampleResolvers: [String]? {
        guard isOn, let list = ProcessInfo.processInfo.environment["FREESNITCH_DEMO_DNS"] else { return nil }
        let servers = list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return servers.isEmpty ? nil : servers
    }

    /// `FREESNITCH_DEMO_NETWORK_DNS=127.0.0.1`: the DNS servers a demo reports
    /// for the network underneath a VPN, for reviewing what Settings says when
    /// Tailscale passes lookups on to FreeFirewall (#437). Without it a demo
    /// shows 192.168.1.1.
    static var sampleNetworkResolvers: [String]? {
        guard isOn, let list = ProcessInfo.processInfo.environment["FREESNITCH_DEMO_NETWORK_DNS"] else { return nil }
        let servers = list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return servers.isEmpty ? nil : servers
    }

    /// `FREESNITCH_DEMO_SYSTEM_DNS=on`: "Use FreeFirewall for this Mac's DNS"
    /// is on and the Mac points at the proxy (pair it with
    /// `FREESNITCH_DEMO_DNS=127.0.0.1`); `=problem` shows it on with the
    /// watchdog having put the Mac's own servers back, `=unencrypted` shows it
    /// on after lookups fell back to plain DNS (#806), `=off` shows it off
    /// with the proxy running (#160). Without it the switch is off.
    static var systemDNS: SystemDNSStatus {
        switch ProcessInfo.processInfo.environment["FREESNITCH_DEMO_SYSTEM_DNS"] {
        case "on": return SystemDNSStatus(enabled: true, pointed: true)
        case "unencrypted": return SystemDNSStatus(enabled: true, pointed: true, unencryptedRecently: 14)
        case "problem":
            return SystemDNSStatus(enabled: true, pointed: false,
                                   problem: "The DNS proxy stopped answering, so this Mac got its own DNS servers back. Turn enforcement off and on to use FreeFirewall again.")
        default: return SystemDNSStatus(enabled: false, pointed: false)
        }
    }

    /// `FREESNITCH_DEMO_REBIND=on`: DNS rebind protection is on (#852).
    /// Without it the switch is off.
    static var rebindProtection: Bool {
        ProcessInfo.processInfo.environment["FREESNITCH_DEMO_REBIND"] == "on"
    }

    /// `FREESNITCH_DEMO_DOH_BACKUP=set`: a backup DNS over HTTPS server is set
    /// (#899); `=answering` shows it after it answered lookups. Without it the
    /// field is empty.
    static var dohBackup: DoHBackupStatus {
        let url = "https://dns.quad9.net/dns-query"
        switch ProcessInfo.processInfo.environment["FREESNITCH_DEMO_DOH_BACKUP"] {
        case "set": return DoHBackupStatus(url: url)
        case "answering": return DoHBackupStatus(url: url, answeredRecently: 23)
        default: return DoHBackupStatus()
        }
    }

    /// `FREESNITCH_DEMO_NO_LOOKUPS=1`: the DNS proxy reports no lookups
    /// arriving, for reviewing what Settings says when Tailscale should pass
    /// lookups on to FreeFirewall but doesn't (#437). Without it they arrive.
    /// `FREESNITCH_DEMO_LOOKUPS_CHECKING=1`: FreeFirewall hasn't watched the
    /// count across a status yet, as right after launch (#729).
    static var lookupsArrive: Bool? {
        guard isOn else { return false }
        if ProcessInfo.processInfo.environment["FREESNITCH_DEMO_LOOKUPS_CHECKING"] == "1" { return nil }
        return ProcessInfo.processInfo.environment["FREESNITCH_DEMO_NO_LOOKUPS"] != "1"
    }

    /// `FREESNITCH_DEMO_REFUSE_LIST_EDITS=1`: taking a name off a list is
    /// refused the way the helper refuses it once the list holds as many hand
    /// edits as it can keep, for reviewing what an open list says (#221).
    static var refusesListEdits: Bool {
        isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_REFUSE_LIST_EDITS"] == "1"
    }

    /// `FREESNITCH_DEMO_REFUSE_PROFILE_SWITCH=1`: switching profiles is refused
    /// the way the helper refuses a profile that is gone, for reviewing what
    /// the menu bar says (#286).
    static var refusesProfileSwitch: Bool {
        isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_REFUSE_PROFILE_SWITCH"] == "1"
    }

    /// `FREESNITCH_DEMO_MONITOR_DOWN=nettop` (or `lsof`, or both, comma
    /// separated): that monitor source reads as not running, for reviewing
    /// what the Monitor says about it (#254).
    static var monitorSourceFailures: [MonitorSourceFailure] {
        guard isOn, let list = ProcessInfo.processInfo.environment["FREESNITCH_DEMO_MONITOR_DOWN"] else { return [] }
        return list.split(separator: ",").compactMap { MonitorSource(rawValue: $0.trimmingCharacters(in: .whitespaces)) }
            .map { MonitorSourceFailure(source: $0.rawValue,
                                        reason: $0 == .nettop ? "exited with status 1" : "could not start (The file “lsof” doesn’t exist.)") }
    }

    /// `FREESNITCH_DEMO_PF_RESTART=1`: enforcement is on, but pf only attaches
    /// FreeFirewall's anchor after the next restart, for reviewing what Settings
    /// and the switch on Profiles say about it (#485).
    static var pfWaitsForRestart: Bool {
        isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_PF_RESTART"] == "1"
    }

    /// `FREESNITCH_DEMO_DNS_LISTENER_LOST=1`: pf holds the rules, but the
    /// DNS proxy's TCP listener on 127.0.0.1 failed, for reviewing what
    /// Settings and the switch on Profiles say about it (#500).
    static var dnsListenerLost: [DNSListenerFailure] {
        guard isOn, ProcessInfo.processInfo.environment["FREESNITCH_DEMO_DNS_LISTENER_LOST"] == "1" else { return [] }
        return [DNSListenerFailure(transport: "tcp", address: "127.0.0.1", reason: "POSIXErrorCode(rawValue: 48): Address already in use")]
    }

    /// `FREESNITCH_DEMO_WINDOW=popover-decisions`: the menu bar panel with an
    /// app opened to its destinations and two rows already denied (#867).
    static var expandedMenubarApp: String? {
        isOn && ProcessInfo.processInfo.environment["FREESNITCH_DEMO_WINDOW"] == "popover-decisions" ? "com.apple.AppStore" : nil
    }

    /// `FREESNITCH_DEMO_SETTINGS_PANE=dns` opens Settings on that pane.
    static var settingsPane: String? {
        isOn ? ProcessInfo.processInfo.environment["FREESNITCH_DEMO_SETTINGS_PANE"] : nil
    }
}
