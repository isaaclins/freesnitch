import SwiftUI
import AppKit
import Combine

@main
struct FreeSnitchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    private let sparkleUpdater = SparkleUpdaterController.shared

    /// Command-1 for the first sidebar row, and so on. Beyond nine there is no
    /// digit left to press, so those pages keep the menu item without a
    /// shortcut rather than being given an arbitrary one.
    private func pageShortcut(_ index: Int) -> KeyEquivalent {
        KeyEquivalent(Character(String(index + 1)))
    }

    var body: some Scene {
        // An App needs a scene, and the app menu's Settings item plus ⌘, come
        // from this one existing. Its content is a redirector rather than the
        // settings UI: Settings is a page of the main window now (#63), so
        // this scene hands the request over and closes itself before it is
        // ever seen.
        Settings {
            SettingsSceneRedirect { delegate.windowManager?.showSettings() }
        }
        .commands {
            CommandGroup(after: .appInfo) {
                CheckForUpdatesView(updater: sparkleUpdater.updater)
                Divider()
                // Positional, not mnemonic: these switch between sidebar
                // pages, and every Mac app with a sidebar or tabs binds that to
                // Command-1 through Command-n. Letter mnemonics belong to
                // commands, and Command-Option-N in particular read as "new".
                // Numbering here follows MainPage.allCases, which is the same
                // order the sidebar draws, so the number you press is the row
                // you see and reordering the sidebar cannot make a shortcut lie.
                ForEach(Array(MainPage.allCases.enumerated()), id: \.element.id) { index, page in
                    Button(page.title) {
                        // Optional: the window manager doesn't exist yet while
                        // the launch-time move question is open (#403).
                        delegate.windowManager?.showPage(page)
                    }
                    .keyboardShortcut(pageShortcut(index), modifiers: .command)
                }
            }
            // Command-F, where every Mac app keeps it. It focuses the search
            // field the current page shows rather than opening a find bar of
            // its own (#96).
            CommandGroup(after: .textEditing) {
                Button("Find") { delegate.windowManager?.focusSearch() }
                    .keyboardShortcut("f", modifiers: .command)
            }
            // View > Hide Map, the menu twin of the Monitor's toolbar button
            // (#475), the way Finder pairs its sidebar button with View >
            // Hide Sidebar so it works without the mouse.
            CommandGroup(after: .sidebar) {
                MonitorMapCommand(delegate: delegate)
            }
            // The CLI was only findable by reading the repository (#423).
            // Help is where a Mac app keeps the way in to what it can do
            // beyond its windows.
            CommandGroup(replacing: .help) {
                Button("Command-Line Tool…") { delegate.windowManager?.showCommandLineSettings() }
                Link("Command-Line Guide", destination: CommandLineTool.guideURL)
            }
        }
    }
}

/// View > Hide Map / Show Map. It flips the same setting as the toolbar
/// button, so the two always agree, and like that button it only does
/// something on the page that has the map.
///
/// Control-Command-M: Finder's Hide Sidebar is Control-Command-S, and plain
/// Command-M (Minimize) and Option-Command-M (Minimize All) are taken.
struct MonitorMapCommand: View {
    /// Observed because the window manager, and with it the model, only
    /// exists once the app has finished launching.
    @ObservedObject var delegate: AppDelegate

    static let shortcut = KeyboardShortcut("m", modifiers: [.control, .command])

    var body: some View {
        if let model = delegate.windowManager?.mainModel {
            MapToggle(model: model)
        } else {
            Button("Hide Map") {}
                .keyboardShortcut(Self.shortcut)
                .disabled(true)
        }
    }

    private struct MapToggle: View {
        @ObservedObject var model: MainWindowModel

        var body: some View {
            Button(model.isMonitorMapVisible ? LocalizedStringKey("Hide Map") : LocalizedStringKey("Show Map")) {
                model.isMonitorMapVisible.toggle()
            }
            .keyboardShortcut(MonitorMapCommand.shortcut)
            .disabled(!model.page.hasMap)
        }
    }
}

/// Sends the standard Settings action to the Settings page of the main window.
///
/// SwiftUI opens the settings scene's window before any SwiftUI lifecycle
/// callback runs, so the window is hidden the moment this view is installed in
/// it and closed on the next turn of the run loop. The user sees the main
/// window switch to Settings, never a second window.
struct SettingsSceneRedirect: NSViewRepresentable {
    let openSettingsPage: () -> Void

    func makeNSView(context: Context) -> NSView { RedirectingView(open: openSettingsPage) }

    func updateNSView(_ nsView: NSView, context: Context) {}

    final class RedirectingView: NSView {
        private let open: () -> Void

        init(open: @escaping () -> Void) {
            self.open = open
            super.init(frame: .zero)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("not used") }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window = window else { return }
            window.alphaValue = 0
            window.setIsVisible(false)
            DispatchQueue.main.async { [weak window, open] in
                window?.close()
                open()
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, ObservableObject {
    let state: AppState
    let systemExtension: SystemExtensionManager
    var menubar: MenubarController!
    var windowManager: WindowManager!

    override init() {
        // Freeze the identity of the bundle this process launched from, so a
        // later in-place update cannot change what this app claims to be.
        AppBundleIdentity.captureRunningIdentity()
        let state = AppState()
        self.state = state
        self.systemExtension = SystemExtensionManager(state: state)
        super.init()
    }

    /// Started by `brew uninstall --cask freefirewall` (`open -n -W FreeFirewall.app
    /// --args --remove-network-extension`): only this app may deactivate its
    /// own network extension, so Homebrew asks it to. This run shows no
    /// window, starts nothing else, removes the filter and the extension, and
    /// exits 0 once macOS confirmed the extension is stopped, 1 otherwise.
    /// `open -W` does not pass that status or the error text on, so the cask
    /// reads the extension list itself afterwards and decides from that, and
    /// reads the reason from the file it passes as `--removal-report` (#396).
    /// Homebrew removes the helper, the pf anchor and the app itself (#391).
    static let removeNetworkExtensionArgument = "--remove-network-extension"
    private var removalAnswer: AnyCancellable?

    private func removeNetworkExtensionAndExit() {
        NSApp.setActivationPolicy(.accessory)
        removalAnswer = systemExtension.$uninstallState
            .receive(on: DispatchQueue.main)
            .sink { answer in
                switch answer {
                case .idle, .deactivating:
                    return
                case .failed(let reason):
                    FileHandle.standardError.write(Data("FreeFirewall could not remove its network extension: \(reason)\n".utf8))
                    if let report = RemovalReport.path(in: CommandLine.arguments) {
                        RemovalReport.write(reason, to: report)
                    }
                    exit(1)
                case .notInstalled, .pendingReboot, .removed:
                    exit(0)
                }
            }
        systemExtension.deactivateForUninstall()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if CommandLine.arguments.contains(Self.removeNetworkExtensionArgument) {
            removeNetworkExtensionAndExit()
            return
        }
        // An update from FreeSnitch lands in FreeSnitch.app: rename it and
        // reopen from FreeFirewall.app before anything registers (#812).
        if InstallLocation.renameLegacyBundleAtLaunch() { return }
        state.applyDockIconPolicy()
        // Opened from the disk image or Downloads: offer to move into
        // Applications first, because nothing else can work from there (#370).
        if InstallLocation.offerMoveAtLaunch() { return }
        // The View menu's map command waits for this (#475).
        objectWillChange.send()
        windowManager = WindowManager(state: state, systemExtension: systemExtension)
        menubar = MenubarController(state: state, systemExtension: systemExtension, windows: windowManager)
        menubar.install()
        if DemoMode.isOn {
            // The demo shows sample data only. It never registers the helper
            // and never talks to one, so on a Mac where FreeFirewall is installed
            // the owner's real traffic cannot end up in a screenshot, and the
            // "approve the helper" banner does not cover the screen under review.
            state.helperInstallState = .enabled
            state.helperConnected = true
            // FREESNITCH_DEMO_APPEARANCE pins the look for screenshots.
            if let pinned = DemoMode.pinnedAppearance { NSApp.appearance = pinned }
            state.monitorSourceFailures = DemoMode.monitorSourceFailures
            state.pfAnchorWaitsForRestart = DemoMode.pfWaitsForRestart
            state.dnsProxyLostListeners = DemoMode.dnsListenerLost
            state.systemDNS = DemoMode.systemDNS
            state.rebindProtection = DemoMode.rebindProtection
            state.dohBackup = DemoMode.dohBackup
            state.blocklistSchedule = BlocklistSchedule(next: Date().addingTimeInterval(5 * 3600))
            if ProcessInfo.processInfo.environment["FREESNITCH_DEMO_SYSTEM_DNS"] != nil {
                state.showDemoEnforcement()
                state.dnsProxyEnabled = true
            }
            if DemoMode.showsVPN {
                // The DNS pane only reaches its VPN answer with the proxy up.
                state.showDemoEnforcement()
                state.dnsProxyEnabled = true
            }
        } else {
            state.helper.registerDaemon()
            // bootstrap() (rule load + monitoring) is driven by HelperClient once
            // the helper is actually reachable. See HelperClient.setConnected.
            state.helper.connect()
        }
        // Seed the initial rule snapshot so the network extension receives the
        // current mode and rules as soon as its XPC listener is available.
        state.syncSharedRules()

        // An old PureSnitch install must not keep filtering next to this one,
        // so this app's own filter starts only once that question is settled:
        // at once for Not Now, after the removal when the user chose Remove.
        //
        // Per-process firewall (Network System Extension). `activate()` is a
        // no-op unless this build embeds one. The monitor-only build does
        // not, so no extension approval prompt appears.
        LegacyPureSnitch.offerRemovalAtLaunch { [systemExtension] in
            if !DemoMode.isOn {
                systemExtension.activate()
            }
        }

        // A menu-bar-only app that shows nothing on first launch reads as
        // broken. Open the monitor once so the helper-approval banner is
        // actually seen.
        if !DemoMode.isOn,
           !UserDefaults.standard.bool(forKey: "PSDidFirstRun") {
            UserDefaults.standard.set(true, forKey: "PSDidFirstRun")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                self?.windowManager.showNetworkMonitor()
            }
        }

        if DemoMode.isOn {
            // Light and dark screenshots without switching the whole Mac.
            if let pinned = DemoMode.pinnedAppearance { NSApp.appearance = pinned }
            seedDemoState()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
                switch ProcessInfo.processInfo.environment["FREESNITCH_DEMO_WINDOW"] {
                case "monitor": self.windowManager.showNetworkMonitor()
                case "rules": self.windowManager.showRulesManager()
                // A rule for Apple's shared web process, named for what it
                // covers rather than after the process (#159), for review.
                // The rule itself is seeded with the others in `seedDemoState`.
                case "rules-webcontent": self.windowManager.showRulesManager()
                // The notice Rules shows while enforcement is off (#874).
                case "rules-enforcement-off": self.windowManager.showRulesManager()
                case "insights": self.windowManager.showInsights()
                // Insights' Silent Allow banner, for review (#434).
                case "insights-silent-allow":
                    self.state.mode = .silentAllow
                    self.windowManager.showInsights()
                case "profiles": self.windowManager.showProfiles()
                case "settings": self.windowManager.showSettings()
                case "cli": self.windowManager.showCommandLineSettings()
                case "uninstall":
                    self.windowManager.showSettings()
                    self.windowManager.uninstallModel.present()
                    // Walks through the steps by itself, so each screen can
                    // be captured without clicking through the dialog.
                    if ProcessInfo.processInfo.environment["FREESNITCH_DEMO_UNINSTALL"] != nil {
                        self.windowManager.uninstallModel.begin()
                    }
                case "popover": self.menubar.showPopover()
                // The same panel with decided rows, for review (#867).
                case "popover-decisions":
                    self.state.rules += [
                        Rule(processBundleId: "com.apple.Music", processPath: "/System/Applications/Music.app", processName: "Music", action: .deny, scope: .process, priority: 100, profile: "default"),
                        Rule(processBundleId: "com.apple.AppStore", processPath: "/System/Applications/App Store.app", processName: "App Store", remoteHost: "apps.mzstatic.com", action: .deny, scope: .domain, priority: 110, profile: "default")
                    ]
                    // Known only by its address: the row shows the name it was
                    // seen under and the address the rule would cover.
                    var seen = Connection(pid: 607, processName: "App Store", processPath: "/System/Applications/App Store.app",
                                          processBundleId: "com.apple.AppStore", remoteHost: "", remoteIP: "17.253.97.204", remotePort: 443,
                                          direction: .outgoing, status: .allowed, bytesIn: 8_300_000, bytesOut: 400_000)
                    seen.resolvedName = "init.itunes.apple.com"
                    self.state.connections.append(seen)
                    self.menubar.showPopover()
                // The banner a copy outside Applications shows, for review.
                case "move-banner":
                    self.state.helperInstallState = .wrongLocation
                    self.windowManager.showNetworkMonitor()
                // The banner a copy shows when the helper runs from another
                // copy of FreeFirewall (#418), for review.
                case "other-copy-banner":
                    self.state.helperOtherCopyPath = NSHomeDirectory() + "/Applications/FreeFirewall.app"
                    self.windowManager.showNetworkMonitor()
                // The connection alert is the app's most consequential screen
                // and the only one that cannot be reached from the sidebar, so
                // without this it is the one screen nobody can review before it
                // ships. The reply is a no-op here; nothing is enforced.
                case "alert": self.seedDemoAlert()
                // An address macOS reported without a port, as for ping (#223).
                case "alert-noport": self.seedDemoAlert(port: 0)
                // A page loaded through Apple's shared web process: for Safari
                // (#881), and for an app that could not be found (#159).
                case "alert-webcontent-app":
                    self.seedDemoAlert(webContent: true, webContentApp: Self.demoSafariPath)
                case "alert-webcontent": self.seedDemoAlert(webContent: true)
                // A browser that has already reached many places, where the
                // alert says how to stop its questions (#880).
                case "alert-browser": self.seedDemoBrowserAlert()
                // A remembered answer the helper did not save (#246), on its
                // own and on top of the next question.
                case "alert-unsaved": self.seedDemoUnsavedAnswer()
                // The real path end to end: the demo alert is answered
                // "Deny, remember" through resolveAlert, and the save goes to a
                // helper demo mode never connects, so the refusal shown is the
                // one the app really produces (#246).
                case "alert-refused":
                    self.seedDemoAlert()
                    if let alert = self.state.pendingAlerts.first {
                        self.state.resolveAlert(alert, allow: false, remember: true)
                    }
                // Two questions in a row: answering the first brings up the
                // next, the case VoiceOver has to hear again (#394).
                case "alert-queue":
                    self.seedDemoAlert()
                    if var next = self.state.pendingAlerts.first?.connection {
                        next.remoteHost = "xp.apple.com"
                        self.state.pendingAlerts.append(AppState.PendingAlert(connection: next) { _, _ in })
                    }
                case "alert-unsaved-next":
                    self.seedDemoUnsavedAnswer()
                    self.seedDemoAlert()
                default: break
                }
            }
        }
    }

    private static let demoSafariPath = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/"
    private static let demoWebKitNetworkingPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"

    private func seedDemoAlert(port: Int = 443, webContent: Bool = false, webContentApp: String? = nil) {
        // Built here rather than picked out of `state.connections`: a running
        // helper replaces that list with live data, so the demo alert appeared
        // or did not depending on what the Mac happened to be doing.
        let now = Date()
        var connection = Connection(pid: 4242,
                                    processName: webContent ? "com.apple.WebKit.Networking" : "Weather",
                                    processPath: webContent ? Self.demoWebKitNetworkingPath : "/System/Applications/Weather.app",
                                    processBundleId: webContent ? "com.apple.WebKit.Networking" : "com.apple.weather",
                                    remoteHost: port == 0 ? "" : webContent ? "securepubads.g.doubleclick.net" : "weatherkit.apple.com",
                                    remoteIP: "17.253.57.198",
                                    remotePort: port,
                                    direction: .outgoing,
                                    status: .pending,
                                    bytesIn: 0,
                                    bytesOut: 0,
                                    countryCode: "NL",
                                    city: "Amsterdam",
                                    latitude: 52.37,
                                    longitude: 4.90,
                                    firstSeen: now,
                                    lastSeen: now)
        connection.webContentApp = webContentApp
        // A chatty app reconnects while it waits, so the demo also shows the
        // count those repeats leave on the question (#245).
        state.pendingAlerts = [AppState.PendingAlert(connection: connection, repeatsAllowed: 2) { _, _ in }]
    }

    private func seedDemoBrowserAlert() {
        state.loadDemoContacts((1...12).map {
            InsightsContact(appIdentity: "com.apple.Safari", destination: "site\($0).example.com")
        })
        let connection = Connection(pid: 4243, processName: "Safari",
                                    processPath: "/Applications/Safari.app",
                                    processBundleId: "com.apple.Safari",
                                    remoteHost: "www.wikipedia.org", remoteIP: "185.15.59.224", remotePort: 443,
                                    direction: .outgoing, status: .pending)
        state.pendingAlerts = [AppState.PendingAlert(connection: connection) { _, _ in }]
    }

    private func seedDemoUnsavedAnswer() {
        let rule = Rule(processBundleId: "com.apple.podcasts",
                        processPath: "/System/Applications/Podcasts.app",
                        processName: "Podcasts",
                        remoteHost: "xp.apple.com",
                        action: .deny,
                        scope: .domain,
                        priority: 100)
        state.unsavedRememberedAnswers.record(UnsavedRememberedAnswer(
            processName: "Podcasts",
            destination: "xp.apple.com",
            allow: false,
            rule: rule,
            reason: String(localized: "The FreeFirewall helper is not connected.")))
    }

    private func seedDemoState() {
        // Synthetic samples for the menubar + popover traffic graph
        var samples: [TrafficSample] = []
        let now = Date()
        for i in 0..<60 {
            let t = now.addingTimeInterval(TimeInterval(i - 60))
            let inB = Int64.random(in: 50_000...450_000)
            let outB = Int64.random(in: 20_000...250_000)
            samples.append(TrafficSample(timestamp: t, bytesIn: inB, bytesOut: outB))
        }
        state.trafficHistory = samples
        // What a running firewall looks like: asking about new connections,
        // with rules and blocklists in force.
        state.mode = .alert
        state.showDemoEnforcement(on: ProcessInfo.processInfo.environment["FREESNITCH_DEMO_WINDOW"] != "rules-enforcement-off")
        if DemoMode.showsPFLeftover { state.showDemoPFLeftover() }
        if DemoMode.showsHelperUpdateRestart { state.showDemoHelperUpdateRestart() }
        if DemoMode.showsSlowHelper {
            state.showDemoSlowHelper()
            systemExtension.status = .active
        }
        state.currentIn = 332_000
        state.currentOut = 2_180_000
        state.deniedCount = 3
        state.incomingCount = 19
        state.unconfirmedCount = 283

        // Synthetic live connections. The map, the monitor tree and the
        // summary are all built from this one list, so they agree with each
        // other. Every app ships with macOS, so its real icon shows on
        // whichever Mac takes the screenshots (#814), and cities are spread across continents so
        // clustering and the antimeridian arc both have something to do.
        typealias Endpoint = (name: String, path: String, bundle: String?, host: String, ip: String,
                              city: String, code: String, lat: Double, lon: Double,
                              bytesIn: Int64, bytesOut: Int64, denied: Bool)
        let endpoints: [Endpoint] = [
            ("Safari", "/Applications/Safari.app", "com.apple.Safari", "www.apple.com", "17.253.144.10", "Cupertino", "US", 37.32, -122.03, 412_000_000, 18_400_000, false),
            ("Safari", "/Applications/Safari.app", "com.apple.Safari", "github.com", "140.82.121.4", "Frankfurt", "DE", 50.11, 8.68, 286_000_000, 31_000_000, false),
            ("Safari", "/Applications/Safari.app", "com.apple.Safari", "www.theverge.com", "151.101.1.52", "London", "GB", 51.51, -0.13, 64_000_000, 2_400_000, false),
            ("Safari", "/Applications/Safari.app", "com.apple.Safari", "stats.g.doubleclick.net", "142.250.27.154", "Brussels", "BE", 50.85, 4.35, 0, 1_200, true),
            ("TV", "/System/Applications/TV.app", "com.apple.TV", "play-edge.itunes.apple.com", "17.253.115.201", "Warsaw", "PL", 52.23, 21.01, 2_940_000_000, 48_000_000, false),
            ("TV", "/System/Applications/TV.app", "com.apple.TV", "is1-ssl.mzstatic.com", "2a01:b740:a42:200::3", "Frankfurt", "DE", 50.11, 8.68, 22_800_000, 1_900_000, false),
            ("TV", "/System/Applications/TV.app", "com.apple.TV", "", "203.0.113.42", "Singapore", "SG", 1.35, 103.82, 5_400_000, 900_000, false),
            ("App Store", "/System/Applications/App Store.app", "com.apple.AppStore", "osxapps.itunes.apple.com", "17.253.27.204", "San Jose", "US", 37.34, -121.89, 1_860_000_000, 9_800_000, false),
            ("App Store", "/System/Applications/App Store.app", "com.apple.AppStore", "apps.mzstatic.com", "17.253.85.201", "Tokyo", "JP", 35.68, 139.69, 412_000_000, 3_100_000, false),
            ("Messages", "/System/Applications/Messages.app", "com.apple.MobileSMS", "init.ess.apple.com", "17.188.182.10", "Amsterdam", "NL", 52.37, 4.90, 768_000_000, 95_000_000, false),
            ("Messages", "/System/Applications/Messages.app", "com.apple.MobileSMS", "content.icloud.com", "17.248.211.66", "Paris", "FR", 48.86, 2.35, 96_000_000, 7_300_000, false),
            ("Music", "/System/Applications/Music.app", "com.apple.Music", "aod.itunes.apple.com", "17.253.53.207", "Stockholm", "SE", 59.33, 18.06, 1_240_000_000, 6_200_000, false),
            ("Mail", "/System/Applications/Mail.app", "com.apple.mail", "imap.mail.me.com", "17.42.251.41", "Ashburn", "US", 39.04, -77.49, 182_000_000, 24_000_000, false),
            ("Mail", "/System/Applications/Mail.app", "com.apple.mail", "outlook.office365.com", "52.97.146.162", "Dublin", "IE", 53.35, -6.26, 96_000_000, 12_000_000, false),
            ("Podcasts", "/System/Applications/Podcasts.app", "com.apple.podcasts", "podcasts.apple.com", "17.253.17.208", "San Francisco", "US", 37.77, -122.42, 322_000_000, 58_000_000, false),
            ("Maps", "/System/Applications/Maps.app", "com.apple.Maps", "gspe35-ssl.ls.apple.com", "17.253.97.202", "São Paulo", "BR", -23.55, -46.63, 80_000_000, 30_000_000, false),
            ("Weather", "/System/Applications/Weather.app", "com.apple.weather", "weatherkit.apple.com", "17.253.57.198", "Sydney", "AU", -33.87, 151.21, 51_500_000, 6_700_000, false)
        ]
        state.connections = endpoints.enumerated().map { index, e in
            // Safari's pages come from the shared WebKit process, as on a real
            // Mac (#881).
            let isSafari = e.name == "Safari"
            var connection = Connection(pid: Int32(600 + index),
                       processName: isSafari ? "com.apple.WebKit.Networking" : e.name,
                       processPath: isSafari ? Self.demoWebKitNetworkingPath : e.path,
                       processBundleId: isSafari ? "com.apple.WebKit.Networking" : e.bundle,
                       remoteHost: e.host,
                       remoteIP: e.ip,
                       remotePort: 443,
                       direction: .outgoing,
                       status: e.denied ? .denied : .allowed,
                       bytesIn: e.bytesIn,
                       bytesOut: e.bytesOut,
                       countryCode: e.code,
                       city: e.city,
                       latitude: e.lat,
                       longitude: e.lon,
                       firstSeen: now.addingTimeInterval(-Double(index) * 90),
                       lastSeen: now.addingTimeInterval(-Double(index) * 3))
            if isSafari { connection.webContentApp = Self.demoSafariPath }
            return connection
        }
        state.totalIn = endpoints.reduce(0) { $0 + $1.bytesIn }
        state.totalOut = endpoints.reduce(0) { $0 + $1.bytesOut }

        // The summary column is the same list, totalled three ways.
        func top<Key: Hashable>(_ key: (Endpoint) -> Key?) -> [(Key, Int64, Int64)] {
            var sums: [Key: (Int64, Int64)] = [:]
            for e in endpoints {
                guard let k = key(e) else { continue }
                let s = sums[k] ?? (0, 0)
                sums[k] = (s.0 + e.bytesIn, s.1 + e.bytesOut)
            }
            return sums.map { ($0.key, $0.value.0, $0.value.1) }
                .sorted { $0.1 + $0.2 > $1.1 + $1.2 }
                .prefix(5).map { $0 }
        }
        let paths = Dictionary(endpoints.map { ($0.name, ($0.bundle, $0.path)) }, uniquingKeysWith: { a, _ in a })
        let bundles = Dictionary(endpoints.map { ($0.ip, $0.bundle ?? $0.name) }, uniquingKeysWith: { a, _ in a })
        let monitorRows = MenubarActivityPicks.monitorRows(for: state.connections) { bundles[$0.remoteIP] ?? $0.processName }
        state.topProcesses = top { $0.name }.map { name, inB, outB in
            AppState.ProcessStats(id: paths[name]?.0 ?? name, name: name, bytesIn: inB, bytesOut: outB,
                                  icon: AppIcon.resolve(bundleId: paths[name]?.0, path: paths[name]?.1, name: name),
                                  monitorRow: monitorRows[paths[name]?.0 ?? name])
        }
        state.topDomains = top { e -> String? in
            let labels = e.host.split(separator: ".")
            return labels.count >= 2 ? labels.suffix(2).joined(separator: ".") : nil
        }.map { domain, inB, outB in
            AppState.DomainStats(id: domain, domain: domain, bytesIn: inB, bytesOut: outB)
        }
        let english = Locale(identifier: "en_US")
        state.topCountries = top { $0.code }.map { code, inB, outB in
            AppState.CountryStats(id: code, country: english.localizedString(forRegionCode: code) ?? code,
                                  countryCode: code, bytesIn: inB, bytesOut: outB)
        }

        // Synthetic rules so the demo showcases the populated Rules manager
        state.rules = [
            Rule(processBundleId: "com.apple.Music", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Music.app", processName: "Music", remoteHost: "*.itunes.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 100, profile: "default", notes: "Allow audio streaming", lastUsedAt: now.addingTimeInterval(-120), hitCount: 482),
            Rule(processBundleId: "com.apple.AppStore", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/App Store.app", processName: "App Store", remoteHost: "*.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 90, profile: "default", lastUsedAt: now.addingTimeInterval(-3600), hitCount: 31),
            Rule(processBundleId: "com.apple.Safari", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/Applications/Safari.app", processName: "Safari", remoteHost: "*.youtube.com", direction: .outgoing, action: .allow, scope: .domain, priority: 80, profile: "default", hitCount: 1290),
            Rule(processBundleId: "com.apple.MobileSMS", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Messages.app", processName: "Messages", remoteHost: "*.ess.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 70, profile: "default", hitCount: 96),
            Rule(processBundleId: "com.apple.podcasts", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Podcasts.app", processName: "Podcasts", remoteHost: "xp.apple.com", direction: .outgoing, action: .deny, scope: .domain, priority: 95, profile: "default", notes: "Block telemetry", hitCount: 211),
            Rule(remoteHost: "*.doubleclick.net", direction: .outgoing, action: .deny, scope: .domain, priority: 60, profile: "default", notes: "Ad/tracker", hitCount: 3771),
            Rule(remoteHost: "*.facebook.com", direction: .outgoing, action: .deny, scope: .domain, priority: 60, profile: "default", notes: "Tracker", hitCount: 845),
            Rule(processBundleId: "com.apple.podcasts", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Podcasts.app", processName: "Podcasts", remoteHost: "podcasts.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", lastUsedAt: now.addingTimeInterval(-40), hitCount: 1204),
            Rule(processBundleId: "com.apple.weather", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Weather.app", processName: "Weather", remoteHost: "*.weather.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", temporary: true, expiresAt: now.addingTimeInterval(3600), hitCount: 12),
            Rule(processBundleId: "com.apple.Safari", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/Applications/Safari.app", processName: "Safari", remoteHost: "github.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", lastUsedAt: now.addingTimeInterval(-300), hitCount: 640),
            Rule(processBundleId: "com.apple.mail", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Mail.app", processName: "Mail", remoteHost: "*.mail.me.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", hitCount: 2210),
            Rule(processBundleId: "com.apple.mail", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Mail.app", processName: "Mail", remoteHost: "outlook.office365.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", hitCount: 388),
            Rule(processBundleId: "com.apple.Safari", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/Applications/Safari.app", processName: "Safari", remoteHost: "*.google-analytics.com", direction: .outgoing, action: .deny, scope: .domain, priority: 60, profile: "default", notes: "Tracker", hitCount: 1532),
            Rule(remoteHost: "*.scorecardresearch.com", direction: .outgoing, action: .deny, scope: .domain, priority: 60, profile: "default", notes: "Tracker", hitCount: 97),
            Rule(processBundleId: "com.apple.Maps", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Maps.app", processName: "Maps", remoteHost: "*.ls.apple.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "default", hitCount: 902),
            Rule(processBundleId: "com.apple.Maps", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Maps.app", processName: "Maps", remoteHost: "17.253.0.0/16", remoteIP: "17.253.0.0/16", direction: .outgoing, action: .ask, scope: .ip, priority: 40, profile: "default", hitCount: 0)
        ]
        if ProcessInfo.processInfo.environment["FREESNITCH_DEMO_WINDOW"] == "rules-webcontent" {
            state.rules.append(Rule(processPath: Self.demoWebKitNetworkingPath, processName: "com.apple.WebKit.Networking",
                                    remoteHost: "*.doubleclick.net", direction: .outgoing, action: .deny, scope: .domain,
                                    priority: 60, profile: "default", hitCount: 74))
        }

        // Rules of a profile that isn't active, so the Rules window shows
        // them as not in force and the Profiles counts include them.
        state.adoptDemoRulesInEveryProfile(state.rules + [
            Rule(processBundleId: "com.apple.iCal", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Calendar.app", processName: "Calendar", remoteHost: "outlook.office365.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "Work", hitCount: 0),
            Rule(processBundleId: "com.apple.Notes", processTeamId: CodeSigningIdentity.appleTeam, processPath: "/System/Applications/Notes.app", processName: "Notes", remoteHost: "*.icloud.com", direction: .outgoing, action: .allow, scope: .domain, priority: 50, profile: "Work", hitCount: 0)
        ])

        // Synthetic blocklists. They are seeded straight into the profile
        // snapshot, which is where every screen reads them from (#135).
        let blocklists = [
            BlocklistInfo(name: "FireHOL", url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", enabled: true, entryCount: 3768),
            BlocklistInfo(name: "NoCoin", url: "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt", enabled: true, entryCount: 313),
            BlocklistInfo(name: "URLhaus", url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", enabled: true, entryCount: 513),
            BlocklistInfo(name: "Anti PopAds", url: "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.2o7Net/hosts", enabled: true, entryCount: 755),
            BlocklistInfo(name: "Peter Lowe", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts", enabled: true, entryCount: 3509),
            BlocklistInfo(name: "Ad Way", url: "https://adaway.org/hosts.txt", enabled: true, entryCount: 6540),
            BlocklistInfo(name: "Anudeep", url: "https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt", enabled: true, entryCount: 42258),
            BlocklistInfo(name: "KADhosts", url: "https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt", enabled: true, entryCount: 48346),
            BlocklistInfo(name: "OISD", url: "https://big.oisd.nl/hosts", enabled: true, entryCount: 57167),
            BlocklistInfo(name: "HaGeZi Multi Light", url: "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/light.txt", enabled: true, entryCount: 60913),
            BlocklistInfo(name: "1Host Lite", url: "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/hosts.txt", enabled: true, entryCount: 94647),
            BlocklistInfo(name: "HaGeZi Threat", url: "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/tif.txt", enabled: true, entryCount: 301675)
        ]

        seedDemoProfiles(blocklists: blocklists)
    }

    /// Profiles live in the helper, so without this the Profiles screen is
    /// empty in demo mode and cannot be reviewed before it ships.
    private func seedDemoProfiles(blocklists: [BlocklistInfo]) {
        let lists = Array(blocklists.prefix(6))
        let home = Profile(name: "default",
                           mode: .alert,
                           icon: "house",
                           isActive: true,
                           blocklistIDs: Set(lists.prefix(3).map(\.id)))
        let cafe = Profile(name: "Cafe",
                           mode: .silentDeny,
                           icon: "cup.and.saucer",
                           blocklistIDs: Set(lists.map(\.id)))
        let work = Profile(name: "Work",
                           mode: .silentAllow,
                           icon: "building.2",
                           blocklistIDs: [])
        let snapshot = ProfileSnapshot(
            profiles: [home, cafe, work],
            activeProfile: home.name,
            alwaysRuleCount: 9,
            activeProfileRuleCount: 3,
            blocklists: blocklists,
            selectedBlocklistIDs: home.blocklistIDs,
            bindings: [
                ProfileNetworkBinding(profileName: "default", gatewayMAC: "a4:2b:8c:11:04:9f"),
                ProfileNetworkBinding(profileName: "Cafe", gatewayMAC: "de:ad:be:ef:00:11")
            ],
            currentGatewayMAC: "a4:2b:8c:11:04:9f",
            notice: nil,
            canUndo: false)
        ProfileClient.shared.adoptDemoSnapshot(snapshot)
    }

    /// Once the bundle is gone (the uninstall moved it to the Trash, or it was
    /// dragged there), quitting ends the process outright from every path,
    /// the menu bar and ⌘Q included: the orderly shutdown from a bundle that
    /// is no longer there is where 1.1.0 hung until Force Quit (#391).
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if !FileManager.default.fileExists(atPath: Bundle.main.bundlePath) {
            menubar?.removeStatusItem()
            exit(0)
        }
        return .terminateNow
    }

    /// The status item is the last visible trace of the app, so it goes before
    /// the process does rather than at whatever moment AppKit gets around to it.
    func applicationWillTerminate(_ notification: Notification) {
        menubar?.removeStatusItem()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        // Not set yet while the launch-time move question is on screen.
        windowManager?.showMainWindow()
        return true
    }
}
