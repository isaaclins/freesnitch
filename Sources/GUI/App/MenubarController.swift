import AppKit
import SwiftUI
import Combine

/// Whether the menu bar panel is on screen. The popover keeps its SwiftUI view
/// alive while closed, so the view's own `onAppear` runs only the first time.
@MainActor
final class MenubarPanelPresence: ObservableObject {
    @Published fileprivate(set) var isShown = false
}

@MainActor
final class MenubarController {
    private let state: AppState
    private let systemExtension: SystemExtensionManager
    private let windows: WindowManager
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private var trafficCancellable: AnyCancellable?
    private let presence = MenubarPanelPresence()
    private var presenceCancellable: AnyCancellable?

    init(state: AppState, systemExtension: SystemExtensionManager, windows: WindowManager) {
        self.state = state
        self.systemExtension = systemExtension
        self.windows = windows
    }

    func install() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            button.imagePosition = .imageOnly
            button.action = #selector(handleClick(_:))
            button.target = self
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        popover = NSPopover()
        // A transient popover closes on a click in another app, which a demo in
        // the background has to survive (#943).
        popover.behavior = DemoMode.staysInBackground ? .applicationDefined : .transient
        DemoMode.keepKeyboardAwayFromPopovers()
        popover.animates = true
        // A popover takes its look from the menu bar, not from NSApp, so the
        // demo's pinned appearance has to be set on it too, or a dark
        // screenshot comes out with light-mode text on a dark panel (#814).
        if let pinned = DemoMode.pinnedAppearance { popover.appearance = pinned }
        let popoverView = MenubarPopoverView(systemExtension: systemExtension,
                                              close: { [weak self] in self?.popover.performClose(nil) })
            .environmentObject(state)
            .environmentObject(windows)
            .environmentObject(presence)
            .frame(width: MenubarPopoverView.width)
        let hosting = NSHostingController(rootView: popoverView)
        // The popover is as tall as what it has to say. Pinned to 540 points
        // it clipped its own header and its last menu item as soon as a helper
        // banner appeared, because the content simply overflowed the frame
        // (#91). `preferredContentSize` keeps the popover tracking the height
        // SwiftUI actually needs, banner or no banner.
        hosting.sizingOptions = [.preferredContentSize]
        popover.contentViewController = hosting
        // Only this popover: the mode and profile pickers inside it are
        // popovers too, and closing one of those is not closing the panel.
        presenceCancellable = Publishers.Merge(
            NotificationCenter.default.publisher(for: NSPopover.willShowNotification, object: popover).map { _ in true },
            NotificationCenter.default.publisher(for: NSPopover.didCloseNotification, object: popover).map { _ in false }
        )
        .sink { [presence] shown in presence.isShown = shown }

        render()

        // Redraw on traffic, helper health, filter readiness and when the
        // user toggles the speed readout in Settings.
        trafficCancellable = Publishers.MergeMany(
            state.$trafficHistory.map { _ in () }.eraseToAnyPublisher(),
            state.$helperConnected.map { _ in () }.eraseToAnyPublisher(),
            state.$helperInstallState.map { _ in () }.eraseToAnyPublisher(),
            state.$filterSnapshotStatus.map { _ in () }.eraseToAnyPublisher(),
            state.$extensionRules.map { _ in () }.eraseToAnyPublisher(),
            systemExtension.$status.map { _ in () }.eraseToAnyPublisher(),
            state.$showSpeedsInMenuBar.map { _ in () }.eraseToAnyPublisher()
        )
        .receive(on: RunLoop.main)
        .sink { [weak self] _ in self?.render() }
    }

    /// Takes the status item out of the menu bar before the process goes away.
    ///
    /// Quitting removes it anyway, but the uninstall ends with a bundle that is
    /// already in the Trash, and an icon that outlives the app it belongs to is
    /// exactly what made "FreeFirewall has been removed" read as a lie (#133).
    func removeStatusItem() {
        guard let statusItem else { return }
        trafficCancellable?.cancel()
        trafficCancellable = nil
        NSStatusBar.system.removeStatusItem(statusItem)
        self.statusItem = nil
    }

    /// Opens the panel without a click, so the one screen that is reached only
    /// from the menu bar can still be reviewed on screen before it ships.
    func showPopover() {
        guard let button = statusItem?.button, !popover.isShown else { return }
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        DemoMode.activateApp()
    }

    @objc private func handleClick(_ sender: AnyObject?) {
        guard let button = statusItem.button else { return }
        if let event = NSApp.currentEvent, event.type == .rightMouseUp {
            showContextMenu()
            return
        }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            DemoMode.activateApp()
        }
    }

    private func showContextMenu() {
        let menu = NSMenu()
        // Same numbering as the sidebar and the app menu, so this menu teaches
        // the binding instead of contradicting it. All five pages are listed:
        // leaving two of them out was how Profiles ended up unreachable from
        // the keyboard.
        menu.addItem(makeItem(String(localized: "Network Monitor"), #selector(openMonitor), keyEq: "1", modifiers: [.command]))
        menu.addItem(makeItem(String(localized: "Rules"), #selector(openRules), keyEq: "2", modifiers: [.command]))
        menu.addItem(makeItem(String(localized: "Insights"), #selector(openInsights), keyEq: "3", modifiers: [.command]))
        menu.addItem(makeItem(String(localized: "Profiles"), #selector(openProfiles), keyEq: "4", modifiers: [.command]))
        // Settings keeps Command-comma as well: that one is a system-wide
        // convention and people press it wherever Settings happens to sit.
        menu.addItem(makeItem(String(localized: "Settings"), #selector(openSettings), keyEq: ",", modifiers: [.command]))
        menu.addItem(.separator())
        let modeMenu = NSMenu(title: String(localized: "Mode"))
        modeMenu.addItem(makeItem(String(localized: "Alert", comment: "Menu item: switches to Alert mode"), #selector(modeAlert), keyEq: "", state: state.mode == .alert ? .on : .off))
        modeMenu.addItem(makeItem(String(localized: "Silent Allow"), #selector(modeAllow), keyEq: "", state: state.mode == .silentAllow ? .on : .off))
        modeMenu.addItem(makeItem(String(localized: "Silent Deny"), #selector(modeDeny), keyEq: "", state: state.mode == .silentDeny ? .on : .off))
        let modeItem = NSMenuItem(title: String(localized: "Mode"), action: nil, keyEquivalent: "")
        modeItem.submenu = modeMenu
        menu.addItem(modeItem)
        menu.addItem(.separator())
        menu.addItem(makeItem(String(localized: "Quit FreeFirewall"), #selector(quit), keyEq: "q"))
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    private func makeItem(
        _ title: String,
        _ sel: Selector,
        keyEq: String,
        modifiers: NSEvent.ModifierFlags = [],
        state: NSControl.StateValue = .off
    ) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: sel, keyEquivalent: keyEq)
        item.keyEquivalentModifierMask = modifiers
        item.target = self
        item.state = state
        return item
    }

    @objc private func openMonitor() { windows.showNetworkMonitor() }
    @objc private func openRules() { windows.showRulesManager() }
    @objc private func openInsights() { windows.showInsights() }
    @objc private func openProfiles() { windows.showProfiles() }
    @objc private func openSettings() { windows.showSettings() }
    @objc private func modeAlert() { state.setMode(.alert) }
    @objc private func modeAllow() { state.setMode(.silentAllow) }
    @objc private func modeDeny() { state.setMode(.silentDeny) }
    @objc private func quit() { NSApp.terminate(nil) }

    /// Draws the status item the way AppKit expects: a template symbol that the
    /// system recolours for light, dark, high-contrast and tinted menu bars.
    /// The previous version hand-drew pink and blue text into a non-template
    /// bitmap, which is what users saw as "the menu icon is 2 colours".
    private func render() {
        guard let statusItem, let button = statusItem.button else { return }

        let filtering = isFilterReady
        let symbol = filtering ? "record.circle" : "shield.slash"
        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: "FreeFirewall")?
            .withSymbolConfiguration(config)
        image?.isTemplate = true
        button.image = image

        if state.showSpeedsInMenuBar {
            statusItem.length = NSStatusItem.variableLength
            button.imagePosition = .imageLeft
            button.font = MenuBarSpeed.font
            button.title = MenuBarSpeed.title(bytesIn: state.currentIn, bytesOut: state.currentOut)
        } else {
            statusItem.length = NSStatusItem.squareLength
            button.imagePosition = .imageOnly
            button.title = ""
        }

        button.toolTip = tooltip
        button.setAccessibilityLabel("FreeFirewall: \(tooltip)")
    }

    private var isFilterReady: Bool {
        systemExtension.status == .active && (state.filterSnapshotStatus.isReady || state.extensionRules.holdsRules)
    }

    private var tooltip: String {
        guard isFilterReady else {
            switch systemExtension.status {
            case .needsApproval:
                return String(localized: "Firewall not filtering. Approve FreeFirewall under General > Login Items & Extensions > Network Extensions")
            case .failed(let message):
                return String(localized: "Firewall not filtering: \(message)")
            case .unsupported:
                return String(localized: "Firewall not filtering. Network Extension unavailable in this build")
            case .activating:
                return String(localized: "Firewall not filtering yet. Network Extension is starting")
            case .active:
                switch state.filterSnapshotStatus.state {
                case .unavailable:
                    return String(localized: "Firewall not filtering. Rule snapshot unavailable")
                case .invalid:
                    return String(localized: "Firewall not filtering. Rule snapshot invalid")
                case .ready:
                    break
                }
            case .idle:
                // Also the state after the filter was turned off or removed
                // (#335), where "yet" would promise it comes back.
                return String(localized: "Firewall not filtering")
            }
            return String(localized: "Firewall not filtering")
        }
        if !state.filterSnapshotStatus.isReady {
            return String(localized: "Firewall filtering with the previous rules. The last change is not applied yet")
        }
        if !state.helperConnected {
            return String(localized: "Firewall filtering is active. Traffic monitor helper is not connected")
        }
        return "↓ \(PSFormat.bytesPerSec(state.currentIn))  ↑ \(PSFormat.bytesPerSec(state.currentOut))"
    }
}

extension WindowManager: ObservableObject {}
