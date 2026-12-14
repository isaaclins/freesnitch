// Prints what VoiceOver reads in a running FreeFirewall, and where Tab goes.
//
//   FREESNITCH_DEMO=1 FREESNITCH_DEMO_WINDOW=rules <path to FreeFirewall.app>/Contents/MacOS/FreeFirewall &
//   swift Scripts/accessibility_tree.swift <pid>          # every window's tree
//   swift Scripts/accessibility_tree.swift <pid> tab 20   # press Tab 20 times
//   swift Scripts/accessibility_tree.swift <pid> listen 15  # print announcements for 15 s
//
// FREESNITCH_DEMO_WINDOW=alert-queue shows two questions in a row: listen,
// then press Return in the alert, and both should be announced.
//
// Each line is one element: role, name (title or description), value, help,
// and the custom actions VoiceOver offers. A control VoiceOver would read
// without a name is marked "<< NO NAME >>". The terminal that runs this needs
// Accessibility access (System Settings > Privacy & Security > Accessibility).
// Used for the full check in #394; see ACCESSIBILITY.md.
import AppKit
import ApplicationServices

func attr(_ e: AXUIElement, _ a: String) -> AnyObject? {
    var v: AnyObject?
    return AXUIElementCopyAttributeValue(e, a as CFString, &v) == .success ? v : nil
}

func text(_ e: AXUIElement, _ a: String) -> String {
    if let s = attr(e, a) as? String { return s }
    if let n = attr(e, a) as? NSNumber { return n.stringValue }
    return ""
}

func describe(_ e: AXUIElement) -> String {
    let role = text(e, kAXRoleAttribute), subrole = text(e, kAXSubroleAttribute)
    let title = text(e, kAXTitleAttribute), name = text(e, kAXDescriptionAttribute)
    var value = text(e, kAXValueAttribute)
    if value.count > 60 { value = String(value.prefix(60)) + "…" }
    var out = role + (subrole.isEmpty ? "" : "/\(subrole)")
    if !title.isEmpty { out += " title=\"\(title)\"" }
    if !name.isEmpty { out += " name=\"\(name)\"" }
    if !value.isEmpty { out += " value=\"\(value)\"" }
    let help = text(e, kAXHelpAttribute)
    if !help.isEmpty { out += " help=\"\(help)\"" }
    if text(e, kAXEnabledAttribute) == "0" { out += " [dimmed]" }
    var labelledBy = ""
    if let t = attr(e, kAXTitleUIElementAttribute) {
        let label = t as! AXUIElement
        labelledBy = text(label, kAXValueAttribute) + text(label, kAXTitleAttribute)
        out += " labelledBy=\"\(labelledBy)\""
    }
    var names: CFArray?
    if AXUIElementCopyActionNames(e, &names) == .success, let actions = names as? [String] {
        let custom = actions.compactMap { action -> String? in
            action.components(separatedBy: "\n").first { $0.hasPrefix("Name:") }.map { String($0.dropFirst(5)) }
        }
        if !custom.isEmpty { out += " actions=" + custom.joined(separator: "|") }
    }
    let controls = ["AXButton", "AXCheckBox", "AXPopUpButton", "AXMenuButton", "AXRadioButton",
                    "AXTextField", "AXTextArea", "AXSlider", "AXImage", "AXLink", "AXComboBox"]
    let windowButton = ["AXCloseButton", "AXMinimizeButton", "AXFullScreenButton", "AXZoomButton"].contains(subrole)
    // A field with a placeholder ("Search") is read by it.
    let placeholder = text(e, kAXPlaceholderValueAttribute)
    if controls.contains(role), title.isEmpty, name.isEmpty, labelledBy.isEmpty, placeholder.isEmpty, !windowButton,
       !subrole.hasPrefix("AXIncrement"), !subrole.hasPrefix("AXDecrement") {
        out += "   << NO NAME >>"
    }
    return out
}

func dump(_ e: AXUIElement, depth: Int) {
    print(String(repeating: "  ", count: depth) + describe(e))
    for child in (attr(e, kAXChildrenAttribute) as? [AXUIElement]) ?? [] { dump(child, depth: depth + 1) }
}

let args = CommandLine.arguments
guard args.count > 1, let pid = pid_t(args[1]) else {
    print("usage: accessibility_tree.swift <pid> [tab <count> | listen <seconds>]"); exit(2)
}
guard AXIsProcessTrusted() else {
    print("This terminal needs Accessibility access to read another app."); exit(1)
}
let app = AXUIElementCreateApplication(pid)
if args.count > 3, args[2] == "listen", let seconds = Double(args[3]) {
    var observer: AXObserver?
    AXObserverCreateWithInfoCallback(pid, { _, _, _, info, _ in
        let announcement = (info as NSDictionary)[NSAccessibility.NotificationUserInfoKey.announcement.rawValue] ?? "?"
        print(Date(), "announced:", announcement)
        fflush(stdout)
    }, &observer)
    guard let observer else { print("Could not observe \(pid)."); exit(1) }
    var result = AXError.cannotComplete
    for _ in 0..<500 where result != .success {
        result = AXObserverAddNotification(observer, app, NSAccessibility.Notification.announcementRequested.rawValue as CFString, nil)
        if result != .success { usleep(10_000) }
    }
    guard result == .success else { print("Could not listen to \(pid): \(result.rawValue)"); exit(1) }
    CFRunLoopAddSource(CFRunLoopGetCurrent(), AXObserverGetRunLoopSource(observer), .defaultMode)
    CFRunLoopRunInMode(.defaultMode, seconds, false)
} else if args.count > 3, args[2] == "tab", let count = Int(args[3]) {
    NSRunningApplication(processIdentifier: pid)?.activate()
    usleep(500_000)
    for step in 0..<count {
        let focused = attr(app, kAXFocusedUIElementAttribute).map { describe($0 as! AXUIElement) } ?? "(nothing focused)"
        print(step, focused)
        let source = CGEventSource(stateID: .hidSystemState)
        CGEvent(keyboardEventSource: source, virtualKey: 48, keyDown: true)?.postToPid(pid)
        CGEvent(keyboardEventSource: source, virtualKey: 48, keyDown: false)?.postToPid(pid)
        usleep(250_000)
    }
} else {
    for window in (attr(app, kAXChildrenAttribute) as? [AXUIElement]) ?? [] where text(window, kAXRoleAttribute) != "AXMenuBar" {
        dump(window, depth: 0)
    }
}
