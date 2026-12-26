import AppKit

extension NSPanel {
    /// Keeps the connection alert on screen until it is answered or times out.
    ///
    /// AppKit hides a panel as soon as its app is no longer in front, so a
    /// click in another app took the open question away with it (#945).
    /// Hiding FreeFirewall (Command-H, or Hide Others in another app) did the
    /// same, so the alert also stays out of that (#948).
    /// `onAllSpaces` is the preference from Settings and the only thing that
    /// decides that. Hardcoding canJoinAllSpaces made the switch do nothing
    /// (#119).
    func keepAlertOnScreen(onAllSpaces: Bool) {
        hidesOnDeactivate = false
        canHide = false
        collectionBehavior = onAllSpaces
            ? [.canJoinAllSpaces, .fullScreenAuxiliary]
            : [.moveToActiveSpace, .fullScreenAuxiliary]
    }
}
