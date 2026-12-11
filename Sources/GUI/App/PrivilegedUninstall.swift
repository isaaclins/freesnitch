import AppKit
import Foundation

/// Performs the privileged half of an uninstall, behind one authorization
/// prompt, the way any consumer application removes itself.
///
/// Why this exists: the Uninstall screen used to print a list of `sudo`
/// commands and tell the user to run them in Terminal, including
/// `sudo bash Scripts/uninstall_freefirewall.sh`, a script that only exists in a
/// source checkout. Anyone who installed from the DMG was handed instructions
/// that could not be followed at all. An uninstaller that cannot uninstall is
/// not an uninstaller.
///
/// Everything this touches is a fixed, absolute, compile-time path, the same
/// set the shipped script guards with `assert_exact_path`. Nothing here is
/// assembled from a bundle path, a preference, or any other value that varies
/// at runtime, so this cannot be steered into deleting something else.
enum PrivilegedUninstall {
    enum Failure: Error, Equatable {
        case cancelled
        /// `step` is the privileged step that stopped the run, or nil when the
        /// exit code is not one of `Step`'s.
        case failed(String, step: Step?)
    }

    /// The privileged steps, by the exit code each one stops the script with.
    /// `do shell script` reports a command's exit status as the error number.
    enum Step: Int, CaseIterable {
        case emptyAnchorFile = 81
        case flushAnchor = 82
        case loadEmptyAnchor = 83
        case commandLink = 84
        case insights = 85
        case database = 86

        /// What was left, said so the person knows what is still on the Mac.
        var failureDescription: String {
            switch self {
            case .emptyAnchorFile:
                return String(localized: "FreeFirewall couldn’t empty the firewall rules file macOS loads at startup.")
            case .flushAnchor, .loadEmptyAnchor:
                return String(localized: "FreeFirewall couldn’t clear its firewall rules from the packet filter.")
            case .commandLink:
                return String(localized: "FreeFirewall couldn’t remove the freefirewall command from /usr/local/bin.")
            case .insights:
                return String(localized: "FreeFirewall couldn’t delete its connection history.")
            case .database:
                return String(localized: "FreeFirewall couldn’t delete its rules database.")
            }
        }

        /// Whether FreeFirewall's rules may still be loaded in pf when this step
        /// is the one that failed. The first three steps are the ones that
        /// empty the rules file and the anchor, so after a failure there the
        /// Mac may still be filtering with the old rules. The later steps run
        /// only after the anchor was flushed and loaded empty (#619).
        var firewallRulesMayRemain: Bool {
            switch self {
            case .emptyAnchorFile, .flushAnchor, .loadEmptyAnchor: return true
            case .commandLink, .insights, .database: return false
            }
        }

        /// The headline of the Uninstall screen when this step failed. It names
        /// what is left, so a failed data step no longer says the firewall
        /// rules were not removed (#619).
        var failureHeadline: String {
            switch self {
            case .emptyAnchorFile:
                return String(localized: "FreeFirewall couldn’t empty its firewall rules file")
            case .flushAnchor, .loadEmptyAnchor:
                return String(localized: "FreeFirewall couldn’t clear its firewall rules")
            case .commandLink:
                return String(localized: "FreeFirewall couldn’t remove the freefirewall command")
            case .insights:
                return String(localized: "FreeFirewall couldn’t delete its connection history")
            case .database:
                return String(localized: "FreeFirewall couldn’t delete its rules database")
            }
        }

        /// The body under that headline. It only says FreeFirewall has stopped
        /// filtering when the firewall rules were cleared before this step.
        var failureBody: String {
            if firewallRulesMayRemain {
                return String(localized: "FreeFirewall is turned off, but its firewall rules may still be loaded, so this Mac may still be filtering with them. Try again to clear them.")
            }
            return String(localized: "FreeFirewall is turned off and its firewall rules are cleared, so it isn’t protecting this Mac. Try again to remove the rest.")
        }

        /// What the command itself said, out of a `failureReason` for this
        /// step: the reason starts with `failureDescription`, which the
        /// headline already says, so the screen shows only the rest.
        func commandMessage(in reason: String) -> String {
            guard reason.hasPrefix(failureDescription) else { return reason }
            return String(reason.dropFirst(failureDescription.count))
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    /// Flush the shared anchor, then remove root-owned data, then the app.
    ///
    /// Order matters: the anchor is flushed while the app is still on disk,
    /// and the bundle goes last because the helper binary lives inside it.
    ///
    /// The anchor is emptied and flushed, never deleted, and pf is never
    /// disabled globally: `/etc/pf.conf` still references the `puresnitch`
    /// anchor, and removing the file while pf.conf points at it would strand
    /// the user's firewall configuration. Emptying the file matters as much as
    /// the flush: pf.conf loads it at boot, and so does any VPN or tool that
    /// reloads pf.conf, so rules left in it came back after FreeFirewall was
    /// gone (issue #192).
    ///
    /// The `freefirewall` command link from Settings > Command Line goes too, but
    /// only while it still points into the app: a file the user put there
    /// themselves is left alone (#423).
    ///
    /// Every step ends in `|| exit <code>`, so the first one that fails stops
    /// the script and reports which step it was. They used to be joined by
    /// plain semicolons, and the exit status was that of the last command
    /// only: a pf flush that failed was hidden by a removal that worked, and
    /// the app moved itself to the Trash and said it was gone (#271). The
    /// codes are the cases of `Step`.
    /// pfctl's output is dropped, as `Scripts/uninstall_freefirewall.sh` does:
    /// it writes "rules cleared" and ALTQ notes to stderr even when it works,
    /// and `do shell script` would show all of that as the error message of a
    /// later step that failed. The step sentence says what went wrong.
    private static let keepDatabase = """
    do shell script "if [ -f /etc/pf.anchors/puresnitch ]; then /bin/echo '# FreeFirewall pf anchor - FreeFirewall was uninstalled, so it holds no rules.' > /etc/pf.anchors/puresnitch || exit 81; fi; \
    /sbin/pfctl -a puresnitch -F all >/dev/null 2>&1 || exit 82; \
    /sbin/pfctl -a puresnitch -f /dev/null >/dev/null 2>&1 || exit 83; \
    if /usr/bin/readlink /usr/local/bin/freefirewall | /usr/bin/grep -qxF /Applications/FreeFirewall.app/Contents/Helpers/freefirewall; then /bin/rm -f /usr/local/bin/freefirewall || exit 84; fi; \
    if /usr/bin/readlink /usr/local/bin/freesnitch | /usr/bin/grep -qxF /Applications/FreeSnitch.app/Contents/Helpers/freesnitch; then /bin/rm -f /usr/local/bin/freesnitch || exit 84; fi; \
    /bin/rm -rf '/Library/Application Support/FreeSnitch/Insights' || exit 85" with administrator privileges
    """

    /// The same, plus the policy database. Separate constant rather than a
    /// flag spliced into a string, so both forms stay literal and auditable.
    /// The database goes with its SQLite companion files: in WAL mode recent
    /// writes live in `-wal` beside it until a checkpoint, so deleting only
    /// the main file left policy records behind (#237).
    private static let removeDatabase = """
    do shell script "if [ -f /etc/pf.anchors/puresnitch ]; then /bin/echo '# FreeFirewall pf anchor - FreeFirewall was uninstalled, so it holds no rules.' > /etc/pf.anchors/puresnitch || exit 81; fi; \
    /sbin/pfctl -a puresnitch -F all >/dev/null 2>&1 || exit 82; \
    /sbin/pfctl -a puresnitch -f /dev/null >/dev/null 2>&1 || exit 83; \
    if /usr/bin/readlink /usr/local/bin/freefirewall | /usr/bin/grep -qxF /Applications/FreeFirewall.app/Contents/Helpers/freefirewall; then /bin/rm -f /usr/local/bin/freefirewall || exit 84; fi; \
    if /usr/bin/readlink /usr/local/bin/freesnitch | /usr/bin/grep -qxF /Applications/FreeSnitch.app/Contents/Helpers/freesnitch; then /bin/rm -f /usr/local/bin/freesnitch || exit 84; fi; \
    /bin/rm -rf '/Library/Application Support/FreeSnitch/Insights' || exit 85; \
    /bin/rm -f '/Library/Application Support/FreeSnitch/freesnitch.sqlite' '/Library/Application Support/FreeSnitch/freesnitch.sqlite-wal' '/Library/Application Support/FreeSnitch/freesnitch.sqlite-shm' '/Library/Application Support/FreeSnitch/freesnitch.sqlite-journal' || exit 86" with administrator privileges
    """

    /// Move the app bundle to the Trash instead of deleting it.
    ///
    /// The network extension is already stopped by the time this runs: the
    /// uninstall only gets here after macOS answered the deactivation request.
    /// Moving the app to the Trash used to be what made macOS remove an
    /// embedded system extension too, and Objective Development still tell
    /// Little Snitch users to uninstall that way, but since macOS 15.3 it no
    /// longer does. The explicit deactivation before this is the removal; the
    /// Trash keeps the app recoverable rather than deleted outright.
    static func trashApplicationBundle(completion: @escaping (String?) -> Void) {
        // A demo never moves the real app to the Trash (#389).
        guard !DemoMode.isOn else { completion(nil); return }
        let bundleURL = Bundle.main.bundleURL
        NSWorkspace.shared.recycle([bundleURL]) { _, error in
            DispatchQueue.main.async {
                completion(error?.localizedDescription)
            }
        }
    }

    /// Blocks on the authorization prompt; call it off the main thread.
    static func run(removingDatabase: Bool) -> Result<Void, Failure> {
        // A demo never runs the privileged removal (#389).
        guard !DemoMode.isOn else { return .success(()) }
        let source = removingDatabase ? removeDatabase : keepDatabase
        guard let appleScript = NSAppleScript(source: source) else {
            return .failure(.failed(String(localized: "The uninstall could not be prepared."), step: nil))
        }
        var errorInfo: NSDictionary?
        appleScript.executeAndReturnError(&errorInfo)
        guard let errorInfo else { return .success(()) }

        let code = (errorInfo[NSAppleScript.errorNumber] as? Int) ?? 0
        if code == -128 { return .failure(.cancelled) }
        let message = (errorInfo[NSAppleScript.errorMessage] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return .failure(.failed(failureReason(code: code, message: message), step: Step(rawValue: code)))
    }

    /// The sentence the Uninstall screen shows for a failed run: which step
    /// stopped it, then what the command itself said, if anything (#271).
    static func failureReason(code: Int, message: String) -> String {
        guard let step = Step(rawValue: code) else {
            return message.isEmpty ? String(localized: "The privileged uninstall did not complete.") : message
        }
        // With nothing on stderr, AppleScript fills in its own generic text;
        // under a sentence that already names the step it only adds noise.
        let generic = message.isEmpty || message == "The command exited with a non-zero status."
        return generic ? step.failureDescription : step.failureDescription + "\n" + message
    }

    /// User-level leftovers. No authorization needed, so this is separate:
    /// asking for a password to delete files the user already owns would be
    /// theatre.
    ///
    /// Returns the paths that are still on disk afterwards, written the way a
    /// person reads them (`~/Library/...`). Each one is checked after the
    /// attempt rather than trusted from the absence of an error, so the
    /// ending never says the data is gone while some of it is not (#272).
    static func removeUserData() -> [String] {
        // A demo never deletes the real install's data (#389).
        guard !DemoMode.isOn else { return [] }
        let home = FileManager.default.homeDirectoryForCurrentUser
        let targets = [
            home.appendingPathComponent("Library/Group Containers/BHAF4L4726.io.isaaclins.freesnitch"),
            home.appendingPathComponent("Library/Application Support/FreeSnitch"),
            home.appendingPathComponent("Library/Preferences/io.isaaclins.freesnitch.plist")
        ]
        // The preferences daemon keeps its own copy and would write the plist
        // back; dropping the domain is what actually forgets it. Done first,
        // so the plist is not written again after it was checked.
        UserDefaults.standard.removePersistentDomain(forName: AppConstants.bundleIdGUI)
        UserDefaults.standard.synchronize()
        let left = UninstallCleanup.remove(targets)
        return left.map { (($0.path) as NSString).abbreviatingWithTildeInPath }
    }
}
