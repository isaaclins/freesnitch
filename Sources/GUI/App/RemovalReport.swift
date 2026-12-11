import Foundation

/// Where `brew uninstall --cask freefirewall` wants to read why the network
/// extension could not be removed (#396).
///
/// The cask starts this app with `open -n -W`, which drops both the exit status
/// and standard error, so macOS's reason never reached the terminal. The cask
/// now creates an empty file and passes it as `--removal-report <path>`; on a
/// failed removal the app writes the reason there as one short line and the
/// cask prints it. Builds without this ignore the argument, and the file stays
/// empty.
enum RemovalReport {
    static let argument = "--removal-report"
    /// Long enough for any reason macOS gives, short enough for one terminal line.
    static let maximumLength = 300

    /// The path after `--removal-report`, if the arguments carry one.
    static func path(in arguments: [String]) -> String? {
        guard let index = arguments.firstIndex(of: argument), arguments.index(after: index) < arguments.endIndex else {
            return nil
        }
        let path = arguments[arguments.index(after: index)]
        return path.hasPrefix("/") ? path : nil
    }

    /// The reason as one line: control characters and runs of whitespace become
    /// single spaces, and a reason over `maximumLength` is cut with "…".
    static func line(for reason: String) -> String {
        var collapsed = ""
        var pendingSpace = false
        for scalar in reason.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar) || CharacterSet.controlCharacters.contains(scalar) {
                pendingSpace = !collapsed.isEmpty
                continue
            }
            if pendingSpace { collapsed.append(" ") }
            pendingSpace = false
            collapsed.unicodeScalars.append(scalar)
        }
        if collapsed.count > maximumLength {
            collapsed = String(collapsed.prefix(maximumLength - 1)) + "…"
        }
        return collapsed
    }

    /// Writes the reason into the file the cask made. Only into an existing
    /// regular file, never through a symbolic link and never creating one, so
    /// the argument cannot point this at anything the cask did not prepare.
    /// Returns false when nothing was written; the cask then prints only its
    /// own line, as before.
    @discardableResult
    static func write(_ reason: String, to path: String) -> Bool {
        let descriptor = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return false }
        let data = Array((line(for: reason) + "\n").utf8)
        var written = 0
        while written < data.count {
            let result = data[written...].withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            if result < 0 {
                if errno == EINTR { continue }
                return false
            }
            written += result
        }
        return true
    }
}
