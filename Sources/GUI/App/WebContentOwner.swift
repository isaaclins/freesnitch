import Darwin
import Foundation

/// Finds the app Apple's shared WebKit networking process loads pages for
/// (#881).
///
/// macOS starts one such process per app that shows web pages and keeps track
/// of which app is responsible for it, which is also how Activity Monitor
/// groups them. The kernel answers that question from the pid, so this works
/// only while the process runs.
///
/// Display only: the process stays the same binary for every app, so a rule
/// for it still applies to web pages in all of them.
enum WebContentOwner {
    private typealias ResponsiblePID = @convention(c) (pid_t) -> pid_t

    /// Not in the SDK's headers, so it is looked up at run time. Without it
    /// the process keeps the general title.
    private static let responsiblePID: ResponsiblePID? = {
        let anyImage = UnsafeMutableRawPointer(bitPattern: -2) // RTLD_DEFAULT
        guard let symbol = dlsym(anyImage, "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(symbol, to: ResponsiblePID.self)
    }()

    /// The connections with `webContentApp` filled in where it is known. Each
    /// process is looked up once per call. One that cannot be found, because
    /// it already exited, keeps whatever the connection carried.
    static func attribute(_ connections: [Connection]) -> [Connection] {
        var apps: [Int32: String?] = [:]
        return connections.map { connection in
            guard WebContentProcess.matchesRule(processName: connection.processName, path: connection.processPath) else {
                return connection
            }
            let app: String?
            if let known = apps[connection.pid] {
                app = known
            } else {
                app = bundlePath(forWebContentPID: connection.pid)
                apps[connection.pid] = app
            }
            guard let app else { return connection }
            var connection = connection
            connection.webContentApp = app
            return connection
        }
    }

    private static func bundlePath(forWebContentPID pid: Int32) -> String? {
        // The pid may belong to something else by now.
        guard pid > 0, WebContentProcess.matchesRule(processName: nil, path: executablePath(pid)),
              let owner = responsiblePID?(pid), owner > 0, owner != pid else { return nil }
        return executablePath(owner).flatMap(WebContentProcess.appBundle(ofExecutable:))
    }

    private static func executablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }
}
