import Foundation

/// Whether an app bundle embeds the network extension (the firewall build).
/// Only a missing `Contents/Library/SystemExtensions` folder, or one without a
/// `.systemextension` inside, is a monitor-only build. A folder that exists
/// but cannot be listed is `unreadable`, with the error, so neither doctor
/// (#256) nor the app (#602) mistakes a firewall build for monitor-only.
enum EmbeddedExtensionPresence: Equatable {
    case present
    case absent
    case unreadable(String)

    /// Reads `Contents/Library/SystemExtensions` of an app bundle.
    static func inspect(bundle: URL, fileManager: FileManager = .default) -> EmbeddedExtensionPresence {
        inspect(bundle.appendingPathComponent("Contents/Library/SystemExtensions", isDirectory: true), fileManager: fileManager)
    }

    static func inspect(_ directory: URL, fileManager: FileManager = .default) -> EmbeddedExtensionPresence {
        do {
            let entries = try fileManager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            return entries.contains { $0.pathExtension == "systemextension" } ? .present : .absent
        } catch {
            if isMissing(error) { return .absent }
            return .unreadable("\(directory.path) could not be read: \(describe(error))")
        }
    }

    private static func isMissing(_ error: Error) -> Bool {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain,
           ns.code == NSFileReadNoSuchFileError || ns.code == NSFileNoSuchFileError {
            return true
        }
        if ns.domain == NSPOSIXErrorDomain, ns.code == Int(ENOENT) {
            return true
        }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError,
           underlying.domain == NSPOSIXErrorDomain,
           underlying.code == Int(ENOENT) {
            return true
        }
        return false
    }

    private static func describe(_ error: Error) -> String {
        let ns = error as NSError
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError, underlying.domain == NSPOSIXErrorDomain {
            return String(cString: strerror(Int32(underlying.code)))
        }
        return ns.localizedDescription
    }
}
