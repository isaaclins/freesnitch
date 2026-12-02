import Foundation

enum CLIAppBundle {
    static var appURL: URL? {
        AppBundleIdentity.containingAppURL
    }

    /// The build identity currently installed on disk, read at call time. This
    /// is what a helper is expected to be running, and it is what an in-place
    /// update changes.
    /// A bare CLI outside an app falls back to its marketing version only, so
    /// it cannot make a false stale-helper claim.
    static var expectedBuildIdentity: String {
        AppBundleIdentity.installed ?? AppConstants.version
    }

    /// Whether this app bundle embeds the network extension. Only a missing
    /// `Contents/Library/SystemExtensions` folder (or one without a
    /// `.systemextension` inside) counts as a monitor-only build. A folder that
    /// exists but cannot be listed is reported as unreadable, with the error,
    /// so doctor never calls a firewall build monitor-only by mistake (#256).
    static var embeddedNetworkExtension: EmbeddedExtensionPresence {
        guard let appURL else { return .absent }
        return EmbeddedExtensionPresence.inspect(bundle: appURL)
    }
}
