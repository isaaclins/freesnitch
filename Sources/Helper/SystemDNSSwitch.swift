import Darwin
import Foundation
import SystemConfiguration

/// One network service's DNS setting, as System Settings > Network shows it.
struct NetworkServiceDNS: Equatable {
    let id: String
    let name: String
    /// The servers typed in by hand, nil when the network supplies them.
    let manualServers: [String]?
    /// The servers the network itself hands out (DHCP, router
    /// advertisements). They stay readable while a manual setting overrides
    /// them, so the proxy can still fall back to them on a new network.
    let networkServers: [String]
    /// Only enabled Wi-Fi, Ethernet and similar services are changed. A VPN
    /// service, or one FreeFirewall cannot classify, is left alone, so the
    /// switch never fights a VPN over its resolvers.
    let eligible: Bool
    /// Whether the service is turned on in System Settings. A service that
    /// is off is not worth naming as left alone.
    var enabled: Bool = true
    /// Whether the service has an address on a network right now.
    var connected: Bool = false
}

/// The Mac's network DNS settings. The helper uses SystemConfiguration, the
/// same preferences `networksetup -setdnsservers` changes; the harness uses
/// a fake.
protocol NetworkDNSSettings: AnyObject {
    func services() throws -> [NetworkServiceDNS]
    /// The servers the Mac resolves with right now, all services merged.
    func currentResolvers() -> [String]
    /// Sets each service's manual servers, or removes them for a nil value,
    /// in one commit.
    func setManualServers(_ changes: [String: [String]?]) throws
}

/// What the Mac's DNS settings were before FreeFirewall pointed them at its
/// proxy. Written to disk before anything is changed, so a crash, a killed
/// helper or an uninstall can always put them back.
struct SystemDNSBackup: Codable, Equatable {
    struct Service: Codable, Equatable {
        let id: String
        /// For `Scripts/uninstall_freefirewall.sh`, which restores through
        /// `networksetup` and that takes service names.
        let name: String
        /// nil means the network supplied the servers.
        let servers: [String]?
    }
    var services: [Service]
    /// What the Mac resolved with before the switch, for the plain fallback.
    var resolvers: [String]
}

/// Where the backup lives between helper runs.
protocol SystemDNSBackupStore: AnyObject {
    func load() throws -> SystemDNSBackup?
    func save(_ backup: SystemDNSBackup) throws
    func remove() throws
}

final class SystemDNSBackupFile: SystemDNSBackupStore {
    static let defaultPath = "/Library/Application Support/FreeSnitch/system-dns-backup.json"
    let path: String

    init(path: String = SystemDNSBackupFile.defaultPath) { self.path = path }

    func load() throws -> SystemDNSBackup? {
        guard FileManager.default.fileExists(atPath: path) else { return nil }
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try JSONDecoder().decode(SystemDNSBackup.self, from: data)
    }

    func save(_ backup: SystemDNSBackup) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(backup)
        try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                withIntermediateDirectories: true)
        try data.write(to: URL(fileURLWithPath: path), options: [.atomic])
        _ = chmod(path, 0o600)
    }

    func remove() throws {
        guard FileManager.default.fileExists(atPath: path) else { return }
        try FileManager.default.removeItem(atPath: path)
    }
}

/// "Use FreeFirewall for this Mac's DNS" (#160).
///
/// While the setting is on and enforcement is on, the DNS servers of every
/// eligible network service point at the proxy. The design rule is that the
/// Mac never ends up with DNS pointing at a proxy that does not answer:
///
/// - the settings are saved to disk before the first change, and the proxy
///   must answer a test query before the Mac is pointed at it;
/// - turning enforcement off, the setting off, the helper being stopped or
///   standing down all put the saved settings back before the proxy stops;
/// - a helper start puts back whatever a crash left behind;
/// - a watchdog queries the proxy every few seconds and puts the settings
///   back after two missed answers;
/// - a service whose DNS the user changed while it was pointed keeps the
///   user's change;
/// - a Wi-Fi or Ethernet service that shows up while the Mac is pointed (a
///   USB adapter plugged in for the first time, a service turned on) is
///   saved and pointed by the next watchdog check, and put back with the
///   others (#807).
final class SystemDNSSwitch: @unchecked Sendable {
    /// What every pointed service is set to.
    static let proxyServers = ["127.0.0.1"]
    /// Missed watchdog answers in a row before the settings go back.
    static let allowedMisses = 2

    private let settings: NetworkDNSSettings
    private let backups: SystemDNSBackupStore
    /// Whether the proxy answers a query right now.
    private let probe: () -> Bool
    /// Told the servers the proxy may fall back to while the Mac points at
    /// it, and nil once it no longer does.
    private let onFallbackChange: ([String]?) -> Void

    private let lock = NSLock()
    private var misses = 0
    private var pointed = false
    private var skipped: [String] = []
    /// Every eligible service seen while the Mac was pointed. One that shows
    /// up later is new and gets pointed; one seen before is not pointed
    /// again, so a change the user made to it stays.
    private var seen: Set<String> = []
    private var adoptFailureLogged = false
    private var problem: String?
    /// A restore failed and the saved settings are still on disk. The
    /// watchdog keeps trying until one goes through, because the proxy may
    /// already be gone.
    private var restorePending = false

    private let watchdogQueue = DispatchQueue(label: "io.isaaclins.freesnitch.systemdns", qos: .utility)
    private var watchdog: DispatchSourceTimer?
    private let watchdogInterval: TimeInterval

    init(settings: NetworkDNSSettings,
         backups: SystemDNSBackupStore,
         watchdogInterval: TimeInterval = 5,
         probe: @escaping () -> Bool,
         onFallbackChange: @escaping ([String]?) -> Void) {
        self.settings = settings
        self.backups = backups
        self.watchdogInterval = watchdogInterval
        self.probe = probe
        self.onFallbackChange = onFallbackChange
    }

    /// For the status the app shows.
    var state: (pointed: Bool, skipped: [String], problem: String?) {
        lock.lock(); defer { lock.unlock() }
        return (pointed, skipped, problem)
    }

    /// Points the Mac's DNS at the proxy. Call it only while the proxy is
    /// running. Anything that goes wrong leaves the Mac's own settings in
    /// place and says why in `state.problem`.
    func point() {
        lock.lock(); defer { lock.unlock() }
        guard !pointed else { return }
        problem = nil
        // A backup that is still there belongs to an earlier run whose
        // restore did not finish. Restoring it first keeps the user's real
        // settings from being overwritten by the proxy address.
        _ = restoreLocked(reason: "a backup from an earlier run was still there")
        guard (try? backups.load()) == nil else {
            problem = "The DNS settings saved by an earlier run could not be put back, so FreeFirewall did not change them again."
            return
        }
        let services: [NetworkServiceDNS]
        do { services = try settings.services() } catch {
            problem = "The network settings could not be read: \(error.localizedDescription)"
            PSLog.error(PSLog.dns, "system dns: could not read the network services: \(error: error)")
            return
        }
        let targets = services.filter(\.eligible)
        skipped = Self.leftAlone(services)
        guard !targets.isEmpty else {
            problem = "This Mac has no Wi-Fi or Ethernet service whose DNS FreeFirewall can set."
            return
        }
        // The listeners bind a moment after the proxy starts, so one dropped
        // test lookup is not yet a proxy that does not answer.
        guard (0..<3).contains(where: { _ in probe() }) else {
            problem = "The DNS proxy did not answer a test lookup, so this Mac keeps its own DNS servers."
            PSLog.error(PSLog.dns, "system dns: the proxy did not answer the test query; not pointing the Mac at it")
            return
        }
        let backup = SystemDNSBackup(
            services: targets.map { .init(id: $0.id, name: $0.name, servers: $0.manualServers) },
            resolvers: settings.currentResolvers().filter { !Self.isLoopback($0) })
        do { try backups.save(backup) } catch {
            problem = "The current DNS settings could not be saved, so FreeFirewall did not change them: \(error.localizedDescription)"
            PSLog.error(PSLog.dns, "system dns: could not save the current settings: \(error: error)")
            return
        }
        var changes: [String: [String]?] = [:]
        for service in targets { changes[service.id] = Self.proxyServers }
        do { try settings.setManualServers(changes) } catch {
            PSLog.error(PSLog.dns, "system dns: could not point the network services at the proxy: \(error: error)")
            // The undo clears the warning when it works, so the reason is set
            // after it. An undo that fails keeps its own, more urgent one.
            if restoreLocked(reason: "setting the proxy failed") {
                problem = "This Mac's DNS servers could not be set: \(error.localizedDescription)"
            }
            return
        }
        pointed = true
        misses = 0
        seen = Set(targets.map(\.id))
        adoptFailureLogged = false
        onFallbackChange(Self.fallbackServers(backup: backup, live: services))
        PSLog.info(PSLog.dns, "system dns: \(public: targets.count) network services now use the proxy")
        startWatchdogLocked()
    }

    /// Says why the Mac is not pointed at the proxy although the user asked.
    func notPointed(because reason: String) {
        lock.lock(); defer { lock.unlock() }
        if !pointed { problem = reason }
    }

    /// Puts the saved settings back. Safe to call at any time: with nothing
    /// saved it does nothing.
    func restore(reason: String) {
        lock.lock(); defer { lock.unlock() }
        _ = restoreLocked(reason: reason)
    }

    /// True once nothing saved is left to put back. A failure keeps the
    /// watchdog running so it tries again every few seconds.
    private func restoreLocked(reason: String) -> Bool {
        let wasPointed = pointed
        pointed = false
        onFallbackChange(nil)
        let failed: (String) -> Bool = { message in
            self.problem = message
            self.restorePending = true
            self.startWatchdogLocked()
            return false
        }
        let backup: SystemDNSBackup
        do {
            guard let saved = try backups.load() else {
                // Nothing pointed at the proxy, so no earlier warning about
                // it still applies.
                restorePending = false
                problem = nil
                stopWatchdogLocked()
                return true
            }
            backup = saved
        } catch let error as DecodingError {
            // A damaged file would make every later try fail the same way. The
            // services still pointing at the proxy get the servers their
            // network supplies instead, which always works, and the file goes.
            PSLog.error(PSLog.dns, "system dns: the saved settings are damaged, giving pointed services their network's servers: \(error: error)")
            guard let current = try? settings.services() else {
                return failed("The DNS settings FreeFirewall saved could not be read. Check System Settings > Network > Details > DNS.")
            }
            backup = SystemDNSBackup(
                services: current.filter { $0.eligible && $0.manualServers == Self.proxyServers }
                    .map { .init(id: $0.id, name: $0.name, servers: nil) },
                resolvers: [])
        } catch {
            PSLog.error(PSLog.dns, "system dns: the saved settings could not be read: \(error: error)")
            return failed("The DNS settings FreeFirewall saved could not be read. Check System Settings > Network > Details > DNS.")
        }
        let live: [NetworkServiceDNS]
        do { live = try settings.services() } catch {
            PSLog.error(PSLog.dns, "system dns: could not read the network services to restore them: \(error: error)")
            return failed("This Mac's own DNS servers could not be put back yet: \(error.localizedDescription)")
        }
        let changes = Self.restoreChanges(backup: backup, live: live)
        do {
            if !changes.isEmpty { try settings.setManualServers(changes) }
            try backups.remove()
        } catch {
            PSLog.error(PSLog.dns, "system dns: could not put the saved settings back: \(error: error)")
            return failed("This Mac's own DNS servers could not be put back yet: \(error.localizedDescription)")
        }
        restorePending = false
        problem = nil
        stopWatchdogLocked()
        if wasPointed || !changes.isEmpty {
            PSLog.info(PSLog.dns, "system dns: put back \(public: changes.count) network services (\(public: reason))")
        }
        return true
    }

    /// The changes that put `backup` back. A service the user changed while
    /// it was pointed at the proxy, or that no longer exists, is left as it is.
    static func restoreChanges(backup: SystemDNSBackup, live: [NetworkServiceDNS]) -> [String: [String]?] {
        var changes: [String: [String]?] = [:]
        for saved in backup.services {
            guard let current = live.first(where: { $0.id == saved.id }),
                  current.manualServers == proxyServers else { continue }
            changes[saved.id] = .some(saved.servers)
        }
        return changes
    }

    /// The servers the proxy may ask directly while the Mac points at it:
    /// the user's own manual servers first, then what the network hands out
    /// now, then what the Mac used before. Loopback addresses are left out,
    /// since they lead back to the proxy.
    static func fallbackServers(backup: SystemDNSBackup, live: [NetworkServiceDNS]) -> [String] {
        var result: [String] = []
        let candidates = backup.services.flatMap { $0.servers ?? [] }
            + live.filter(\.eligible).flatMap(\.networkServers)
            + backup.resolvers
        for server in candidates where !isLoopback(server) && !result.contains(server) {
            result.append(server)
        }
        return result
    }

    /// The servers the proxy may fall back to while the Mac's DNS points at
    /// it although the switch did not point it (#819): set to 127.0.0.1 by
    /// hand in System Settings, as the DNS tab told users to before the
    /// switch, or by a profile or another app. nil while the Mac does not
    /// resolve through the proxy: neither the resolvers it uses now nor a
    /// connected Wi-Fi or Ethernet service names 127.0.0.1 or ::1. The
    /// second covers Tailscale, which takes every lookup and passes the ones
    /// outside the tailnet on to that service's DNS server (#437).
    ///
    /// The proxy then treats lookups as it does with the switch on: they
    /// arrive from the system resolver with no app attached, and its own DoH
    /// server's name cannot be looked up through itself. The servers are the
    /// other ones the Mac resolves with, the manual ones of its Wi-Fi and
    /// Ethernet services and what their networks hand out; never a loopback
    /// one.
    static func handPointedFallback(settings: NetworkDNSSettings) -> [String]? {
        let resolvers = settings.currentResolvers()
        let live = (try? settings.services()) ?? []
        // A service with a static address may get no DNS server from its
        // network, so being connected is what counts.
        let serviceNamesProxy = live.contains {
            $0.eligible && ($0.connected || !$0.networkServers.isEmpty)
                && ($0.manualServers ?? []).contains(where: DNSProxyAddress.reachesProxy)
        }
        let resolvesThroughProxy = resolvers.contains(where: DNSProxyAddress.reachesProxy)
        guard resolvesThroughProxy || serviceNamesProxy else { return nil }
        let mine = SystemDNSBackup(
            services: live.filter(\.eligible).map { .init(id: $0.id, name: $0.name, servers: $0.manualServers) },
            // Behind a VPN that passes lookups on to the proxy, its resolver
            // would only send them back here.
            resolvers: resolvesThroughProxy ? resolvers : [])
        return fallbackServers(backup: mine, live: live)
    }

    /// Enabled services the switch leaves alone on purpose, such as a VPN.
    static func leftAlone(_ services: [NetworkServiceDNS]) -> [String] {
        services.filter { $0.enabled && !$0.eligible }.map(\.name)
    }

    /// The eligible services that showed up since the Mac was pointed: not
    /// seen before, not already saved, and not already set to the proxy.
    static func newServices(live: [NetworkServiceDNS], seen: Set<String>, backup: SystemDNSBackup) -> [NetworkServiceDNS] {
        let saved = Set(backup.services.map(\.id))
        return live.filter {
            $0.eligible && !seen.contains($0.id) && !saved.contains($0.id) && $0.manualServers != proxyServers
        }
    }

    /// Saves and points the services that showed up while the Mac was
    /// pointed. Called only right after the proxy answered. Each service is
    /// saved before it is changed, so a crash in between still puts it back,
    /// and each is changed on its own, so one that keeps failing does not
    /// hold back the others. A change that fails takes the service out of
    /// the saved file again, unless it already reads 127.0.0.1 (written but
    /// not applied), and the next check tries again.
    private func adoptNewServicesLocked(backup: inout SystemDNSBackup, live: [NetworkServiceDNS]) {
        let added = Self.newServices(live: live, seen: seen, backup: backup)
        // A service that is already saved or already on the proxy needs
        // nothing, but counts as seen from now on.
        let pending = Set(added.map(\.id))
        seen.formUnion(live.filter { $0.eligible && !pending.contains($0.id) }.map(\.id))
        var failed = false
        for service in added {
            var updated = backup
            updated.services.append(.init(id: service.id, name: service.name, servers: service.manualServers))
            do { try backups.save(updated) } catch {
                logAdoptFailureLocked(error)
                failed = true
                continue
            }
            do {
                try settings.setManualServers([service.id: Self.proxyServers])
            } catch {
                logAdoptFailureLocked(error)
                failed = true
                let now = (try? settings.services())?.first { $0.id == service.id }
                // Unknown or already on the proxy: keep it saved, so a
                // restore can still put it back. Restore leaves alone any
                // service that does not read 127.0.0.1.
                guard let now, now.manualServers != Self.proxyServers else {
                    backup = updated
                    seen.insert(service.id)
                    continue
                }
                if (try? backups.save(backup)) == nil {
                    // The entry stays saved; restore skips it unless it is
                    // pointed, so it is harmless and not tried again.
                    backup = updated
                    seen.insert(service.id)
                }
                continue
            }
            backup = updated
            seen.insert(service.id)
            PSLog.info(PSLog.dns, "system dns: a new network service now uses the proxy")
        }
        if !failed { adoptFailureLogged = false }
    }

    private func logAdoptFailureLocked(_ error: Error) {
        guard !adoptFailureLogged else { return }
        PSLog.error(PSLog.dns, "system dns: could not point a new network service at the proxy, will try again: \(error: error)")
        adoptFailureLogged = true
    }

    static func isLoopback(_ address: String) -> Bool {
        address.hasPrefix("127.") || address == "::1" || address.lowercased().hasPrefix("::ffff:127.")
    }

    // MARK: - Watchdog

    private func startWatchdogLocked() {
        guard watchdog == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: watchdogQueue)
        timer.schedule(deadline: .now() + watchdogInterval, repeating: watchdogInterval)
        timer.setEventHandler { [weak self] in self?.watchdogTick() }
        watchdog = timer
        timer.resume()
    }

    private func stopWatchdogLocked() {
        watchdog?.cancel()
        watchdog = nil
    }

    /// One watchdog check. Public for the harness.
    func watchdogTick() {
        // The query runs outside the lock: a restore that comes in at the same
        // time must not wait a probe timeout for it.
        lock.lock()
        if restorePending {
            _ = restoreLocked(reason: "retrying a restore that failed")
            lock.unlock()
            return
        }
        let active = pointed
        lock.unlock()
        guard active else { return }
        let answered = probe()
        lock.lock(); defer { lock.unlock() }
        guard pointed else { return }
        if answered {
            misses = 0
            if var backup = try? backups.load(), let live = try? settings.services() {
                skipped = Self.leftAlone(live)
                adoptNewServicesLocked(backup: &backup, live: live)
                onFallbackChange(Self.fallbackServers(backup: backup, live: live))
            }
            return
        }
        misses += 1
        PSLog.error(PSLog.dns, "system dns: the proxy missed a watchdog query (\(public: misses) in a row)")
        guard misses >= Self.allowedMisses else { return }
        guard restoreLocked(reason: "the proxy stopped answering") else { return }
        problem = "The DNS proxy stopped answering, so this Mac got its own DNS servers back. Turn enforcement off and on to use FreeFirewall again."
    }
}

/// Asks the proxy one question over UDP and says whether a reply came back.
/// The name is one the proxy answers itself, so the check never reaches the
/// upstream, never asks the user and never counts as a lookup.
enum SystemDNSProbe {
    static func answers(name: String, port: UInt16, timeout: TimeInterval = 1) -> Bool {
        let id = UInt16.random(in: 0...UInt16.max)
        let query = Self.query(id: id, name: name)
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let sent = query.withUnsafeBytes { bytes in
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return false }
        var buffer = [UInt8](repeating: 0, count: 512)
        let received = recv(fd, &buffer, buffer.count, 0)
        guard received >= 12 else { return false }
        let replyID = UInt16(buffer[0]) << 8 | UInt16(buffer[1])
        return replyID == id && buffer[2] & 0x80 != 0
    }

    static func query(id: UInt16, name: String) -> Data {
        var data = Data([UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            data.append(UInt8(bytes.count))
            data.append(contentsOf: bytes)
        }
        data.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01])
        return data
    }
}

/// The real network settings, through SystemConfiguration.
final class SystemNetworkDNSSettings: NetworkDNSSettings {
    struct Failure: LocalizedError {
        let errorDescription: String?
    }

    /// Wi-Fi, Ethernet (USB and Thunderbolt adapters, iPhone tethering) and
    /// the interfaces built from them. Everything else, VPNs included, is
    /// left alone.
    private static let eligibleTypes: Set<String> = [
        kSCNetworkInterfaceTypeEthernet as String,
        kSCNetworkInterfaceTypeIEEE80211 as String,
        kSCNetworkInterfaceTypeBond as String,
        kSCNetworkInterfaceTypeVLAN as String,
        kSCNetworkInterfaceTypeFireWire as String,
        "Bridge",
    ]

    private static func lastError(_ what: String) -> Failure {
        Failure(errorDescription: "\(what): \(String(cString: SCErrorString(SCError())))")
    }

    private func preferences() throws -> SCPreferences {
        guard let prefs = SCPreferencesCreate(nil, "FreeFirewall" as CFString, nil) else {
            throw Self.lastError("the network preferences could not be opened")
        }
        return prefs
    }

    func services() throws -> [NetworkServiceDNS] {
        let prefs = try preferences()
        guard let all = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] else { return [] }
        let store = SCDynamicStoreCreate(nil, "FreeFirewall" as CFString, nil, nil)
        return all.compactMap { service in
            guard let id = SCNetworkServiceGetServiceID(service) as String? else { return nil }
            let name = (SCNetworkServiceGetName(service) as String?) ?? id
            let type = SCNetworkServiceGetInterface(service).flatMap { SCNetworkInterfaceGetInterfaceType($0) as String? }
            let enabled = SCNetworkServiceGetEnabled(service)
            let eligible = enabled && type.map(Self.eligibleTypes.contains) == true
            let manual = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS)
                .flatMap { SCNetworkProtocolGetConfiguration($0) as? [String: Any] }?[kSCPropNetDNSServerAddresses as String] as? [String]
            let stateKey = "State:/Network/Service/\(id)/DNS" as CFString
            let network = store.flatMap { SCDynamicStoreCopyValue($0, stateKey) as? [String: Any] }?[kSCPropNetDNSServerAddresses as String] as? [String]
            let connected = ["IPv4", "IPv6"].contains { family in
                store.flatMap { SCDynamicStoreCopyValue($0, "State:/Network/Service/\(id)/\(family)" as CFString) } != nil
            }
            return NetworkServiceDNS(id: id, name: name, manualServers: manual?.isEmpty == true ? nil : manual,
                                     networkServers: network ?? [], eligible: eligible, enabled: enabled,
                                     connected: connected)
        }
    }

    func currentResolvers() -> [String] {
        let store = SCDynamicStoreCreate(nil, "FreeFirewall" as CFString, nil, nil)
        let value = store.flatMap { SCDynamicStoreCopyValue($0, "State:/Network/Global/DNS" as CFString) as? [String: Any] }
        return value?[kSCPropNetDNSServerAddresses as String] as? [String] ?? []
    }

    func setManualServers(_ changes: [String: [String]?]) throws {
        let prefs = try preferences()
        guard SCPreferencesLock(prefs, true) else { throw Self.lastError("the network preferences are locked") }
        defer { SCPreferencesUnlock(prefs) }
        for (id, servers) in changes {
            guard let service = SCNetworkServiceCopy(prefs, id as CFString) else { continue }
            if SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) == nil {
                guard servers != nil else { continue }
                guard SCNetworkServiceAddProtocolType(service, kSCNetworkProtocolTypeDNS) else {
                    throw Self.lastError("DNS could not be added to a network service")
                }
            }
            guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else { continue }
            // Only the server list changes; search domains and anything else
            // the user set stay as they are.
            var config = (SCNetworkProtocolGetConfiguration(proto) as? [String: Any]) ?? [:]
            if let servers { config[kSCPropNetDNSServerAddresses as String] = servers } else {
                config.removeValue(forKey: kSCPropNetDNSServerAddresses as String)
            }
            guard SCNetworkProtocolSetConfiguration(proto, config as CFDictionary) else {
                throw Self.lastError("a network service's DNS could not be changed")
            }
        }
        guard SCPreferencesCommitChanges(prefs) else { throw Self.lastError("the network settings could not be saved") }
        guard SCPreferencesApplyChanges(prefs) else { throw Self.lastError("the network settings could not be applied") }
    }
}
