#!/usr/bin/env bash
# "Use FreeFirewall for this Mac's DNS" (#160).
#
# The harness compiles the shipping helper sources. The Mac's network
# settings are a fake, the proxy runs on a free high port and its plain DNS
# fallback asks a fake server on another one, so nothing here touches port 53,
# pf or this Mac's DNS settings. It checks that:
#
#   1. Pointing saves every eligible service's own servers first, sets them to
#      127.0.0.1, leaves a VPN service alone and hands the proxy the servers
#      it may fall back to (never a loopback one).
#   2. Restoring puts each service back, removes the saved file, and keeps a
#      change the user made while the Mac pointed at the proxy.
#   3. A proxy that does not answer the test lookup is never pointed at:
#      nothing changes and nothing is saved.
#   4. The watchdog puts the Mac's own servers back after two missed answers
#      in a row, and not after one. A restore that fails says so and is
#      tried again on the next tick until it goes through. A test lookup
#      dropped while the proxy binds is asked again.
#   5. A saved file left by a crash is put back by the restore at helper
#      start, and a restore that fails keeps the file for the next try.
#   6. A failed change while pointing puts back what was already changed.
#   7. Enforcement off puts the settings back before the proxy stops, and
#      enforcement on points the Mac only once the proxy started.
#   8. The real proxy answers the watchdog's name itself without counting it
#      as a lookup; while the Mac points at it, a name no rule names is
#      answered in Silent Deny (the default mode is the extension's job),
#      the blocklist still refuses, the DoH server's own name goes to plain
#      DNS, and a lookup DoH cannot answer falls back to plain DNS instead of
#      failing. With the switch off nothing of that changes.
#  8c. The Mac's DNS set to 127.0.0.1 by hand, without the switch (#819),
#      also behind Tailscale: in Alert mode a lookup is not asked about as
#      "dns", the DoH server's hostname goes to plain DNS instead of back into
#      the proxy, other lookups stay on DoH, the blocklist and host rules
#      still apply, and the fallback servers are never a loopback one. The
#      first lookup after the change already sees it, the first after setting
#      it back is asked about again, and lookups that arrive during a hanging
#      settings read share one short wait. A connected static-address service
#      set to 127.0.0.1 counts as pointed.
#  8b. Only a lookup that went to plain DNS because DoH failed is counted as
#      unencrypted, and the count forgets it after ten minutes (#806).
#  10. A Wi-Fi or Ethernet service that shows up while the Mac is pointed is
#      saved and pointed by the next watchdog check and put back with the
#      others; one the user changed is not pointed again, a failed change is
#      tried again, and a service turned off is not named as left alone.
#   9. Scripts/uninstall_freefirewall.sh puts the saved servers back with
#      networksetup for services still pointing at 127.0.0.1, and leaves
#      the others alone.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-system-dns.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Network

struct Checks {
    var failures = 0
    mutating func expect(_ ok: Bool, _ message: String) {
        if ok { print("  ok   \(message)") } else { print("  FAIL \(message)"); failures += 1 }
    }
    /// A lookup's reply code, and whatever else has to hold once it is there.
    /// A failure says what came back.
    mutating func expect(_ reply: Reply, rcode: UInt8, and rest: @autoclosure () -> Bool = true, _ message: String) {
        let ok = reply.rcode == rcode && rest()
        let wanted = reply.rcode == rcode ? "the reply code is right, what else has to hold is not" : "wanted rcode \(rcode)"
        expect(ok, ok ? message : "\(message) (\(wanted); got \(reply))")
    }
}

/// What one lookup got back, and how many the proxy counted while it ran:
/// 0 means the lookup never reached it.
struct Reply: CustomStringConvertible {
    let rcode: UInt8?
    let answers: [String]
    let counted: Int
    var description: String {
        "\(rcode.map { "rcode \($0)" } ?? "no reply"), answers \(answers), lookups the proxy counted meanwhile: \(counted)"
    }
}

struct FakeFailure: Error {}

final class FakeSettings: NetworkDNSSettings {
    var list: [NetworkServiceDNS]
    var resolvers: [String] = ["192.168.1.1"]
    var failNextSet = false
    /// Fails only once this many services were changed in one commit, to
    /// leave a commit half done the way a real one cannot, and still check
    /// the restore that follows.
    var commits = 0

    init(_ list: [NetworkServiceDNS]) { self.list = list }

    func services() throws -> [NetworkServiceDNS] { list }
    func currentResolvers() -> [String] { resolvers }
    /// The change to this service is written, then the commit fails, the
    /// way an apply that fails after the write leaves it.
    var applyFailsAfterWrite: String?
    func setManualServers(_ changes: [String: [String]?]) throws {
        if failNextSet { failNextSet = false; throw FakeFailure() }
        if let id = applyFailsAfterWrite, changes[id] != nil {
            applyFailsAfterWrite = nil
            list = list.map { s in
                s.id == id ? NetworkServiceDNS(id: s.id, name: s.name, manualServers: changes[id]!,
                                               networkServers: s.networkServers, eligible: s.eligible, enabled: s.enabled) : s
            }
            throw FakeFailure()
        }
        commits += 1
        list = list.map { s in
            guard let change = changes[s.id] else { return s }
            return NetworkServiceDNS(id: s.id, name: s.name, manualServers: change,
                                     networkServers: s.networkServers, eligible: s.eligible, enabled: s.enabled)
        }
    }
    func manual(_ id: String) -> [String]? { list.first { $0.id == id }?.manualServers }
    func setByUser(_ id: String, _ servers: [String]?) {
        list = list.map { s in
            s.id == id ? NetworkServiceDNS(id: s.id, name: s.name, manualServers: servers,
                                           networkServers: s.networkServers, eligible: s.eligible, enabled: s.enabled) : s
        }
    }
}

final class MemoryBackups: SystemDNSBackupStore {
    var stored: SystemDNSBackup?
    var failRemove = false
    func load() throws -> SystemDNSBackup? { stored }
    func save(_ backup: SystemDNSBackup) throws { stored = backup }
    func remove() throws {
        if failRemove { throw FakeFailure() }
        stored = nil
    }
}

func services() -> [NetworkServiceDNS] {
    [NetworkServiceDNS(id: "wifi", name: "Wi-Fi", manualServers: nil, networkServers: ["192.168.1.1"], eligible: true),
     NetworkServiceDNS(id: "eth", name: "USB LAN", manualServers: ["9.9.9.9"], networkServers: [], eligible: true),
     NetworkServiceDNS(id: "vpn", name: "Work VPN", manualServers: ["10.0.0.53"], networkServers: [], eligible: false),
     NetworkServiceDNS(id: "bt", name: "Bluetooth PAN", manualServers: nil, networkServers: [], eligible: false, enabled: false)]
}

final class Box<T> { var value: T; init(_ v: T) { value = v } }

/// A plain DNS server that answers every A question with 1.2.3.4. It listens
/// the way the proxy does, so it doesn't lose a question either (#903).
final class FakeUpstream {
    let port = freePort()
    private let listener: DNSUDPListener
    private let lock = NSLock()
    private var names: [String] = []
    var asked: [String] { lock.lock(); defer { lock.unlock() }; return names }

    init() {
        listener = DNSUDPListener(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!, queue: DispatchQueue(label: "upstream"))
        let bound = Bound("the fake plain DNS server")
        listener.onState = { state in
            switch state {
            case .ready: bound.settle(nil)
            case .failed(let error): bound.settle("\(error)")
            default: break
            }
        }
        listener.onDatagram = { [weak self] data, _, reply in
            guard let self, let q = DNSWire.firstQuestion(data) else { return }
            self.lock.lock(); self.names.append(q.name.lowercased()); self.lock.unlock()
            reply(answer(to: data))
        }
        listener.start()
        bound.wait()
    }
    deinit { listener.cancel() }
}

/// Waits for a listener to say it is bound. One that isn't ends the run and
/// says so, or every check after it would fail for the wrong reason.
final class Bound {
    private let what: String
    private let done = DispatchSemaphore(value: 0)
    private let failure = Box<String?>(nil)
    init(_ what: String) { self.what = what }
    func settle(_ failure: String?) { self.failure.value = failure; done.signal() }
    func wait() {
        let settled = done.wait(timeout: .now() + 10) == .success
        if settled, failure.value == nil { return }
        print("  FAIL \(what) is not listening: \(failure.value ?? "no word after 10 s")")
        exit(1)
    }
}

/// Starts the proxy and returns once it listens for UDP on 127.0.0.1.
func startListening(_ proxy: DNSProxy, port: UInt16) throws {
    let bound = Bound("the proxy")
    proxy.onListenerState = { transport, address, failure in
        if transport == "udp", address == "127.0.0.1" { bound.settle(failure) }
    }
    try proxy.start(port: port)
    bound.wait()
}

/// The question echoed with one A record, 1.2.3.4.
func answer(to query: Data) -> Data {
    var out = Data(query)
    out[2] = 0x81; out[3] = 0x80
    out[6] = 0x00; out[7] = 0x01
    out.append(contentsOf: [0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4])
    return out
}

/// The lookups that got no reply. Each one fails the run by itself, so a lost
/// lookup never looks like a wrong answer only.
final class NoReplies {
    private let lock = NSLock()
    private var names: [String] = []
    var count: Int { lock.lock(); defer { lock.unlock() }; return names.count }
    func add(_ name: String, counted: Int) {
        lock.lock(); names.append(name); lock.unlock()
        print("  FAIL no reply to the lookup of \(name) within 8 s, lookups the proxy counted meanwhile: \(counted)")
    }
}
let noReplies = NoReplies()

/// One UDP lookup against the proxy; the reply's rcode is nil on no reply.
func ask(_ name: String, _ proxy: DNSProxy, port: UInt16) -> Reply {
    let before = proxy.statistics.queries
    let conn = NWConnection(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!, using: .udp)
    let done = DispatchSemaphore(value: 0)
    let result = Box<(UInt8, [String])?>(nil)
    conn.start(queue: .global())
    conn.send(content: SystemDNSProbe.query(id: UInt16.random(in: 1...0xfff0), name: name), completion: .contentProcessed { _ in })
    conn.receiveMessage { data, _, _, _ in
        if let data, data.count >= 12 { result.value = (data[3] & 0x0f, DNSWire.extractAnswers(data) ?? []) }
        done.signal()
    }
    _ = done.wait(timeout: .now() + 8)
    conn.cancel()
    let reply = Reply(rcode: result.value?.0, answers: result.value?.1 ?? [], counted: proxy.statistics.queries - before)
    if reply.rcode == nil { noReplies.add(name, counted: reply.counted) }
    return reply
}

/// A UDP port nothing holds on 127.0.0.1. Below 49152, where the ports start
/// that macOS hands out for outgoing connections, so none of those can take
/// it before the listener binds.
func freePort() -> UInt16 {
    for _ in 0..<50 {
        let port = UInt16.random(in: 40000...49151)
        let fd = socket(AF_INET, SOCK_DGRAM, 0); defer { close(fd) }
        var addr = sockaddr_in(); addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = port.bigEndian
        let bound = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if bound == 0 { return port }
    }
    print("  FAIL no port in 40000-49151 was free after 50 tries")
    exit(1)
}

@main
struct Verify {
    static func main() throws {
        var checks = Checks()

        print("1-2. point and restore")
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let fallback = Box<[String]?>(nil)
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { fallback.value = $0 })
            sw.point()
            checks.expect(sw.state.pointed && sw.state.problem == nil, "the Mac is pointed at the proxy")
            checks.expect(settings.manual("wifi") == ["127.0.0.1"] && settings.manual("eth") == ["127.0.0.1"],
                          "Wi-Fi and Ethernet now use 127.0.0.1")
            checks.expect(settings.manual("vpn") == ["10.0.0.53"] && sw.state.skipped == ["Work VPN"],
                          "the VPN service is left alone and named as skipped, the disabled one is not named: \(sw.state.skipped)")
            checks.expect(backups.stored?.services == [.init(id: "wifi", name: "Wi-Fi", servers: nil),
                                                       .init(id: "eth", name: "USB LAN", servers: ["9.9.9.9"])],
                          "each pointed service's own setting was saved")
            checks.expect(fallback.value == ["9.9.9.9", "192.168.1.1"],
                          "the proxy may fall back to the user's servers, then the network's: \(fallback.value ?? [])")
            sw.point()
            checks.expect(settings.commits == 1, "pointing twice changes nothing the second time")

            settings.setByUser("eth", ["1.1.1.1"])
            sw.restore(reason: "test")
            checks.expect(settings.manual("wifi") == nil, "Wi-Fi gets its network-supplied servers back")
            checks.expect(settings.manual("eth") == ["1.1.1.1"], "a change the user made meanwhile is kept")
            checks.expect(backups.stored == nil && !sw.state.pointed && fallback.value == nil,
                          "the saved file is gone and the proxy stops falling back")
        }

        print("3. a proxy that does not answer is never pointed at")
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { false }, onFallbackChange: { _ in })
            sw.point()
            checks.expect(!sw.state.pointed && sw.state.problem != nil && settings.commits == 0 && backups.stored == nil,
                          "nothing changed, nothing saved, and the reason is shown")
        }

        print("4. watchdog")
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let answers = Box(true)
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { answers.value }, onFallbackChange: { _ in })
            sw.point()
            answers.value = false
            sw.watchdogTick()
            checks.expect(sw.state.pointed && settings.manual("wifi") == ["127.0.0.1"], "one missed answer changes nothing")
            answers.value = true
            sw.watchdogTick()
            answers.value = false
            sw.watchdogTick()
            checks.expect(sw.state.pointed, "misses must be in a row")
            sw.watchdogTick()
            checks.expect(!sw.state.pointed && settings.manual("wifi") == nil && settings.manual("eth") == ["9.9.9.9"],
                          "two missed answers in a row put the Mac's own servers back")
            checks.expect(sw.state.problem?.contains("stopped answering") == true && backups.stored == nil,
                          "and say why")
        }
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let answers = Box(true)
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { answers.value }, onFallbackChange: { _ in })
            sw.point()
            answers.value = false
            sw.watchdogTick()
            settings.failNextSet = true
            sw.watchdogTick()
            checks.expect(settings.manual("wifi") == ["127.0.0.1"] && backups.stored != nil
                          && sw.state.problem?.contains("could not be put back") == true,
                          "a watchdog restore that fails says so instead of claiming the servers came back")
            sw.watchdogTick()
            checks.expect(settings.manual("wifi") == nil && backups.stored == nil && sw.state.problem == nil,
                          "the next watchdog tick tries again, puts them back and clears the warning")
        }
        do {
            let settings = FakeSettings(services())
            let tries = Box(0)
            let sw = SystemDNSSwitch(settings: settings, backups: MemoryBackups(), watchdogInterval: 3600,
                                     probe: { tries.value += 1; return tries.value > 1 }, onFallbackChange: { _ in })
            sw.point()
            checks.expect(sw.state.pointed, "a test lookup dropped while the proxy binds is asked again")
        }

        print("5. crash leftovers and failed restores")
        do {
            let settings = FakeSettings(services())
            settings.setByUser("wifi", ["127.0.0.1"])
            let backups = MemoryBackups()
            backups.stored = SystemDNSBackup(services: [.init(id: "wifi", name: "Wi-Fi", servers: ["8.8.8.8"])], resolvers: [])
            backups.failRemove = true
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { _ in })
            settings.failNextSet = true
            sw.restore(reason: "the helper started")
            checks.expect(backups.stored != nil && settings.manual("wifi") == ["127.0.0.1"],
                          "a restore that cannot change the settings keeps the saved file")
            sw.restore(reason: "the helper started")
            checks.expect(backups.stored != nil && settings.manual("wifi") == ["8.8.8.8"],
                          "a file that cannot be removed is kept too, with the settings back")
            backups.failRemove = false
            sw.restore(reason: "the helper started")
            checks.expect(backups.stored == nil && settings.manual("wifi") == ["8.8.8.8"],
                          "the next restore finishes: the crash's leftover is put back")
            sw.point()
            checks.expect(sw.state.pointed && backups.stored?.services.first { $0.id == "wifi" }?.servers == ["8.8.8.8"],
                          "pointing afterwards saves the user's real servers, not 127.0.0.1")
        }

        do {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let file = SystemDNSBackupFile(path: dir.appendingPathComponent("backup.json").path)
            try Data("not json".utf8).write(to: URL(fileURLWithPath: file.path))
            let settings = FakeSettings(services())
            settings.setByUser("wifi", ["127.0.0.1"])
            let sw = SystemDNSSwitch(settings: settings, backups: file, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { _ in })
            sw.restore(reason: "the helper started")
            checks.expect(settings.manual("wifi") == nil && settings.manual("eth") == ["9.9.9.9"]
                          && !FileManager.default.fileExists(atPath: file.path) && sw.state.problem == nil,
                          "a damaged saved file gives pointed services their network's servers and goes away")
            sw.point()
            checks.expect(sw.state.pointed, "and the switch works again afterwards")
        }

        print("6. a failed change while pointing")
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { _ in })
            settings.failNextSet = true
            sw.point()
            checks.expect(!sw.state.pointed && backups.stored == nil && settings.manual("eth") == ["9.9.9.9"],
                          "nothing is left pointed and nothing is left saved")
            checks.expect(sw.state.problem?.contains("could not be set") == true, "and the reason stays shown")
            sw.restore(reason: "the setting was turned off")
            checks.expect(sw.state.problem == nil, "turning the switch off clears a warning that no longer applies")
        }

        print("7. enforcement ordering")
        do {
            var events: [String] = []
            let lock = NSLock()
            func note(_ e: String) { lock.lock(); events.append(e); lock.unlock() }
            var steps = EnforcementSwitch.Steps(installPF: { note("pf on") }, uninstallPF: { note("pf off") },
                                                startDNS: { note("dns on") }, stopDNS: { note("dns off") },
                                                pfSucceeded: {}, pfFailed: { _ in })
            steps.pointSystemDNS = { note("point") }
            steps.restoreSystemDNS = { note("restore") }
            let sw = EnforcementSwitch()
            _ = sw.setEnabled(true, steps: steps)
            checks.expect(events == ["pf on", "dns on", "point"], "on: the Mac is pointed only after the proxy started: \(events)")
            events = []
            _ = sw.setEnabled(false, steps: steps)
            checks.expect(events == ["restore", "dns off", "pf off"], "off: settings go back before the proxy stops: \(events)")
            events = []
            var failing = steps
            failing = EnforcementSwitch.Steps(installPF: { note("pf on") }, uninstallPF: { note("pf off") },
                                              startDNS: { note("dns failed"); throw FakeFailure() }, stopDNS: { note("dns off") },
                                              pfSucceeded: {}, pfFailed: { _ in })
            failing.pointSystemDNS = { note("point") }
            failing.restoreSystemDNS = { note("restore") }
            _ = sw.setEnabled(true, steps: failing)
            checks.expect(!events.contains("point") && events.firstIndex(of: "restore")! < events.firstIndex(of: "dns off")!,
                          "a proxy that cannot start is never pointed at: \(events)")
        }

        print("8. the real proxy")
        do {
            let upstream = FakeUpstream()
            let proxy = DNSProxy()
            let port = freePort()
            proxy.plainDNSPort = upstream.port
            proxy.dohURL = "https://127.0.0.1:1/dns-query"
            proxy.applyPolicy(mode: .silentDeny, rules: [])
            proxy.blocklist = ["ads.example"]
            try startListening(proxy, port: port)
            defer { proxy.stop() }

            let before = proxy.statistics.queries
            checks.expect(SystemDNSProbe.answers(name: DNSProxy.probeName, port: port), "the proxy answers the watchdog")
            checks.expect(proxy.statistics.queries == before, "the watchdog's lookup is not counted")

            checks.expect(ask("site.example", proxy, port: port), rcode: 3, "switch off: Silent Deny still refuses an unnamed lookup")
            proxy.mode = .silentAllow
            checks.expect(ask("site.example", proxy, port: port), rcode: 2, and: upstream.asked.isEmpty,
                          "switch off: nothing goes to plain DNS, a DoH failure is SERVFAIL")
            checks.expect(proxy.plainFallbacks.count() == 0, "switch off: nothing is counted as unencrypted")
            proxy.mode = .silentDeny

            proxy.systemFallback = ["127.0.0.1"]
            let viaFallback = ask("site.example", proxy, port: port)
            checks.expect(viaFallback, rcode: 0, and: viaFallback.answers == ["1.2.3.4"],
                          "switch on: an unnamed lookup is answered, through plain DNS when DoH fails")
            checks.expect(proxy.plainFallbacks.count() == 1,
                          "the lookup that fell back is counted as unencrypted: \(proxy.plainFallbacks.count())")
            checks.expect(ask("ads.example", proxy, port: port), rcode: 3, "switch on: the blocklist still refuses")
            proxy.applyPolicy(mode: .silentDeny, rules: [Rule(remoteHost: "denied.example", action: .deny)])
            checks.expect(ask("denied.example", proxy, port: port), rcode: 3, "switch on: a deny rule naming the host still refuses")
            checks.expect(proxy.plainFallbacks.count() == 1, "refused lookups never leave, so they are not counted")

            proxy.dohURL = "https://doh.example/dns-query"
            let started = Date()
            let host = ask("doh.example", proxy, port: port)
            checks.expect(host, rcode: 0, and: upstream.asked.contains("doh.example") && Date().timeIntervalSince(started) < 2,
                          "switch on: the DoH server's own name goes straight to plain DNS")
            checks.expect(proxy.plainFallbacks.count() == 1,
                          "the DoH server's own name is not counted: it says nothing about DoH working")
            proxy.systemFallback = nil
        }

        print("8c. the Mac pointed at the proxy by hand (#819)")
        do {
            let hand = FakeSettings(services())
            checks.expect(SystemDNSSwitch.handPointedFallback(settings: hand) == nil,
                          "a Mac that resolves with 192.168.1.1 does not point at the proxy")
            hand.setByUser("wifi", ["127.0.0.1"])
            hand.resolvers = ["127.0.0.1"]
            let servers = SystemDNSSwitch.handPointedFallback(settings: hand)
            checks.expect(servers == ["9.9.9.9", "192.168.1.1"],
                          "pointed by hand: the fallback is the services' own servers and the network's, no loopback: \(servers ?? [])")
            hand.resolvers = ["::1", "1.1.1.1"]
            hand.setByUser("wifi", nil)
            let v6 = SystemDNSSwitch.handPointedFallback(settings: hand)
            checks.expect(v6?.first == "9.9.9.9" && v6?.contains("1.1.1.1") == true,
                          "::1 counts too, and another resolver the Mac has is a fallback: \(v6 ?? [])")
            // Tailscale takes every lookup (100.100.100.100) and passes the
            // ones outside the tailnet to Wi-Fi's DNS server, set to the proxy.
            hand.resolvers = ["100.100.100.100"]
            hand.setByUser("wifi", ["127.0.0.1"])
            let tailnet = SystemDNSSwitch.handPointedFallback(settings: hand)
            checks.expect(tailnet == ["9.9.9.9", "192.168.1.1"],
                          "behind Tailscale, a connected Wi-Fi set to 127.0.0.1 counts as pointed, and Tailscale's resolver is no fallback: \(tailnet ?? [])")
            hand.setByUser("wifi", nil)
            hand.setByUser("eth", ["127.0.0.1"])
            checks.expect(SystemDNSSwitch.handPointedFallback(settings: hand) == nil,
                          "a service with no network set to 127.0.0.1 does not count")
            // Ethernet with a static address: no DNS server from the network,
            // but connected.
            hand.list = hand.list.map {
                $0.id == "eth" ? NetworkServiceDNS(id: "eth", name: "USB LAN", manualServers: ["127.0.0.1"], networkServers: [],
                                                   eligible: true, connected: true) : $0
            }
            checks.expect(SystemDNSSwitch.handPointedFallback(settings: hand) == ["192.168.1.1"],
                          "a connected static-address service set to 127.0.0.1 counts: \(SystemDNSSwitch.handPointedFallback(settings: hand) ?? [])")

            let upstream = FakeUpstream()
            let proxy = DNSProxy()
            let port = freePort()
            proxy.plainDNSPort = upstream.port
            let clock = Box(Date(timeIntervalSince1970: 2_000_000))
            proxy.now = { clock.value }
            // The DoH server as a hostname, like the default, at an address
            // that does not answer: reaching it needs the plain fallback.
            proxy.dohURL = "https://doh.example:1/dns-query"
            proxy.applyPolicy(mode: .alert, rules: [])
            proxy.blocklist = ["ads.example"]
            let asked = Box<[String]>([])
            let askLock = NSLock()
            proxy.onAsk = { domain, answer in
                askLock.lock(); asked.value.append(domain); askLock.unlock()
                answer(true)
            }
            // The fake upstream listens on 127.0.0.1, which the real read
            // leaves out as a loopback server, so the harness hands it in.
            let pointed = Box<[String]?>(nil)
            proxy.handPointed = { pointed.value }
            try startListening(proxy, port: port)
            defer { proxy.stop() }

            _ = ask("before.example", proxy, port: port)
            checks.expect(asked.value == ["before.example"], "not pointed: Alert mode asks about a lookup as before: \(asked.value)")

            // The user points the Mac at the proxy. The very next lookups are
            // judged by the new setting, with no wait for a background read.
            pointed.value = ["127.0.0.1"]
            clock.value += proxy.handPointedRefresh
            let started = Date()
            let host = ask("doh.example", proxy, port: port)
            checks.expect(host, rcode: 0, and: upstream.asked.contains("doh.example") && Date().timeIntervalSince(started) < 2,
                          "pointed: the DoH server's hostname goes straight to plain DNS, no deadlock")
            checks.expect(asked.value == ["before.example"], "pointed: Alert mode does not ask about lookups as dns: \(asked.value)")
            let site = ask("example.com", proxy, port: port)
            checks.expect(site, rcode: 2, and: !upstream.asked.contains("example.com"),
                          "pointed by hand: a lookup DoH can't answer stays off plain DNS, as before")
            checks.expect(proxy.plainFallbacks.count() == 0, "pointed by hand: nothing went out unencrypted")
            checks.expect(asked.value == ["before.example"], "and is not asked about: \(asked.value)")
            checks.expect(ask("ads.example", proxy, port: port), rcode: 3, "pointed: the blocklist still refuses")
            proxy.applyPolicy(mode: .alert, rules: [Rule(remoteHost: "denied.example", action: .deny)])
            checks.expect(ask("denied.example", proxy, port: port), rcode: 3, "pointed: a deny rule naming the host still refuses")
            proxy.applyPolicy(mode: .alert, rules: [Rule(remoteHost: "asked.example", action: .ask)])
            _ = ask("asked.example", proxy, port: port)
            checks.expect(asked.value == ["before.example", "asked.example"], "pointed: an ask rule naming the host still asks: \(asked.value)")

            proxy.systemFallback = ["127.0.0.1"]
            pointed.value = nil
            checks.expect(proxy.currentFallback().map { $0.bySwitch && $0.servers == ["127.0.0.1"] } == true,
                          "the switch's own fallback wins while it is set")
            proxy.systemFallback = nil

            clock.value += proxy.handPointedRefresh
            _ = ask("after.example", proxy, port: port)
            checks.expect(asked.value.last == "after.example", "set back: the next lookup is asked about again: \(asked.value)")

            // A settings read that hangs: a burst of lookups arriving during it
            // shares one quarter-second wait, and the read is not started again.
            let release = DispatchSemaphore(value: 0)
            let reads = Box(0)
            proxy.handPointed = { reads.value += 1; release.wait(); return nil }
            clock.value += proxy.handPointedRefresh
            let burstStart = Date()
            DispatchQueue.concurrentPerform(iterations: 20) { i in _ = ask("burst\(i).example", proxy, port: port) }
            let burst = Date().timeIntervalSince(burstStart)
            checks.expect(burst < 1.5, "20 lookups during a hanging settings read take one short wait, not one each: \(burst) s")
            checks.expect(reads.value == 1, "and only one read runs: \(reads.value)")
            release.signal()
        }

        print("10. services that show up while the Mac is pointed")
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let fallback = Box<[String]?>(nil)
            let answers = Box(true)
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { answers.value }, onFallbackChange: { fallback.value = $0 })
            sw.point()
            settings.list.append(NetworkServiceDNS(id: "usb", name: "USB 10/100/1000 LAN", manualServers: ["8.8.4.4"],
                                                   networkServers: ["10.1.1.1"], eligible: true))
            answers.value = false
            sw.watchdogTick()
            checks.expect(settings.manual("usb") == ["8.8.4.4"], "a check the proxy did not answer points nothing new")
            answers.value = true
            sw.watchdogTick()
            checks.expect(settings.manual("usb") == ["127.0.0.1"], "the next check points the new service")
            checks.expect(backups.stored?.services.last == .init(id: "usb", name: "USB 10/100/1000 LAN", servers: ["8.8.4.4"]),
                          "its own servers were saved")
            checks.expect(fallback.value?.contains("8.8.4.4") == true && fallback.value?.contains("10.1.1.1") == true,
                          "the proxy may fall back to its servers too: \(fallback.value ?? [])")
            let commits = settings.commits
            sw.watchdogTick()
            checks.expect(settings.commits == commits, "a later check changes nothing")

            settings.setByUser("usb", ["1.0.0.1"])
            sw.watchdogTick()
            checks.expect(settings.manual("usb") == ["1.0.0.1"], "a change the user makes to it afterwards stays")

            // The Bluetooth service gets turned on while the Mac is pointed:
            // it counts as new, but it is not Wi-Fi or Ethernet.
            settings.list = settings.list.map {
                $0.id == "bt" ? NetworkServiceDNS(id: "bt", name: "Bluetooth PAN", manualServers: nil, networkServers: [],
                                                  eligible: false, enabled: true) : $0
            }
            settings.list.append(NetworkServiceDNS(id: "tb", name: "Thunderbolt Bridge", manualServers: nil,
                                                   networkServers: [], eligible: true))
            settings.failNextSet = true
            sw.watchdogTick()
            checks.expect(settings.manual("tb") == nil && backups.stored?.services.contains { $0.id == "tb" } == false,
                          "a change that fails leaves the service alone and does not save it")
            checks.expect(sw.state.pointed && sw.state.problem == nil, "and the Mac stays pointed")
            checks.expect(sw.state.skipped == ["Work VPN", "Bluetooth PAN"], "a service turned on is named once it is left alone: \(sw.state.skipped)")
            sw.watchdogTick()
            checks.expect(settings.manual("tb") == ["127.0.0.1"], "the next check tries again and points it")
            checks.expect(settings.manual("bt") == nil, "the service that is not Wi-Fi or Ethernet is left alone")

            sw.restore(reason: "test")
            checks.expect(settings.manual("tb") == nil && settings.manual("wifi") == nil && settings.manual("eth") == ["9.9.9.9"],
                          "turning off puts the new services back with the others")
            checks.expect(settings.manual("usb") == ["1.0.0.1"] && settings.manual("vpn") == ["10.0.0.53"] && backups.stored == nil,
                          "the user's change and the VPN are left as they are")
        }
        do {
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { _ in })
            sw.point()
            settings.setByUser("eth", ["9.9.9.9"])
            settings.list = settings.list.filter { $0.id != "wifi" }
            sw.watchdogTick()
            checks.expect(settings.manual("eth") == ["9.9.9.9"], "a service pointed at the start and changed by the user is not pointed again")
            settings.list.append(NetworkServiceDNS(id: "wifi", name: "Wi-Fi", manualServers: ["127.0.0.1"],
                                                   networkServers: [], eligible: true))
            sw.watchdogTick()
            checks.expect(backups.stored?.services.filter { $0.id == "wifi" }.count == 1,
                          "a service that comes back is not saved twice")
        }

        do {
            // The write goes through but applying it fails: the service
            // already reads 127.0.0.1, so it must stay saved.
            let settings = FakeSettings(services())
            let backups = MemoryBackups()
            let sw = SystemDNSSwitch(settings: settings, backups: backups, watchdogInterval: 3600,
                                     probe: { true }, onFallbackChange: { _ in })
            sw.point()
            settings.list.append(NetworkServiceDNS(id: "usb", name: "USB LAN 2", manualServers: nil,
                                                   networkServers: [], eligible: true))
            settings.list.append(NetworkServiceDNS(id: "tb", name: "Thunderbolt Bridge", manualServers: ["4.4.4.4"],
                                                   networkServers: [], eligible: true))
            settings.applyFailsAfterWrite = "usb"
            sw.watchdogTick()
            checks.expect(settings.manual("usb") == ["127.0.0.1"] && backups.stored?.services.contains { $0.id == "usb" } == true,
                          "a change written but not applied keeps the service saved")
            checks.expect(settings.manual("tb") == ["127.0.0.1"], "a service that fails does not hold back another one")
            sw.restore(reason: "test")
            checks.expect(settings.manual("usb") == nil && settings.manual("tb") == ["4.4.4.4"],
                          "and turning off puts both back")
        }

        print("8b. counting unencrypted lookups")
        do {
            var clock = Date(timeIntervalSince1970: 1_000_000)
            let recent = RecentCount(window: 600, bucket: 60, now: { clock })
            checks.expect(recent.count() == 0, "nothing recorded counts nothing")
            recent.record(); recent.record()
            clock += 300
            recent.record()
            checks.expect(recent.count() == 3, "three lookups within ten minutes: \(recent.count())")
            clock += 360
            checks.expect(recent.count() == 1, "the two from eleven minutes ago are forgotten: \(recent.count())")
            clock += 900
            checks.expect(recent.count() == 0, "after a quiet quarter of an hour nothing is left")
            for _ in 0..<10_000 { recent.record() }
            clock += 30
            checks.expect(recent.count() == 10_000, "a network where every lookup falls back is counted in full")

            // The default window as the DNS tab uses it: a lookup still counts
            // just under ten minutes later and is gone ten seconds after that.
            clock = Date(timeIntervalSince1970: 2_000_005)
            let tab = RecentCount(window: 600, now: { clock })
            tab.record()
            clock += 599
            checks.expect(tab.count() == 1, "a lookup 9 min 59 s ago still counts")
            clock += 11
            checks.expect(tab.count() == 0, "and is gone 10 min 10 s after it was made")
        }

        let failures = checks.failures + noReplies.count
        if failures > 0 {
            print("system dns switch: \(failures) failure(s), \(noReplies.count) lookup(s) without a reply")
            exit(1)
        }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/verify" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"
"$TMP/verify"

echo "9. the uninstall script"
root="$TMP/root"
mkdir -p "$root/Library/Application Support/FreeSnitch"
cat > "$root/Library/Application Support/FreeSnitch/system-dns-backup.json" <<'JSON'
{"resolvers":["192.168.1.1"],"services":[{"id":"a","name":"Wi-Fi"},{"id":"b","name":"USB LAN","servers":["9.9.9.9","8.8.8.8"]},{"id":"c","name":"Thunderbolt Bridge","servers":["1.1.1.1"]}]}
JSON
cat > "$TMP/networksetup" <<'SH'
#!/usr/bin/env bash
case "$1" in
  -getdnsservers) [[ "$2" == "Thunderbolt Bridge" ]] && echo "4.4.4.4" || echo "127.0.0.1" ;;
  -setdnsservers) shift; printf '%s\n' "$*" >> "$NETWORKSETUP_LOG" ;;
esac
SH
chmod +x "$TMP/networksetup"
FREESNITCH_UNINSTALL_TEST_ROOT="$root" FREESNITCH_NETWORKSETUP="$TMP/networksetup" NETWORKSETUP_LOG="$TMP/calls" \
  bash -c 'source "$1"; restore_system_dns' _ "$ROOT/Scripts/uninstall_freefirewall.sh" >/dev/null
expected=$'Wi-Fi Empty\nUSB LAN 9.9.9.9 8.8.8.8'
if [[ "$(cat "$TMP/calls")" != "$expected" ]]; then
  printf '  FAIL networksetup calls were:\n%s\n' "$(cat "$TMP/calls")"
  exit 1
fi
if [[ -e "$root/Library/Application Support/FreeSnitch/system-dns-backup.json" ]]; then
  echo "  FAIL the saved file is still there"
  exit 1
fi
echo "  ok   pointed services get their servers back, the one the user changed is left alone, the file is gone"

printf 'system dns switch verification: PASS\n'
