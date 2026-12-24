// Ports for the DNS harnesses, compiled into each Scripts/test_dns_*.sh that
// starts a real DNSProxy next to stand-in servers (#870, #877). Only ever
// 127.0.0.1, never port 53.
import Foundation
import Network

/// Ends the run with one line: nothing after a server that isn't there can
/// pass, and those failures would hide the reason.
func stopHarness(_ why: String) -> Never {
    print("  FAIL \(why)")
    exit(1)
}

/// A listener for a stand-in server on 127.0.0.1. It asks for port 0, so the
/// system picks a free one. Set its connection handler, then start it with
/// `startStandIn`.
func standInListener(_ what: String, _ params: NWParameters) -> NWListener {
    params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
    do { return try NWListener(using: params) } catch { stopHarness("\(what) did not start: \(error)") }
}

/// Starts a stand-in server and returns the port it listens on. One that
/// doesn't come up ends the run with the reason.
func startStandIn(_ what: String, _ listener: NWListener, on queue: DispatchQueue) -> UInt16 {
    let settled = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var failure: String? = "not listening after 10 seconds"
    listener.stateUpdateHandler = { state in
        lock.lock(); defer { lock.unlock() }
        switch state {
        case .ready: failure = nil; settled.signal()
        case .failed(let error): failure = "\(error)"; settled.signal()
        case .waiting(let error): failure = "still waiting after 10 seconds: \(error)"
        default: break
        }
    }
    listener.start(queue: queue)
    _ = settled.wait(timeout: .now() + 10)
    lock.lock(); let reason = failure; lock.unlock()
    if let reason { stopHarness("\(what) did not start: \(reason)") }
    guard let port = listener.port?.rawValue, port != 0 else { stopHarness("\(what) did not start: it has no port") }
    return port
}

/// True when a plain bind, without address reuse, gets `port` on 127.0.0.1.
/// It fails for a port that is in use or still in TIME_WAIT.
func canBind(_ port: UInt16, _ type: Int32) -> Bool {
    let fd = socket(AF_INET, type, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    var a = sockaddr_in(); a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
    }
}

/// A port for the proxy, which can't bind port 0 because its four listeners
/// share one number. Each candidate is checked for udp and tcp on 127.0.0.1.
/// The range stays below 49152, where the ports start that macOS hands out
/// for outgoing connections, so none of those can take it after the check.
/// ::1 is left out: no lookup in these harnesses uses it, and a Mac may not
/// have it.
func freePort() -> UInt16 {
    for port in (UInt16(40000)...49151).shuffled().prefix(50)
    where canBind(port, SOCK_DGRAM) && canBind(port, SOCK_STREAM) { return port }
    stopHarness("none of 50 ports in 40000-49151 was free on 127.0.0.1")
}
