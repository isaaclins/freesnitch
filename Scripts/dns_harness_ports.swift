// Ports, stand-in servers and lookups for the harnesses that start a real
// DNSProxy (#870, #877). Only ever 127.0.0.1, never port 53.
import Foundation
import Network

/// Ends the run with one line: nothing after a server that isn't there can
/// pass, and those failures would hide the reason.
func stopHarness(_ why: String) -> Never {
    print("  FAIL \(why)")
    exit(1)
}

/// A TCP listener for a stand-in server on 127.0.0.1. It asks for port 0, so
/// the system picks a free one. Set its connection handler, then start it with
/// `startStandIn`.
func standInListener(_ what: String) -> NWListener {
    let params = NWParameters.tcp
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

/// A plain DNS stand-in on a port the system picks. One socket answers every
/// lookup, like the proxy's own listener: an `NWListener` opens a socket per
/// client and can lose a lookup on the way (#903). It answers until the run
/// ends, so nothing has to hold on to it.
final class StandInDNS {
    let port: UInt16
    private let source: DispatchSourceRead   // its handler keeps this object

    /// `answer` runs on `queue`; nil sends nothing back.
    init(_ what: String, on queue: DispatchQueue, answer: @escaping (Data) -> Data?) {
        func fail() -> Never { stopHarness("\(what) did not start: \(String(cString: strerror(errno)))") }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0, bindLoopback(fd, port: 0) else { fail() }
        var bound = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard withUnsafeMutablePointer(to: &bound, {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }) == 0 else { fail() }
        port = UInt16(bigEndian: bound.sin_port)
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in
            _ = self
            var buffer = [UInt8](repeating: 0, count: 65535)
            var peer = sockaddr_storage(), peerLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            withUnsafeMutablePointer(to: &peer) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { from in
                    let count = recvfrom(fd, &buffer, buffer.count, 0, from, &peerLength)
                    guard count > 0, let reply = answer(Data(buffer[0..<count])) else { return }
                    _ = reply.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, from, peerLength) }
                }
            }
        }
        source.resume()
    }
}

private func withLoopback<T>(_ port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    var a = sockaddr_in(); a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
}

private func bindLoopback(_ fd: Int32, port: UInt16) -> Bool {
    withLoopback(port) { bind(fd, $0, $1) == 0 }
}

/// Sends one DNS message to 127.0.0.1 over UDP and returns the reply, nil
/// without one. A plain socket: an `NWConnection` can stay in "waiting:
/// Address already in use" on a busy Mac and never send the lookup (#877).
func udpLookup(_ message: Data, port: UInt16, timeout: Int) -> Data? {
    let fd = socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { stopHarness("no socket for a lookup: \(String(cString: strerror(errno)))") }
    defer { close(fd) }
    var wait = timeval(tv_sec: timeout, tv_usec: 0)
    guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size)) == 0,
          withLoopback(port, { connect(fd, $0, $1) == 0 }),
          message.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == message.count
    else { stopHarness("a lookup could not be sent: \(String(cString: strerror(errno)))") }
    var buffer = [UInt8](repeating: 0, count: 65535)
    let count = recv(fd, &buffer, buffer.count, 0)
    return count >= 0 ? Data(buffer[0..<count]) : nil
}

/// True when a plain bind, without address reuse, gets `port` on 127.0.0.1.
/// It fails for a port that is in use or still in TIME_WAIT.
func canBind(_ port: UInt16, _ type: Int32) -> Bool {
    let fd = socket(AF_INET, type, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    return bindLoopback(fd, port: port)
}

/// Ports this run has taken, and the file whose byte locks keep the other
/// harnesses off them. The file stays empty, and the system drops the locks
/// when the process ends, however it ends.
private let claimLock = NSLock()
private var claimed: Set<UInt16> = []
private let claimFile: Int32 = {
    let path = "/private/tmp/freefirewall-harness-ports.\(getuid())"
    let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { stopHarness("\(path) can't be opened: \(String(cString: strerror(errno)))") }
    return fd
}()

/// Takes `port` for the rest of this run; false when this or another running
/// harness has it.
private func claim(_ port: UInt16) -> Bool {
    claimLock.lock(); defer { claimLock.unlock() }
    guard !claimed.contains(port) else { return false }
    var byte = flock(l_start: off_t(port), l_len: 1, l_pid: 0, l_type: Int16(F_WRLCK), l_whence: Int16(SEEK_SET))
    guard fcntl(claimFile, F_SETLK, &byte) == 0 else { return false }
    claimed.insert(port)
    return true
}

/// A port for the proxy, which can't bind port 0 because its four listeners
/// share one number. Each candidate is claimed first, so two harnesses never
/// pick the same one, then checked for udp and tcp on 127.0.0.1. The range
/// stays below 49152, where the ports start that macOS hands out for outgoing
/// connections, so none of those can take it after the check. ::1 is left out
/// unless `isFree` looks at it: a Mac may not have it.
func freePort(where isFree: (UInt16) -> Bool = { canBind($0, SOCK_DGRAM) && canBind($0, SOCK_STREAM) }) -> UInt16 {
    for port in (UInt16(40000)...49151).shuffled().prefix(50) where claim(port) && isFree(port) { return port }
    stopHarness("none of 50 ports in 40000-49151 was free")
}

/// Starts the proxy on a free port and returns the port once it listens on
/// 127.0.0.1 over udp and tcp. A listener that fails ends the run with the
/// reason.
func startOnFreePort(_ proxy: DNSProxy) -> UInt16 {
    let port = freePort()
    let up = DispatchSemaphore(value: 0)
    proxy.onListenerState = { transport, address, failure in
        guard address == "127.0.0.1" else { return }
        if let failure { stopHarness("the proxy is not listening on port \(port) (\(transport)): \(failure)") }
        up.signal()
    }
    do { try proxy.start(port: port) } catch { stopHarness("the proxy did not start: \(error)") }
    for _ in 0..<2 where up.wait(timeout: .now() + 10) != .success {
        stopHarness("the proxy is not listening on port \(port) after 10 seconds")
    }
    return port
}
