import Foundation
import Network

/// The proxy's UDP side on one address: a single socket that every lookup
/// arrives on and every answer leaves from.
///
/// Not an `NWListener`: for UDP that one opens a socket of its own per client,
/// on the same address and port. Until such a socket is connected to its
/// client, macOS can hand it a datagram another client sent, and the lookup in
/// it is never seen by the right connection. In a burst from ordinary sockets
/// about one lookup in twenty got no answer that way (#903).
///
/// It reports `NWListener.State`, so the proxy treats both transports alike:
/// `.ready` or `.failed` after `start`, and `.cancelled` once after `cancel`,
/// when the port is free again.
final class DNSUDPListener: @unchecked Sendable {
    typealias Reply = (Data) -> Void

    /// Both are called on the queue given to `init`. Set them before `start`.
    /// `onDatagram` may answer later and from any queue.
    var onState: ((NWListener.State) -> Void)?
    var onDatagram: ((_ payload: Data, _ peer: NWEndpoint, _ reply: @escaping Reply) -> Void)?

    private let host: NWEndpoint.Host
    private let port: NWEndpoint.Port
    private let queue: DispatchQueue
    /// Only touched on `queue`.
    private var source: DispatchSourceRead?
    private var cancelled = false
    /// The open socket, -1 without one. An answer can come from any queue, so
    /// it is sent under the lock the socket is closed under: a closed
    /// descriptor's number may already belong to something else.
    private let socketLock = NSLock()
    private var descriptor: Int32 = -1

    /// Datagrams read before the queue gets to do something else.
    private static let batch = 64

    init(host: NWEndpoint.Host, port: NWEndpoint.Port, queue: DispatchQueue) {
        self.host = host
        self.port = port
        self.queue = queue
    }

    func start() {
        queue.async { [self] in
            guard !cancelled, source == nil else { return }
            switch Self.boundSocket(host: host, port: port) {
            case .failure(let error): onState?(.failed(error))
            case .success(let fd): serve(fd)
            }
        }
    }

    func cancel() {
        queue.async { [self] in
            guard !cancelled else { return }
            cancelled = true
            // The source closes the socket and reports once it is done with it.
            if let source { source.cancel() } else { finish() }
        }
    }

    private func serve(_ fd: Int32) {
        socketLock.lock(); descriptor = fd; socketLock.unlock()
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in self?.read(fd) }
        // Holds the listener until the socket is closed.
        source.setCancelHandler { [self] in
            socketLock.lock(); descriptor = -1; close(fd); socketLock.unlock()
            self.source = nil
            if cancelled { finish() }
        }
        self.source = source
        source.resume()
        onState?(.ready)
    }

    private func finish() {
        onState?(.cancelled)
        onState = nil
        onDatagram = nil
    }

    private func read(_ fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 65535)
        for _ in 0..<Self.batch {
            // A state or datagram handler may have cancelled it meanwhile.
            guard let source, !source.isCancelled else { return }
            var address = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
            }
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK { return }
                // The socket is broken. It would stay readable forever, so it
                // is closed and reported like a listener that failed.
                source.cancel()
                onState?(.failed(.posix(POSIXErrorCode(rawValue: code) ?? .EIO)))
                return
            }
            guard count > 0, let peer = Self.endpoint(address) else { continue }
            onDatagram?(Data(buffer[0..<count]), peer) { [weak self] answer in
                self?.send(answer, to: address, length: length)
            }
        }
    }

    private func send(_ answer: Data, to address: sockaddr_storage, length: socklen_t) {
        var address = address
        socketLock.lock(); defer { socketLock.unlock() }
        guard descriptor >= 0 else { return }
        let sent = answer.withUnsafeBytes { bytes in
            withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(descriptor, bytes.baseAddress, bytes.count, 0, $0, length)
                }
            }
        }
        if sent < 0 {
            let error = NWError.posix(POSIXErrorCode(rawValue: errno) ?? .EIO)
            PSLog.error(PSLog.dns, "a udp dns answer could not be sent: \(error: error)")
        }
    }

    /// A non-blocking socket bound to `host`:`port` and nothing else. No
    /// address reuse: a port something else holds, on this address or on all
    /// of them, is a failure the user gets told about, as it is over TCP.
    private static func boundSocket(host: NWEndpoint.Host, port: NWEndpoint.Port) -> Result<Int32, NWError> {
        func failure() -> Result<Int32, NWError> { .failure(.posix(POSIXErrorCode(rawValue: errno) ?? .EIO)) }
        var storage = sockaddr_storage()
        let family: Int32
        let length: Int
        switch host {
        case .ipv4(let address):
            family = AF_INET
            length = MemoryLayout<sockaddr_in>.size
            var name = sockaddr_in()
            name.sin_len = UInt8(length)
            name.sin_family = sa_family_t(AF_INET)
            name.sin_port = port.rawValue.bigEndian
            withUnsafeMutableBytes(of: &name.sin_addr) { $0.copyBytes(from: address.rawValue) }
            withUnsafeMutableBytes(of: &storage) { to in withUnsafeBytes(of: name) { to.copyMemory(from: $0) } }
        case .ipv6(let address):
            family = AF_INET6
            length = MemoryLayout<sockaddr_in6>.size
            var name = sockaddr_in6()
            name.sin6_len = UInt8(length)
            name.sin6_family = sa_family_t(AF_INET6)
            name.sin6_port = port.rawValue.bigEndian
            withUnsafeMutableBytes(of: &name.sin6_addr) { $0.copyBytes(from: address.rawValue) }
            withUnsafeMutableBytes(of: &storage) { to in withUnsafeBytes(of: name) { to.copyMemory(from: $0) } }
        default:
            return .failure(.posix(.EADDRNOTAVAIL))
        }
        let fd = socket(family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return failure() }
        var on: Int32 = 1
        // Closed in the tools the helper runs (pfctl), or one of them could
        // keep the port after the proxy let go of it.
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              family == AF_INET || setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              withUnsafePointer(to: &storage, {
                  $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(length)) }
              }) == 0
        else {
            let result = failure()
            close(fd)
            return result
        }
        return .success(fd)
    }

    private static func endpoint(_ storage: sockaddr_storage) -> NWEndpoint? {
        withUnsafeBytes(of: storage) { bytes in
            switch Int32(storage.ss_family) {
            case AF_INET:
                let name = bytes.loadUnaligned(as: sockaddr_in.self)
                guard let address = IPv4Address(withUnsafeBytes(of: name.sin_addr) { Data($0) }),
                      let port = NWEndpoint.Port(rawValue: UInt16(bigEndian: name.sin_port)) else { return nil }
                return .hostPort(host: .ipv4(address), port: port)
            case AF_INET6:
                let name = bytes.loadUnaligned(as: sockaddr_in6.self)
                guard let address = IPv6Address(withUnsafeBytes(of: name.sin6_addr) { Data($0) }),
                      let port = NWEndpoint.Port(rawValue: UInt16(bigEndian: name.sin6_port)) else { return nil }
                return .hostPort(host: .ipv6(address), port: port)
            default:
                return nil
            }
        }
    }
}
