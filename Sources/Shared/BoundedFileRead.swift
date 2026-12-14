import Darwin
import Foundation

/// Reads a file that someone other than FreeFirewall controls (an app's
/// Info.plist, an app's InternetAccessPolicy file), taking no more than a
/// set number of bytes and never blocking on something that is not a file.
///
/// The extension's Info.plist read (#274) and the app policy read (#665)
/// both go through here, so a check added for one covers the other (#668).
enum BoundedFileRead {
    enum Failure: Error, Equatable {
        /// open, fstat or the read itself failed; the system's reason.
        case failed(String)
        /// A FIFO, socket, device or directory: reading it could block forever.
        case notRegularFile
        /// Larger than the limit, by its size or by what the read returned.
        case tooLarge(limit: Int)
    }

    /// Reads a regular file of at most `limit` bytes. A file that is larger,
    /// or is not a regular file (a FIFO would block the read forever), is
    /// refused after reading at most `limit + 1` bytes.
    static func read(atPath path: String, limit: Int) -> Result<Data, Failure> {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return .failure(.failed(String(cString: strerror(errno)))) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0 else { return .failure(.failed(String(cString: strerror(errno)))) }
        guard info.st_mode & S_IFMT == S_IFREG else { return .failure(.notRegularFile) }
        guard info.st_size <= off_t(limit) else { return .failure(.tooLarge(limit: limit)) }
        let data: Data
        do {
            // One byte past the limit: a file that grew after fstat is caught too.
            data = try handle.read(upToCount: limit + 1) ?? Data()
        } catch {
            return .failure(.failed(error.localizedDescription))
        }
        guard data.count <= limit else { return .failure(.tooLarge(limit: limit)) }
        return .success(data)
    }
}
