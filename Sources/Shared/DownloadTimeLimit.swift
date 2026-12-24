import Foundation

extension URLSession {
    /// A session whose downloads end after `seconds` in total, however busy
    /// the connection is. A request's own timeout is not enough: it starts
    /// over whenever data arrives, so a server that keeps sending a little at
    /// a time could hold a download open for hours (#915).
    ///
    /// The caller invalidates the session when it is done with it.
    static func limited(toTotalSeconds seconds: TimeInterval) -> URLSession {
        let configuration = URLSessionConfiguration.default
        configuration.timeoutIntervalForResource = seconds
        return URLSession(configuration: configuration)
    }
}
