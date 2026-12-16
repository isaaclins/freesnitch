import Foundation

/// One rule saved through the helper, ended exactly once (#246, #610): by the
/// helper's reply or by the connection's error, whichever comes first. A plain
/// XPC proxy swallows transport errors, so a helper that went away mid-call
/// left the caller waiting forever and a remembered alert answer looked saved.
///
/// Lives in Shared so `Scripts/test_rule_save_dropped_connection.sh` can run
/// the same code over a real XPC connection that drops mid-call.
enum RuleSaveRequest {
    /// `send` hands the request to the helper and returns false when there is
    /// no connection to send it on. It gets a closure for a transport error and
    /// one for the helper's reply; either may be called from any thread, and
    /// both may be called. `completion` runs once, on the thread that ended
    /// the request.
    static func run(send: (_ transportFailed: @escaping (Error) -> Void,
                           _ reply: @escaping (Bool, String?) -> Void) -> Bool,
                    describe: @escaping (Error) -> String,
                    completion: @escaping (Bool, String?) -> Void) {
        let lock = NSLock()
        var finished = false
        let finish: (Bool, String?) -> Void = { ok, message in
            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            lock.unlock()
            completion(ok, message)
        }
        let sent = send({ error in
            finish(false, describe(error))
        }, { ok, message in
            finish(ok, message)
        })
        if !sent {
            finish(false, String(localized: "The FreeFirewall helper is not connected."))
        }
    }

    /// Sends one encoded rule to the helper over `connection`.
    static func addRule(_ ruleJSON: Data,
                        over connection: NSXPCConnection?,
                        describe: @escaping (Error) -> String,
                        completion: @escaping (Bool, String?) -> Void) {
        run(send: { transportFailed, reply in
            guard let proxy = connection?.remoteObjectProxyWithErrorHandler(transportFailed) as? HelperProtocol else {
                return false
            }
            proxy.addRule(ruleJSON: ruleJSON, reply: reply)
            return true
        }, describe: describe, completion: completion)
    }

    /// Sends one remembered alert answer to the helper over `connection`.
    /// The caller checks first that the helper answers `rememberRule`.
    static func rememberRule(_ ruleJSON: Data,
                             over connection: NSXPCConnection?,
                             describe: @escaping (Error) -> String,
                             completion: @escaping (Bool, String?) -> Void) {
        run(send: { transportFailed, reply in
            guard let proxy = connection?.remoteObjectProxyWithErrorHandler(transportFailed) as? HelperProtocol,
                  let remember = proxy.rememberRule else {
                return false
            }
            remember(ruleJSON, reply)
            return true
        }, describe: describe, completion: completion)
    }
}
