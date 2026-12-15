#!/usr/bin/env bash
# Regression harness for #610 (the save path from #246 and #592).
#
# Saving one rule (a remembered alert answer, an edit in Rules) must end
# exactly once: with the helper's reply, or with an error when the connection
# goes away after the request was sent. Never twice, never not at all.
#
# The harness compiles the shipping Sources/Shared code, so the request runs
# through the same RuleSaveRequest.addRule the app calls, against the real
# HelperProtocol, over a real NSXPCConnection (anonymous listener) in one
# process. The helper side drops the connection in the middle of the call.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-rule-save.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("rule save dropped connection: PASS: \(what)")
    } else {
        print("rule save dropped connection: FAIL: \(what)")
        failures += 1
    }
}

/// What the helper does with the save it receives.
enum Behaviour {
    case reply(Bool, String?)
    case dropWithoutReply
    case replyThenDrop
}

/// Stands in for the helper object behind the real HelperProtocol interface.
/// NSXPC dispatches by selector, so only the save request is needed.
final class FakeHelper: NSObject {
    let behaviour: Behaviour
    var received: [Data] = []
    weak var connection: NSXPCConnection?
    init(_ behaviour: Behaviour) { self.behaviour = behaviour }

    @objc(addRuleWithRuleJSON:reply:)
    func addRule(ruleJSON: Data, reply: @escaping (Bool, String?) -> Void) {
        received.append(ruleJSON)
        switch behaviour {
        case .reply(let ok, let message):
            reply(ok, message)
        case .dropWithoutReply:
            // The helper goes away after the request reached it.
            connection?.invalidate()
        case .replyThenDrop:
            reply(true, nil)
            connection?.invalidate()
        }
    }
}

final class Delegate: NSObject, NSXPCListenerDelegate {
    let helper: FakeHelper
    init(_ helper: FakeHelper) { self.helper = helper }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: HelperProtocol.self)
        c.exportedObject = helper
        helper.connection = c
        c.resume()
        return true
    }
}

/// Every call of the completion, kept until the run is over so a late second
/// one is seen too.
final class Calls {
    private let lock = NSLock()
    private var values: [(Bool, String?)] = []
    let first = DispatchSemaphore(value: 0)
    func add(_ ok: Bool, _ message: String?) {
        lock.lock(); values.append((ok, message)); lock.unlock()
        first.signal()
    }
    var all: [(Bool, String?)] { lock.lock(); defer { lock.unlock() }; return values }
}

let ruleJSON = Data(#"{"rule":"test"}"#.utf8)
func describe(_ error: Error) -> String { "dropped: \((error as NSError).code)" }

/// Saves once over a fresh real connection and returns every completion call
/// seen within a settle window after the first.
func save(_ behaviour: Behaviour, appDrops: Bool = false) -> (calls: [(Bool, String?)], helper: FakeHelper) {
    let helper = FakeHelper(behaviour)
    let delegate = Delegate(helper)
    let listener = NSXPCListener.anonymous()
    listener.delegate = delegate
    listener.resume()
    let conn = NSXPCConnection(listenerEndpoint: listener.endpoint)
    conn.remoteObjectInterface = NSXPCInterface(with: HelperProtocol.self)
    conn.resume()

    let calls = Calls()
    RuleSaveRequest.addRule(ruleJSON, over: conn, describe: describe) { ok, message in
        calls.add(ok, message)
    }
    if appDrops { conn.invalidate() }
    let answered = calls.first.wait(timeout: .now() + 10) == .success
    if !answered { print("rule save dropped connection: no answer within 10 seconds") }
    // Give a second, wrong, call time to arrive.
    Thread.sleep(forTimeInterval: 0.5)
    conn.invalidate()
    listener.invalidate()
    _ = delegate
    return (calls.all, helper)
}

// 1. The helper drops the connection after it got the request, without
// answering: the save ends once, with the error.
do {
    let (calls, helper) = save(.dropWithoutReply)
    check(helper.received == [ruleJSON], "the request reached the helper before the connection dropped")
    check(calls.count == 1, "a connection dropped mid-save ends the save exactly once (got \(calls.count))")
    check(calls.first?.0 == false && (calls.first?.1 ?? "").hasPrefix("dropped: "),
          "and it ends with the connection's error, not as saved")
}

// 2. The helper answers and then drops: the answer counts, once, and the
// drop afterwards does not add an error.
do {
    let (calls, _) = save(.replyThenDrop)
    check(calls.count == 1, "a reply followed by a drop ends the save exactly once (got \(calls.count))")
    check(calls.first?.0 == true, "and the reply wins")
}

// 3. A refusal comes through with the helper's own words.
do {
    let (calls, _) = save(.reply(false, "rule saved but the firewall refused it: test"))
    check(calls.count == 1 && calls.first?.0 == false
          && calls.first?.1 == "rule saved but the firewall refused it: test",
          "a refusal ends the save once with the helper's reason")
}

// 4. The app's side goes away while the request is in flight.
do {
    let (calls, _) = save(.dropWithoutReply, appDrops: true)
    check(calls.count == 1 && calls.first?.0 == false,
          "the app closing the connection mid-save ends it once, as not saved")
}

// 5. No connection at all.
do {
    let calls = Calls()
    RuleSaveRequest.addRule(ruleJSON, over: nil, describe: describe) { ok, message in calls.add(ok, message) }
    check(calls.all.count == 1 && calls.all.first?.0 == false
          && calls.all.first?.1 == "The FreeFirewall helper is not connected.",
          "no connection ends the save once, as not connected")
}

// 6. Both arrive, one after the other, in each order: the first one counts.
do {
    let error = NSError(domain: NSCocoaErrorDomain, code: 4097)
    let replyFirst = Calls()
    RuleSaveRequest.run(send: { failed, reply in
        reply(true, nil); failed(error); return true
    }, describe: describe, completion: { ok, message in replyFirst.add(ok, message) })
    check(replyFirst.all.count == 1 && replyFirst.all.first?.0 == true,
          "a reply then an error ends the save once, with the reply")
    let errorFirst = Calls()
    RuleSaveRequest.run(send: { failed, reply in
        failed(error); reply(true, nil); return true
    }, describe: describe, completion: { ok, message in errorFirst.add(ok, message) })
    check(errorFirst.all.count == 1 && errorFirst.all.first?.0 == false
          && errorFirst.all.first?.1 == "dropped: 4097",
          "an error then a reply ends the save once, with the error")
}

// 7. A reply and an error arriving together, from two threads at the same
// moment, many times: always exactly one call, carrying one of the two.
do {
    let rounds = 2000
    var bad = 0
    var sawReply = false
    var sawError = false
    for round in 0..<rounds {
        let calls = Calls()
        let go = DispatchGroup()
        let start = DispatchSemaphore(value: 0)
        RuleSaveRequest.run(send: { failed, reply in
            let sendReply = { start.wait(); reply(true, nil) }
            let sendError = { start.wait(); failed(NSError(domain: NSCocoaErrorDomain, code: 4097)) }
            // Alternate which one is queued first, so both get to win.
            for job in round.isMultiple(of: 2) ? [sendReply, sendError] : [sendError, sendReply] {
                DispatchQueue.global().async(group: go, execute: job)
            }
            return true
        }, describe: describe, completion: { ok, message in calls.add(ok, message) })
        start.signal(); start.signal()
        go.wait()
        let all = calls.all
        if all.count != 1 { bad += 1; continue }
        if all[0].0 && all[0].1 == nil { sawReply = true }
        else if !all[0].0 && all[0].1 == "dropped: 4097" { sawError = true }
        else { bad += 1 }
    }
    check(bad == 0, "a reply and an error racing end the save exactly once with one of them (\(rounds) rounds, \(bad) wrong)")
    print("rule save dropped connection: race outcomes seen: reply=\(sawReply) error=\(sawError)")
}

exit(failures == 0 ? 0 : 1)
SWIFT

if ! xcrun swiftc -suppress-warnings -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift" -lsqlite3 2>"$WORK/build.log"; then
  cat "$WORK/build.log" >&2
  echo "rule save dropped connection: FAIL: the harness does not compile against Sources/Shared" >&2
  exit 1
fi
"$WORK/check"
echo "rule save dropped connection: all checks passed"
