#!/usr/bin/env bash
# Harness for how the helper makes /etc/pf.conf attach its anchor (issue #206),
# and how it tells the user when the running ruleset only attaches it after the
# next restart (issue #485).
#
# The harness is compiled from the real helper and shared sources, never from a
# copy. It checks that only active pf.conf directives count: a comment or a
# half reference that names the anchor no longer stops FreeFirewall from adding
# the `anchor` and `load anchor` lines pf needs, and lines that are already
# active are never added twice.
#
# Nothing here touches the real pf or /etc: PFManager is pointed at a scratch
# pf.conf, a scratch anchor file and a stub pfctl that only logs its arguments.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-pf-conf.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/pfctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PF_STUB_LOG"
# `pfctl -s rules` prints the running main ruleset the harness wrote.
if [[ "$*" == "-s rules" ]]; then
  # Whether the read fails is decided when it starts, like a real read of
  # the ruleset in force at that moment.
  fail=0
  [[ -e "$PF_STUB_RULES_FAIL" ]] && fail=1
  # Tells the harness a read is in flight.
  : >"$PF_STUB_RULES_STARTED"
  # The harness holds a read in flight while this file exists.
  while [[ -e "$PF_STUB_RULES_PAUSE" ]]; do sleep 0.05; done
  (( fail )) && { echo "pfctl: DIOCGETRULES: Permission denied" >&2; exit 1; }
  [[ -e "$PF_STUB_RULES" ]] && cat "$PF_STUB_RULES"
fi
exit 0
STUB
chmod +x "$TMP/pfctl"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

final class Checks {
    private var failures: [String] = []
    private var passed = 0

    func expect(_ condition: Bool, _ message: String) {
        if condition { passed += 1 } else { failures.append(message) }
    }

    func finish() {
        guard failures.isEmpty else {
            for failure in failures {
                FileHandle.standardError.write(Data(("pf.conf harness: FAIL: " + failure + "\n").utf8))
            }
            exit(1)
        }
        print("pf.conf harness: real sources: \(passed) assertions PASS")
    }
}

@main
struct Verify {
    static func main() throws {
        let checks = Checks()
        let env = ProcessInfo.processInfo.environment
        let work = env["PF_WORK"]!
        let stub = env["PF_STUB"]!
        let log = env["PF_STUB_LOG"]!
        let anchorPath = "/etc/pf.anchors/puresnitch"
        let attach = "anchor \"puresnitch\""
        let load = "load anchor \"puresnitch\" from \"/etc/pf.anchors/puresnitch\""

        // The pf.conf macOS ships, which names only Apple's anchors.
        let apple = """
        scrub-anchor "com.apple/*"
        nat-anchor "com.apple/*"
        rdr-anchor "com.apple/*"
        dummynet-anchor "com.apple/*"
        anchor "com.apple/*"
        load anchor "com.apple" from "/etc/pf.anchors/com.apple"

        """

        func active(_ text: String) -> [String] {
            PFManager.pfConfDirectives(text).map { $0.joined(separator: " ") }
        }
        func count(_ line: String, in text: String) -> Int {
            let words = PFManager.pfConfDirectives(line)[0].joined(separator: " ")
            return active(text).filter { $0 == words }.count
        }
        /// After the edit, pf must read exactly one active attach and one
        /// active load, and every line the user had must still be there.
        func expectAttached(_ name: String, _ before: String) {
            let after = PFManager.pfConfAttachingAnchor(before, anchorPath: anchorPath) ?? before
            checks.expect(count(attach, in: after) >= 1, "\(name): pf.conf still has no active attach")
            checks.expect(count(load, in: after) >= 1, "\(name): pf.conf still has no active load")
            checks.expect(count(attach, in: after) == max(1, count(attach, in: before)),
                          "\(name): an active attach was added twice")
            checks.expect(count(load, in: after) == max(1, count(load, in: before)),
                          "\(name): an active load was added twice")
            checks.expect(after.hasPrefix(before.hasSuffix("\n") || before.isEmpty ? before : before + "\n"),
                          "\(name): the user's own lines were changed")
            checks.expect(PFManager.pfConfAttachingAnchor(after, anchorPath: anchorPath) == nil,
                          "\(name): a second enable would edit pf.conf again")
        }

        // The case from the issue: only a commented example names the anchor.
        expectAttached("a commented attach", apple + "# \(attach)\n")
        expectAttached("commented attach and load", apple + "#\(attach)\n  # \(load)\n")
        expectAttached("a comment after another directive", apple + "pass all # \(attach)\n")
        // pfctl continues a comment over a trailing backslash.
        expectAttached("a comment continued onto the next line", apple + "# see below \\\n\(attach)\n")
        // A last comment that ends in a backslash would swallow the next line.
        expectAttached("a last comment ending in a backslash", apple + "# trailing \\\n")
        expectAttached("a last comment ending in a backslash, no newline", apple + "# trailing \\")
        // Text inside a quoted macro value is not a directive, even over lines.
        expectAttached("both lines inside a multi-line macro",
                       apple + "notes = \"\nanchor 'puresnitch'\nload anchor 'puresnitch' from '/etc/pf.anchors/puresnitch'\n\"\n")
        // Lines inside another anchor's inline block are not top level.
        expectAttached("an attach nested in another anchor's block",
                       apple + "anchor \"other\" {\n  \(attach)\n}\n" + load + "\n")
        // An attach limited by options leaves the rest of the traffic out.
        expectAttached("an attach limited to one interface", apple + "anchor \"puresnitch\" on lo0\n" + load + "\n")
        // Two backslashes stand for one, so the comment ends at that line
        // and the block after it is still a block.
        expectAttached("a comment ending in an escaped backslash before a block",
                       apple + "# note \\\\\nanchor \"other\" {\n  \(attach)\n}\n" + load + "\n")
        // A quote inside an unquoted word is a plain character to pfctl.
        expectAttached("a quote inside an unquoted name", apple + "anchor pure\"snitch\"\n" + load + "\n")
        expectAttached("a quoted string followed by more letters", apple + "anchor \"pure\"snitch\n" + load + "\n")
        // Half references.
        expectAttached("an attach without its load", apple + attach + "\n")
        expectAttached("a load without its attach", apple + load + "\n")
        expectAttached("a load from another file", apple + attach + "\nload anchor \"puresnitch\" from \"/tmp/x\"\n")
        expectAttached("only sub-anchors attached", apple + "anchor \"puresnitch/*\"\n" + load + "\n")
        expectAttached("another anchor whose name starts the same", apple + "anchor \"puresnitch2\"\n")
        // The plain cases still work.
        expectAttached("the pf.conf macOS ships", apple)
        expectAttached("an empty pf.conf", "")
        expectAttached("no newline at the end", "anchor \"com.apple/*\"")

        // Exact output for the cases where pf reads no puresnitch attach, so
        // a parser that wrongly sees one can't pass by its own count.
        func expectAppended(_ name: String, _ before: String, _ added: String) {
            let after = PFManager.pfConfAttachingAnchor(before, anchorPath: anchorPath)
            checks.expect(after == before + added, "\(name): expected exactly the added lines, got \(after ?? "no edit")")
        }
        expectAppended("a quote inside an unquoted name (exact)",
                       apple + "anchor pure\"snitch\"\n" + load + "\n", attach + "\n")
        expectAppended("a single quote inside an unquoted name (exact)",
                       apple + "anchor pure'snitch'\n" + load + "\n", attach + "\n")
        expectAppended("a quoted string followed by more letters (exact)",
                       apple + "anchor \"pure\"snitch\n" + load + "\n", attach + "\n")
        expectAppended("an attach nested in another anchor's block (exact)",
                       apple + "anchor \"other\" {\n  \(attach)\n}\n" + load + "\n", attach + "\n")
        expectAppended("an attach limited to one interface (exact)",
                       apple + "anchor \"puresnitch\" on lo0\n" + load + "\n", attach + "\n")
        expectAppended("a comment ending in an escaped backslash before a block (exact)",
                       apple + "# note \\\\\nanchor \"other\" {\n  \(attach)\n}\n" + load + "\n", attach + "\n")
        checks.expect(PFManager.pfConfDirectives("anchor pure\"snitch\"\n") == [["anchor", "pure\"snitch\""]],
                      "a quote inside an unquoted word is not kept as a plain character")

        let after = PFManager.pfConfAttachingAnchor(apple + "# \(attach)\n", anchorPath: anchorPath) ?? ""
        checks.expect(after == apple + "# \(attach)\n" + attach + "\n" + load + "\n",
                      "the added lines are not the two directives at the end: \(after)")
        checks.expect(PFManager.pfConfAttachingAnchor(apple + attach + "\n", anchorPath: anchorPath)
                        == apple + attach + "\n" + load + "\n",
                      "an existing attach was not kept as the only attach")

        // Already attached and loaded, however it is written: no edit.
        for (name, text) in [
            ("the lines FreeFirewall writes", apple + attach + "\n" + load + "\n"),
            ("unquoted, with tabs and extra options", "anchor\tpuresnitch all\nload  anchor 'puresnitch' from \"/etc/pf.anchors/puresnitch\" # ok\n"),
            ("an escaped backslash inside a comment", "# a \\\\ b\n" + attach + "\n" + load + "\n"),
            ("a load continued over two lines", attach + "\nload anchor \"puresnitch\" \\\n  from \"/etc/pf.anchors/puresnitch\"\n"),
            // pfctl joins a backslash-newline with nothing between, even in quotes.
            ("a quoted name split over two lines", "anchor \"pure\\\nsnitch\"\n" + load + "\n"),
            ("an attach with a list on the same line", "pass proto { tcp udp } all\n" + attach + "\n" + load + "\n"),
        ] {
            checks.expect(PFManager.pfConfAttachingAnchor(text, anchorPath: anchorPath) == nil,
                          "\(name): an already attached anchor was added again")
        }

        // The whole enable path, against a scratch pf.conf.
        let conf = (work as NSString).appendingPathComponent("pf.conf")
        let anchor = (work as NSString).appendingPathComponent("puresnitch")
        let original = apple + "# \(attach)\n"
        try original.write(toFile: conf, atomically: true, encoding: .utf8)
        try "".write(toFile: log, atomically: true, encoding: .utf8)
        let pf = PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: conf)
        try pf.install(rules: [])
        let written = (try? String(contentsOfFile: conf, encoding: .utf8)) ?? ""
        checks.expect(written == original + attach + "\nload anchor \"puresnitch\" from \"\(anchor)\"\n",
                      "enabling enforcement did not attach the anchor in pf.conf: \(written)")
        checks.expect((try? String(contentsOfFile: conf + ".puresnitch.bak", encoding: .utf8)) == original,
                      "enabling enforcement did not back up the original pf.conf")
        checks.expect(pf.isLoaded, "enabling enforcement did not load the anchor")

        // A second enable leaves the file, and the first backup, alone.
        try "changed by hand".write(toFile: conf + ".puresnitch.bak", atomically: true, encoding: .utf8)
        try pf.install(rules: [])
        checks.expect((try? String(contentsOfFile: conf, encoding: .utf8)) == written,
                      "a second enable edited pf.conf again")
        checks.expect((try? String(contentsOfFile: conf + ".puresnitch.bak", encoding: .utf8)) == "changed by hand",
                      "a second enable overwrote the backup")

        // #485: the running ruleset is read, never reloaded, and a missing
        // attach is said plainly instead of reported as enforcing.
        let rulesFile = env["PF_STUB_RULES"]!
        let rulesFail = env["PF_STUB_RULES_FAIL"]!
        let stockRuleset = """
        scrub-anchor "com.apple/*" all fragment reassemble
        anchor "com.apple/*" all

        """
        checks.expect(!PFManager.rulesetAttachesAnchor(stockRuleset), "the stock ruleset read as attaching the anchor")
        checks.expect(PFManager.rulesetAttachesAnchor(stockRuleset + "anchor \"puresnitch\" all\n"),
                      "pfctl's printed attach was not recognised")
        for (name, line) in [
            ("sub-anchors only", "anchor \"puresnitch/*\" all"),
            ("one interface", "anchor \"puresnitch\" on lo0 all"),
            ("a longer name", "anchor \"puresnitch2\" all"),
            ("another anchor's rule", "block drop out quick to 198.51.100.1 label \"puresnitch\""),
        ] {
            checks.expect(!PFManager.rulesetAttachesAnchor(stockRuleset + line + "\n"),
                          "\(name) read as attaching the anchor for all traffic")
        }

        func enable(ruleset: String?, failRead: Bool = false) throws -> (PFManager, [String], String) {
            try original.write(toFile: conf, atomically: true, encoding: .utf8)
            try "".write(toFile: log, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: rulesFile)
            try? FileManager.default.removeItem(atPath: rulesFail)
            if let ruleset { try ruleset.write(toFile: rulesFile, atomically: true, encoding: .utf8) }
            if failRead { try "".write(toFile: rulesFail, atomically: true, encoding: .utf8) }
            let pf = PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: conf)
            var warnings: [String] = []
            pf.onWarning = { warnings.append($0) }
            try pf.install(rules: [])
            return (pf, warnings, (try? String(contentsOfFile: log, encoding: .utf8)) ?? "")
        }
        func reloadsMainRuleset(_ calls: String) -> Bool {
            calls.split(separator: "\n").contains { call in
                let words = call.split(separator: " ").map(String.init)
                return words.contains("-f") && !words.contains("-a")
            }
        }

        // First enable on a Mac that has not restarted since: the anchor is
        // loaded, pf just doesn't send packets through it yet.
        var (detached, warned, calls) = try enable(ruleset: stockRuleset)
        checks.expect(detached.isLoaded, "a detached anchor was not loaded")
        checks.expect(detached.isAnchorAttached == false, "a ruleset without the attach was reported attached")
        checks.expect(warned == [PFManager.anchorNotAttachedMessage],
                      "the user was not told the pf rules wait for a restart: \(warned)")
        checks.expect(calls.contains("-s rules"), "the running ruleset was not read")
        checks.expect(!reloadsMainRuleset(calls), "pf.conf was reloaded over other tools' rules: \(calls)")
        let status = HelperStatus(version: "t", running: true, pfctlActive: true, dnsProxyActive: true,
                                  dnsProxyPort: 53, activeRules: 0, blockedToday: 0,
                                  pfAnchorAttached: detached.isAnchorAttached)
        checks.expect(status.pfAnchorWaitsForRestart, "status did not say the anchor waits for a restart")
        let decoded = try FreeSnitchWireCodec.decode(HelperStatus.self, from: FreeSnitchWireCodec.encode(status))
        checks.expect(decoded.pfAnchorWaitsForRestart, "the restart state did not survive the wire")

        // Turning enforcement off forgets it.
        try detached.uninstall()
        checks.expect(detached.isAnchorAttached == nil, "a turned-off anchor still reported its attachment")

        // Attached (after a restart, or a pf.conf reload by macOS or a VPN).
        (detached, warned, calls) = try enable(ruleset: stockRuleset + "anchor \"puresnitch\" all\n")
        checks.expect(detached.isAnchorAttached == true, "an attached anchor was not reported attached")
        checks.expect(warned.isEmpty, "an attached anchor warned: \(warned)")
        checks.expect(!reloadsMainRuleset(calls), "pf.conf was reloaded although the anchor was attached")

        // A ruleset that can't be read is unknown, not a restart notice.
        (detached, warned, calls) = try enable(ruleset: nil, failRead: true)
        checks.expect(detached.isLoaded, "a failed ruleset read stopped enforcement")
        checks.expect(detached.isAnchorAttached == nil, "an unreadable ruleset was reported as known")
        checks.expect(warned.isEmpty, "an unreadable ruleset warned: \(warned)")
        let unknown = HelperStatus(version: "t", running: true, pfctlActive: true, dnsProxyActive: true,
                                   dnsProxyPort: 53, activeRules: 0, blockedToday: 0)
        checks.expect(!unknown.pfAnchorWaitsForRestart, "an older helper's status read as waiting for a restart")

        // An unknown answer is read again a minute later.
        var clock = Date()
        detached.now = { clock }
        try? FileManager.default.removeItem(atPath: rulesFail)
        try stockRuleset.write(toFile: rulesFile, atomically: true, encoding: .utf8)
        checks.expect(detached.isAnchorAttached == nil, "the ruleset was read again before a minute passed")
        clock += 61
        checks.expect(detached.isAnchorAttached == false, "an unknown answer was never read again")

        // A failed refresh keeps the known detach instead of hiding the notice.
        try "".write(toFile: rulesFail, atomically: true, encoding: .utf8)
        clock += 61
        checks.expect(detached.isAnchorAttached == false, "a failed refresh hid a known detach")

        // A reload of pf.conf by macOS or a VPN clears it, without a rule change.
        try? FileManager.default.removeItem(atPath: rulesFail)
        try (stockRuleset + "anchor \"puresnitch\" all\n").write(toFile: rulesFile, atomically: true, encoding: .utf8)
        checks.expect(detached.isAnchorAttached == false, "the ruleset was read again before a minute passed")
        clock += 61
        checks.expect(detached.isAnchorAttached == true, "a later attach was not picked up")

        // A later reload without the attach shows the notice again.
        try stockRuleset.write(toFile: rulesFile, atomically: true, encoding: .utf8)
        clock += 61
        checks.expect(detached.isAnchorAttached == false, "a later detach was not picked up")

        // A main ruleset far larger than a pipe buffer is read whole, without
        // pfctl blocking on a full pipe while enforcement is being turned on.
        let filler = (0..<20_000).map { "pass out quick proto tcp to 198.51.100.\($0 % 250) port \($0 % 60000 + 1) label \"vpn-\($0)\"" }
            .joined(separator: "\n")
        let big = stockRuleset + filler + "\nanchor \"puresnitch\" all\n"
        checks.expect(big.utf8.count > 1_000_000, "the large ruleset is not large")
        let (large, _, _) = try enable(ruleset: stockRuleset)
        try big.write(toFile: rulesFile, atomically: true, encoding: .utf8)
        var largeClock = Date()
        large.now = { largeClock }
        largeClock += 61
        let finished = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var bigAttached: Bool?
        DispatchQueue.global().async {
            bigAttached = large.isAnchorAttached
            finished.signal()
        }
        if finished.wait(timeout: .now() + 30) == .timedOut {
            // The reader is stuck on a full pipe; stop here instead of
            // hanging the next pfctl call on the same ruleset.
            FileHandle.standardError.write(Data("FAIL: reading a large ruleset hung\n".utf8))
            exit(1)
        }
        checks.expect(bigAttached == true, "the attach at the end of a large ruleset was not seen")

        // Status calls that arrive while a read runs share it: the ruleset
        // is read once, not once per call.
        let pause = env["PF_STUB_RULES_PAUSE"]!
        let started = env["PF_STUB_RULES_STARTED"]!
        func rulesReads() -> Int {
            ((try? String(contentsOfFile: log, encoding: .utf8)) ?? "")
                .split(separator: "\n").filter { $0 == "-s rules" }.count
        }
        /// Waits until `condition` holds, polling; fails the run after 30 s.
        func waitUntil(_ what: String, _ condition: () -> Bool) {
            let deadline = Date() + 30
            while !condition() {
                if Date() > deadline {
                    FileHandle.standardError.write(Data("FAIL: \(what) never happened\n".utf8))
                    exit(1)
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }
        /// Runs `callers` status calls while the stub holds their ruleset
        /// read in flight, runs `during` once every caller has made its call
        /// and the stub says the read started, then lets the read finish.
        func held(_ pf: PFManager, callers: Int, during: () throws -> Void) throws -> [Bool?] {
            try? FileManager.default.removeItem(atPath: started)
            try "".write(toFile: pause, atomically: true, encoding: .utf8)
            let group = DispatchGroup()
            let answers = NSLock()
            nonisolated(unsafe) var results: [Bool?] = []
            nonisolated(unsafe) var entered = 0
            for _ in 0..<callers {
                group.enter()
                DispatchQueue.global().async {
                    answers.lock(); entered += 1; answers.unlock()
                    let answer = pf.isAnchorAttached
                    answers.lock(); results.append(answer); answers.unlock()
                    group.leave()
                }
            }
            waitUntil("every status call being made") { answers.lock(); defer { answers.unlock() }; return entered == callers }
            waitUntil("the held ruleset read starting") { FileManager.default.fileExists(atPath: started) }
            try during()
            try? FileManager.default.removeItem(atPath: pause)
            if group.wait(timeout: .now() + 30) == .timedOut {
                FileHandle.standardError.write(Data("FAIL: a held ruleset read never finished\n".utf8))
                exit(1)
            }
            return results
        }
        let (shared, _, _) = try enable(ruleset: stockRuleset)
        var sharedClock = Date()
        shared.now = { sharedClock }
        sharedClock += 61
        let readsBefore = rulesReads()
        let sharedAnswers = try held(shared, callers: 4) {}
        checks.expect(rulesReads() - readsBefore == 1,
                      "4 status calls during one read read the ruleset \(rulesReads() - readsBefore) times")
        checks.expect(sharedAnswers == [false, false, false, false],
                      "status calls that shared a read got different answers: \(sharedAnswers)")

        // A read that finishes after enforcement was turned off records
        // nothing: enabling again with an unreadable ruleset stays unknown
        // instead of showing the late answer.
        sharedClock += 61
        let lateAnswers = try held(shared, callers: 1) { try shared.uninstall() }
        checks.expect(lateAnswers == [nil], "a read that finished after turning off answered \(lateAnswers)")
        checks.expect(shared.isAnchorAttached == nil, "a turned-off anchor reported its attachment")
        try "".write(toFile: rulesFail, atomically: true, encoding: .utf8)
        try shared.install(rules: [])
        checks.expect(shared.isAnchorAttached == nil,
                      "a read from before turning off came back: \(String(describing: shared.isAnchorAttached))")
        try? FileManager.default.removeItem(atPath: rulesFail)

        // A read that started before turning off and finishes after a quick
        // re-enable records nothing either, so when the enable's own read
        // fails the answer stays unknown instead of the older one (#677).
        sharedClock += 61
        nonisolated(unsafe) var reenableError: Error?
        let reenabled = DispatchSemaphore(value: 0)
        let reenableAnswers = try held(shared, callers: 1) {
            try shared.uninstall()
            try "".write(toFile: rulesFail, atomically: true, encoding: .utf8)
            DispatchQueue.global().async {
                do { try shared.install(rules: []) } catch { reenableError = error }
                reenabled.signal()
            }
            waitUntil("enforcement turning back on") { shared.isLoaded }
        }
        if reenabled.wait(timeout: .now() + 30) == .timedOut {
            FileHandle.standardError.write(Data("FAIL: enabling again never finished\n".utf8))
            exit(1)
        }
        checks.expect(reenableError == nil, "enabling again failed: \(String(describing: reenableError))")
        checks.expect(reenableAnswers == [nil],
                      "a read from before turning off answered after enabling again: \(reenableAnswers)")
        checks.expect(shared.isAnchorAttached == nil,
                      "a read from before turning off was recorded into the next enable: "
                      + String(describing: shared.isAnchorAttached))
        try? FileManager.default.removeItem(atPath: rulesFail)

        // A Mac without a readable pf.conf gets none created.
        let missing = (work as NSString).appendingPathComponent("missing.conf")
        try PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: missing).install(rules: [])
        checks.expect(!FileManager.default.fileExists(atPath: missing), "enabling enforcement created a pf.conf")

        checks.finish()
    }
}
SWIFT

printf 'pf.conf harness: building from the real helper and shared sources\n'
# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

mkdir -p "$TMP/work"
PF_WORK="$TMP/work" PF_STUB="$TMP/pfctl" PF_STUB_LOG="$TMP/pfctl.log" \
  PF_STUB_RULES="$TMP/pfctl.rules" PF_STUB_RULES_FAIL="$TMP/pfctl.rules-fail" \
  PF_STUB_RULES_PAUSE="$TMP/pfctl.rules-pause" PF_STUB_RULES_STARTED="$TMP/pfctl.rules-started" "$TMP/run"

printf 'pf.conf anchor verification: PASS\n'
