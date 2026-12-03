#!/usr/bin/env bash
# Harness for what pf keeps once enforcement is off (issues #189, #190).
#
# The harness is compiled from the real helper and shared sources, never from a
# copy. It checks that:
#
#   1. Turning enforcement off empties the anchor file as well as the kernel
#      anchor, so a later load of /etc/pf.conf (boot, a VPN, another tool)
#      cannot bring the last rules back (#190).
#   2. Clearing a leftover anchor at helper start does the same, so a restarted
#      helper never leaves rules in pf that it reports as off and no longer
#      updates (#189).
#   3. A flush that fails at helper start is reported, and the file is still
#      emptied.
#   4. Neither creates an anchor file that was not there.
#   5. Turning enforcement off throws, and keeps the anchor marked as loaded,
#      when neither the flush nor loading an empty rule set succeeds, so the
#      helper cannot report the firewall off while the old rules may still
#      block (#211). Either one succeeding is enough to call the anchor empty.
#   6. The GUI toggle and the CLI read enforcement as on while either the pf
#      anchor or the DNS proxy is active (#211).
#   7. A helper start that cannot confirm the leftover anchor is empty keeps
#      reporting pf as active, without marking the anchor loaded: rule edits
#      and feed refreshes load nothing because of it, and only a turn-off that
#      empties the anchor or a real install settles it (#510). The status
#      marks that case, so the GUI shows it without saving it as the user's
#      choice and a reconnect cannot turn enforcement on because of it.
#
# Nothing here touches the real pf or /etc: PFManager is pointed at a scratch
# anchor file and a stub pfctl that only logs its arguments, and install() is
# only called with a scratch pf.conf that already names the anchor, so it never
# edits the real one. That HelperService clears the anchor at
# start, before it accepts a client, is checked by
# Scripts/audit_firewall_safety.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-pf-leftover.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SDK="$(xcrun --show-sdk-path)"
TARGET="arm64-apple-macos13.0"

cat > "$TMP/pfctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PF_STUB_LOG"
[[ -e "$PF_STUB_FAIL" ]] && { printf 'stub failure\n' >&2; exit 1; }
# One argument string per line in PF_STUB_FAIL_ARGS fails just that call.
if [[ -s "$PF_STUB_FAIL_ARGS" ]] && grep -qxF -- "$*" "$PF_STUB_FAIL_ARGS"; then
  printf 'stub failure for %s\n' "$*" >&2; exit 1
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
        if condition {
            passed += 1
        } else {
            failures.append(message)
        }
    }

    func finish() {
        guard failures.isEmpty else {
            for failure in failures {
                FileHandle.standardError.write(Data(("pf leftover harness: FAIL: " + failure + "\n").utf8))
            }
            exit(1)
        }
        print("pf leftover harness: real sources: \(passed) assertions PASS")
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
        let anchor = (work as NSString).appendingPathComponent("puresnitch")

        let deny = Rule(remoteIP: "203.0.113.7", action: .deny, scope: .ip)
        let rendered = PFManager(anchorPath: anchor, pfctl: stub).renderAnchor(rules: [deny])
        checks.expect(rendered.split(separator: "\n").contains { $0.hasPrefix("block") && $0.contains("203.0.113.7") },
                      "the harness rule must render as a block line")

        func reset() throws {
            try rendered.write(toFile: anchor, atomically: true, encoding: .utf8)
            try "".write(toFile: log, atomically: true, encoding: .utf8)
        }
        func pfctlCalls() -> String { (try? String(contentsOfFile: log, encoding: .utf8)) ?? "" }
        func anchorFile() -> String? { try? String(contentsOfFile: anchor, encoding: .utf8) }

        let cases: [(String, (PFManager) throws -> Void)] = [
            ("turning enforcement off", { try $0.uninstall() }),
            ("a helper start", { try $0.clearLeftoverAnchor() }),
        ]
        for (name, unload) in cases {
            try reset()
            let pf = PFManager(anchorPath: anchor, pfctl: stub)
            var warnings: [String] = []
            pf.onWarning = { warnings.append($0) }
            // Rules recorded while enforcement is off must not reach the file.
            try pf.applyRules([deny])
            try unload(pf)
            checks.expect(anchorFile() == PFManager.emptyAnchor,
                          "after \(name) the anchor file still holds rules pf.conf would load")
            checks.expect(!(anchorFile() ?? "").contains("block"),
                          "after \(name) the anchor file still holds a block line")
            checks.expect(pfctlCalls().contains("-a puresnitch -F all"),
                          "\(name) did not flush the kernel anchor")
            checks.expect(!pfctlCalls().contains("-d"), "\(name) disabled pf for the whole Mac")
            checks.expect(!pf.isLoaded, "after \(name) pf still reports the anchor as loaded")
            checks.expect(warnings.isEmpty, "\(name) warned: \(warnings)")
        }

        // A flush that fails at helper start is reported, not swallowed: no
        // client is connected yet to hear a warning. The file is still emptied.
        try reset()
        try "".write(toFile: env["PF_STUB_FAIL"]!, atomically: true, encoding: .utf8)
        var startError: Error?
        do { try PFManager(anchorPath: anchor, pfctl: stub).clearLeftoverAnchor() } catch { startError = error }
        checks.expect(startError != nil, "a failed flush at helper start went unreported")
        checks.expect(anchorFile() == PFManager.emptyAnchor,
                      "a failed flush at helper start left the rules in the anchor file")
        try FileManager.default.removeItem(atPath: env["PF_STUB_FAIL"]!)

        // At helper start a failed flush alone is not an error: loading the
        // empty rule set still empties the kernel anchor (#211).
        try reset()
        try "-a puresnitch -F all\n".write(toFile: env["PF_STUB_FAIL_ARGS"]!, atomically: true, encoding: .utf8)
        var flushOnlyError: Error?
        do { try PFManager(anchorPath: anchor, pfctl: stub).clearLeftoverAnchor() } catch { flushOnlyError = error }
        try "".write(toFile: env["PF_STUB_FAIL_ARGS"]!, atomically: true, encoding: .utf8)
        checks.expect(flushOnlyError == nil,
                      "a helper start reported an error although the empty load cleared the anchor")
        checks.expect(pfctlCalls().contains("-a puresnitch -f /dev/null"),
                      "a helper start with a failed flush did not load the empty rule set")

        // A helper start whose cleanup cannot confirm the leftover anchor is
        // empty (#510): pf keeps reading as active, but nothing is loaded on
        // account of it, so the start still fails open.
        let startFlushCall = "-a puresnitch -F all"
        let startEmptyLoadCall = "-a puresnitch -f /dev/null"
        let startFailArgs = env["PF_STUB_FAIL_ARGS"]!
        try reset()
        try "\(startFlushCall)\n\(startEmptyLoadCall)\n"
            .write(toFile: startFailArgs, atomically: true, encoding: .utf8)
        let stuckStart = PFManager(anchorPath: anchor, pfctl: stub)
        var stuckStartError: Error?
        do { try stuckStart.clearLeftoverAnchor() } catch { stuckStartError = error }
        try "".write(toFile: startFailArgs, atomically: true, encoding: .utf8)
        checks.expect(stuckStartError?.localizedDescription.contains("may still be active") == true,
                      "a helper start with a stuck anchor did not say the old rules may still be active")
        checks.expect(stuckStart.reportedState.active,
                      "a helper start with a stuck anchor reports pf as inactive while the old rules may block")
        checks.expect(!stuckStart.isLoaded,
                      "a failed cleanup at helper start marked the anchor loaded, so edits would load new rules")
        try "".write(toFile: log, atomically: true, encoding: .utf8)
        checks.expect(try !stuckStart.applyRules([deny]),
                      "a rule edit after a failed cleanup at helper start loaded rules into pf")
        try stuckStart.setIPBlocklist(.empty)
        checks.expect(!pfctlCalls().contains("-f \(anchor)"),
                      "a failed cleanup at helper start led to an anchor load: \(pfctlCalls())")
        checks.expect(anchorFile() == PFManager.emptyAnchor,
                      "a failed cleanup at helper start let rules back into the anchor file")
        checks.expect(stuckStart.reportedState.active, "a rule edit cleared the stuck-anchor report")
        // A turn-off that works settles it.
        try stuckStart.uninstall()
        checks.expect(!stuckStart.reportedState.active, "a turn-off that emptied the anchor still reports pf as active")
        // So does turning enforcement on, which loads the current rules.
        let startConf = (work as NSString).appendingPathComponent("pf-start.conf")
        try "anchor \"puresnitch\"\nload anchor \"puresnitch\" from \"\(anchor)\"\n"
            .write(toFile: startConf, atomically: true, encoding: .utf8)
        try reset()
        try "\(startFlushCall)\n\(startEmptyLoadCall)\n"
            .write(toFile: startFailArgs, atomically: true, encoding: .utf8)
        let stuckThenOn = PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: startConf)
        do { try stuckThenOn.clearLeftoverAnchor() } catch {}
        try "".write(toFile: startFailArgs, atomically: true, encoding: .utf8)
        try stuckThenOn.install(rules: [deny])
        try stuckThenOn.uninstall()
        checks.expect(!stuckThenOn.reportedState.active,
                      "turning enforcement on and off after a stuck start still reports pf as active")
        // A start that clears the anchor reports nothing active.
        try reset()
        let cleanStart = PFManager(anchorPath: anchor, pfctl: stub)
        try cleanStart.clearLeftoverAnchor()
        checks.expect(!cleanStart.reportedState.active, "a clean helper start reports pf as active")

        // Turning enforcement off with the kernel anchor stuck (#211). The
        // scratch pf.conf already names the anchor, so install() leaves it
        // alone and only the stub pfctl is called.
        let pfConf = (work as NSString).appendingPathComponent("pf.conf")
        try "anchor \"puresnitch\"\nload anchor \"puresnitch\" from \"\(anchor)\"\n"
            .write(toFile: pfConf, atomically: true, encoding: .utf8)
        let failArgs = env["PF_STUB_FAIL_ARGS"]!
        let flushCall = "-a puresnitch -F all"
        let emptyLoadCall = "-a puresnitch -f /dev/null"
        let stuckCases: [(String, [String], Bool)] = [
            ("both the flush and the empty load fail", [flushCall, emptyLoadCall], true),
            ("only the flush fails", [flushCall], false),
            ("only the empty load fails", [emptyLoadCall], false),
        ]
        for (name, failing, expectThrow) in stuckCases {
            try reset()
            let pf = PFManager(anchorPath: anchor, pfctl: stub, pfConfPath: pfConf)
            try pf.install(rules: [deny])
            checks.expect(pf.isLoaded, "\(name): the harness install did not load the anchor")
            try (failing.joined(separator: "\n") + "\n").write(toFile: failArgs, atomically: true, encoding: .utf8)
            var offError: Error?
            do { try pf.uninstall() } catch { offError = error }
            try "".write(toFile: failArgs, atomically: true, encoding: .utf8)
            checks.expect(pfctlCalls().contains(flushCall) && pfctlCalls().contains(emptyLoadCall),
                          "\(name): turning enforcement off did not try both the flush and the empty load")
            checks.expect(anchorFile() == PFManager.emptyAnchor,
                          "\(name): the anchor file still holds rules pf.conf would load")
            if expectThrow {
                checks.expect(offError != nil,
                              "\(name): turning enforcement off reported success with the old rules possibly in pf")
                checks.expect(offError?.localizedDescription.contains("may still be active") == true,
                              "\(name): the error does not say the old rules may still be active: \(String(describing: offError))")
                checks.expect(pf.isLoaded,
                              "\(name): pf reports the anchor unloaded although nothing confirmed it is empty")
                // Rule edits still reach the rules left in pf, so a deny the
                // user deletes now cannot keep blocking.
                try "".write(toFile: log, atomically: true, encoding: .utf8)
                checks.expect(try pf.applyRules([]), "\(name): a rule edit no longer reaches the stuck anchor")
                // A retry that works turns enforcement off for real.
                try pf.uninstall()
                checks.expect(!pf.isLoaded, "\(name): a retry that worked still reports the anchor loaded")
            } else {
                checks.expect(offError == nil, "\(name): one working cleanup step should be enough: \(String(describing: offError))")
                checks.expect(!pf.isLoaded, "\(name): pf still reports the anchor as loaded")
            }
        }

        // What the toggle and the CLI read as enforcement: pf left loaded by a
        // failed turn-off, with the DNS proxy stopped, is still on (#211).
        func status(pf: Bool, dns: Bool) -> HelperStatus {
            HelperStatus(version: "test", running: true, pfctlActive: pf, dnsProxyActive: dns,
                         dnsProxyPort: 53, activeRules: 0, blockedToday: 0)
        }
        checks.expect(status(pf: true, dns: false).enforcementActive,
                      "a loaded pf anchor with the DNS proxy stopped reads as enforcement off")
        checks.expect(status(pf: false, dns: true).enforcementActive,
                      "a running DNS proxy without the pf anchor reads as enforcement off")
        checks.expect(status(pf: true, dns: true).enforcementActive, "full enforcement reads as off")
        checks.expect(!status(pf: false, dns: false).enforcementActive, "nothing running reads as enforcement on")

        // A stuck leftover reads as on for the toggle and the CLI, but is
        // marked so the GUI does not save it as the user's choice (#510).
        let leftover = HelperStatus(version: "test", running: true, pfctlActive: true, dnsProxyActive: false,
                                    dnsProxyPort: 53, activeRules: 0, blockedToday: 0, pfctlLeftover: true)
        checks.expect(leftover.enforcementActive, "a stuck leftover anchor reads as enforcement off")
        checks.expect(leftover.enforcementIsOnlyLeftover, "a stuck leftover anchor is not marked as leftover only")
        checks.expect(!status(pf: true, dns: false).enforcementIsOnlyLeftover,
                      "an anchor this helper loaded is marked as leftover only")
        let leftoverAndProxy = HelperStatus(version: "test", running: true, pfctlActive: true, dnsProxyActive: true,
                                            dnsProxyPort: 53, activeRules: 0, blockedToday: 0, pfctlLeftover: true)
        checks.expect(!leftoverAndProxy.enforcementIsOnlyLeftover,
                      "a running DNS proxy is marked as leftover only")
        // Older helpers send no leftover field; that must still decode.
        let oldPayload = try FreeSnitchWireCodec.encode(status(pf: true, dns: false))
        let decoded = try FreeSnitchWireCodec.decode(HelperStatus.self, from: oldPayload)
        checks.expect(decoded.pfctlLeftover == nil && !decoded.enforcementIsOnlyLeftover,
                      "a status without the leftover field decoded as leftover only")
        let roundTrip = try FreeSnitchWireCodec.decode(HelperStatus.self, from: FreeSnitchWireCodec.encode(leftover))
        checks.expect(roundTrip.enforcementIsOnlyLeftover, "the leftover flag did not survive the wire")
        // The helper's own report: only while the stuck start is unsettled.
        let leftoverPF = PFManager(anchorPath: anchor, pfctl: stub)
        try reset()
        try "-a puresnitch -F all\n-a puresnitch -f /dev/null\n"
            .write(toFile: env["PF_STUB_FAIL_ARGS"]!, atomically: true, encoding: .utf8)
        do { try leftoverPF.clearLeftoverAnchor() } catch {}
        try "".write(toFile: env["PF_STUB_FAIL_ARGS"]!, atomically: true, encoding: .utf8)
        checks.expect(leftoverPF.reportedState.onlyLeftover, "a stuck helper start is not reported as leftover only")
        try leftoverPF.uninstall()
        checks.expect(!leftoverPF.reportedState.onlyLeftover, "a settled anchor is still reported as leftover only")

        // A Mac where enforcement was never on has no anchor file; clearing
        // must not create one.
        try FileManager.default.removeItem(atPath: anchor)
        try PFManager(anchorPath: anchor, pfctl: stub).clearLeftoverAnchor()
        checks.expect(!FileManager.default.fileExists(atPath: anchor),
                      "a helper start created an anchor file that was not there")

        checks.finish()
    }
}
SWIFT

printf 'pf leftover harness: building from the real helper and shared sources\n'
# shellcheck disable=SC2046
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library \
  -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

mkdir -p "$TMP/work"
PF_WORK="$TMP/work" PF_STUB="$TMP/pfctl" PF_STUB_LOG="$TMP/pfctl.log" PF_STUB_FAIL="$TMP/pfctl.fail" PF_STUB_FAIL_ARGS="$TMP/pfctl.fail-args" "$TMP/run"

# Status must report pf from one snapshot that includes a stuck leftover
# anchor, or the toggle and CLI read off while old rules may block, and the
# two fields could disagree (#510).
grep -q 'let pfState = pf.reportedState' "$ROOT/Sources/Helper/HelperService.swift" \
  && grep -q 'pfctlActive: pfState.active,' "$ROOT/Sources/Helper/HelperService.swift" \
  && grep -q 'pfctlLeftover: pfState.onlyLeftover ? true : nil' "$ROOT/Sources/Helper/HelperService.swift" \
  || { printf 'pf leftover harness: FAIL: helper status does not report pf from one PFManager.reportedState snapshot\n' >&2; exit 1; }

# A rule edit must not clear the reason pf reads as active while the
# leftover anchor is unsettled (#510).
awk '/private func clearPFError\(\)/ { f = 1 } f && /pf\.reportedState\.onlyLeftover/ { ok = 1 } f && /lastPFError = nil/ { exit } END { exit !ok }' \
  "$ROOT/Sources/Helper/HelperService.swift" \
  || { printf 'pf leftover harness: FAIL: a rule edit clears the pf error while a leftover anchor may still block\n' >&2; exit 1; }

# The toggle's rules, run for real: what it shows, what it saves as the
# user's choice, and what a reconnect turns on (#211, #510).
cat > "$TMP/toggle.swift" <<'SWIFT'
import Foundation

@main
struct ToggleChecks {
    static func main() {
        var failures: [String] = []
        var passed = 0
        func expect(_ ok: Bool, _ message: String) { if ok { passed += 1 } else { failures.append(message) } }

        // Enforcement saved off, helper restarted with a stuck leftover anchor.
        var t = EnforcementToggle(saved: false)
        t.statusArrived(active: true, onlyLeftover: true, changePending: false)
        expect(t.shown, "a stuck leftover anchor does not show as on")
        expect(!t.saved, "a stuck leftover anchor was saved as the user turning enforcement on")
        expect(!t.reconnectTurnsOn, "a reconnect turns enforcement on because of a leftover anchor")
        // Later polls of the same state change nothing.
        t.statusArrived(active: true, onlyLeftover: true, changePending: false)
        expect(t.shown && !t.saved, "a repeated leftover status changed the toggle or the saved choice")

        // The user turns it off, the retried cleanup fails again: the toggle
        // goes back on, the saved choice stays off.
        var failed = t
        failed.userChose(false)
        expect(!failed.saved && !failed.shown, "turning a leftover off did not save off")
        failed.savedChoiceChanged(to: false, changePending: true)
        expect(!failed.shown, "the app's own preference write bounced the toggle back on during a turn-off")
        failed.changeFailed(revertingTo: true)
        expect(failed.shown, "a failed turn-off of a leftover anchor shows off while old rules may block")
        expect(!failed.saved, "a failed turn-off of a leftover anchor saved enforcement as on")
        expect(!failed.reconnectTurnsOn, "a reconnect after a failed turn-off turns enforcement on")

        // The turn-off works: off everywhere, and a later preference
        // notification (one that arrives after the reply) can't put it back.
        var off = t
        off.userChose(false)
        off.changeSucceeded()
        off.savedChoiceChanged(to: false, changePending: false)
        expect(!off.shown && !off.saved, "after a turn-off that worked, a late preference notification showed on")
        // The first status after it, read before the helper settled, is a
        // real anchor only if the helper said so; a leftover is never saved.
        off.statusArrived(active: false, onlyLeftover: false, changePending: false)
        expect(!off.shown && !off.saved, "a settled status after a turn-off reads on")

        // A preference notification while the leftover is showing keeps it on.
        var noted = t
        noted.savedChoiceChanged(to: false, changePending: false)
        expect(noted.shown && !noted.saved, "a preference notification hid a leftover anchor that may still block")

        // Turning enforcement on for real from there saves it.
        var on = t
        on.userChose(false)
        on.changeSucceeded()
        on.userChose(true)
        on.changeSucceeded()
        expect(on.shown && on.saved && on.reconnectTurnsOn, "turning enforcement on did not save it")

        // The #211 case is unchanged: a real anchor this helper loaded is on,
        // and a status saying so is saved.
        var real = EnforcementToggle(saved: false)
        real.statusArrived(active: true, onlyLeftover: false, changePending: false)
        expect(real.shown && real.saved, "a real loaded anchor reported by the helper is not adopted")
        // Stale answers while a change is in flight are dropped.
        var pending = EnforcementToggle(saved: true)
        pending.userChose(false)
        pending.statusArrived(active: true, onlyLeftover: false, changePending: true)
        expect(!pending.shown && !pending.saved, "a stale status during a change overrode the user's choice")
        // Demo shows on without saving anything.
        var demo = EnforcementToggle(saved: false)
        demo.showDemo()
        expect(demo.shown && !demo.saved, "demo mode saved enforcement as on")

        if failures.isEmpty {
            print("pf leftover toggle: \(passed) assertions PASS")
        } else {
            for f in failures { print("pf leftover toggle: FAIL: \(f)") }
            exit(1)
        }
    }
}
SWIFT
xcrun swiftc -O -sdk "$SDK" -target "$TARGET" -parse-as-library -o "$TMP/toggle" \
  "$ROOT/Sources/GUI/ViewModels/EnforcementToggle.swift" "$TMP/toggle.swift"
"$TMP/toggle"

# Every change of the toggle state refreshes the leftover warning: each
# mutation in AppState is followed by applyEnforcementToggle() or
# updateEnforcementOnlyLeftover() within the next three lines (#510).
awk '/enforcementToggle\.(userChose|changeSucceeded|changeFailed|savedChoiceChanged|statusArrived|showDemo)/ { pending = NR; what = $0 }
     pending && /applyEnforcementToggle\(\)|updateEnforcementOnlyLeftover\(\)/ && NR > pending { pending = 0 }
     pending && NR > pending + 3 { print "pf leftover harness: FAIL: toggle change without a warning refresh: " what > "/dev/stderr"; bad = 1; pending = 0 }
     END { exit bad }' "$ROOT/Sources/GUI/ViewModels/AppState.swift" || exit 1

# AppState must route every toggle change through those rules.
for wire in 'enforcementToggle.userChose(enforcementEnabled)' 'enforcementToggle.changeSucceeded()' \
            'enforcementToggle.changeFailed(revertingTo: value)' 'enforcementToggle.savedChoiceChanged(' \
            'enforcementToggle.statusArrived(active: status.enforcementActive,' \
            'onlyLeftover: status.enforcementIsOnlyLeftover,' \
            'if enforcementToggle.reconnectTurnsOn { helper.setEnforcementEnabled(true) }' \
            'if DemoMode.showsPFLeftover { state.showDemoPFLeftover() }'; do
  grep -qF -- "$wire" "$ROOT/Sources/GUI/ViewModels/AppState.swift" "$ROOT/Sources/GUI/App/FreeSnitchApp.swift" \
    || { printf 'pf leftover harness: FAIL: AppState no longer routes the toggle through EnforcementToggle (%s)\n' "$wire" >&2; exit 1; }
done

printf 'pf leftover verification: PASS\n'
