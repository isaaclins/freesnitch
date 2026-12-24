#!/usr/bin/env bash
# Replays #513: a blocklist download the user did not start by hand (switching
# a list on, Reset, the helper's start or its schedule) fails, and the app must
# show it on the list without anyone pressing Refresh.
#
# Compiled from the shipping BlocklistManager, RuleStore, profile command
# handler and the app's ProfileClient, wired the way the helper and the XPC
# transport wire them:
#
#   1. A new list is on while its source is down. A download round nobody
#      asked for fails. The helper's end-of-round signal reaches ProfileClient,
#      which reads the profile snapshot again, and the list in it carries the
#      failure. Nothing but the signal triggers that read.
#   2. Two rounds overlap: the slower one started before the faster one stored
#      a good download, then fails. Its failure must not cover the good one.
#   2b. The other order: an older round's good download lands after a newer
#      round started, then the newer round fails. That failure is the latest
#      news and must be saved.
#   3. A hand edit lands while a failing round is still downloading. The edit
#      moves the list's update time, but no download succeeded, so the failure
#      must still be saved.
#   4. The helper really sends that signal after every round, and the app
#      really hands it to ProfileClient instead of the activity log (checked in
#      the source, since neither side can run here without the real XPC link).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-bl-app.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'blocklist failure reaches app: FAIL: %s\n' "$*" >&2; exit 1; }

# 4. The two ends of the signal, in the shipping sources.
HS="$ROOT/Sources/Helper/HelperService.swift"
HC="$ROOT/Sources/GUI/App/HelperClient.swift"
grep -q 'notifyLog(level: "info", message: AppConstants.blocklistsDownloadedLogMessage)' <<<"$(awk '/blocklists.onDomainRefreshFinished = /{on=1} on{print} on&&/^        }$/{exit}' "$HS")" \
  || fail "HelperService no longer sends the end-of-round signal from onDomainRefreshFinished"
grep -q 'if ProfileClient.shared.takeBlocklistDownloadSignal(message) { return }' <<<"$(awk '/func notifyLog\(level: String, message: String\)/{on=1} on{print} on&&/appendLog/{exit}' "$HC")" \
  || fail "HelperEventReceiver.notifyLog no longer hands the signal to ProfileClient before the activity log"

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Combine

/// Holds one list's download until the test lets it go, so two rounds can be
/// put in a known order without any timing.
final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var held: CheckedContinuation<Void, Never>?
    private var arrived: CheckedContinuation<Void, Never>?
    private var hasArrived = false

    func hold() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            lock.lock()
            held = c
            hasArrived = true
            let waiter = arrived
            arrived = nil
            lock.unlock()
            waiter?.resume()
        }
    }

    func waitUntilHeld() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            lock.lock()
            if hasArrived { lock.unlock(); c.resume(); return }
            arrived = c
            lock.unlock()
        }
    }

    func release() {
        lock.lock()
        let c = held
        held = nil
        lock.unlock()
        c?.resume()
    }
}

/// What each list's next download does.
final class Script: @unchecked Sendable {
    enum Step { case names(Set<String>), fail, holdThenFail(Gate), holdThenNames(Gate, Set<String>) }
    private let lock = NSLock()
    private var steps: [String: [Step]] = [:]
    func then(_ name: String, _ step: Step) { lock.lock(); steps[name, default: []].append(step); lock.unlock() }
    func answer(_ list: BlocklistInfo) async -> Set<String>? {
        lock.lock()
        let step = steps[list.name]?.isEmpty == false ? steps[list.name]!.removeFirst() : nil
        lock.unlock()
        switch step {
        case .names(let n): return n
        case .fail: return nil
        case .holdThenFail(let gate): await gate.hold(); return nil
        case .holdThenNames(let gate, let n): await gate.hold(); return n
        // Lists the store seeds on its own are not under test.
        case nil: return []
        }
    }
}

@main
struct Verify {
    @MainActor
    static func main() async {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }

        // A hang guard only: nothing below waits on time to pass.
        DispatchQueue.global().asyncAfter(deadline: .now() + 120) {
            print("blocklist failure reaches app: FAIL: timed out waiting for the app to see the failure")
            exit(1)
        }

        let path = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("freesnitch-bl-app-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(atPath: path) }
        guard let store = try? RuleStore(path: path) else {
            print("blocklist failure reaches app: FAIL: could not open a RuleStore"); exit(1)
        }
        let profile = store.activeProfileName()
        let coordinator = ProfileCoordinator(store: store)
        let handler = ProfileCommandService(store: store, coordinator: coordinator)
        let client = ProfileClient()
        client.setTransport { data, reply in
            let (payload, message) = handler.handle(requestData: data)
            reply(payload, message)
        }
        client.setHelperReachable(true)

        let script = Script()
        let manager = BlocklistManager(store: store)
        manager.domainListFetcher = { list in await script.answer(list) }
        // What HelperService does: the end-of-round signal goes to every
        // connected app, whose HelperEventReceiver hands it to ProfileClient.
        manager.onDomainRefreshFinished = {
            Task { @MainActor in
                _ = client.takeBlocklistDownloadSignal(AppConstants.blocklistsDownloadedLogMessage)
            }
        }

        expect(!client.takeBlocklistDownloadSignal(AppConstants.profilePolicyChangedLogMessage),
               "another helper message was taken as the end-of-round signal")

        // 1. A new list turned on while its source is down.
        guard let gamma = try? store.addCustomBlocklist(name: "Gamma", url: "https://example.com/gamma.txt",
                                                        profileName: profile) else {
            print("blocklist failure reaches app: FAIL: could not add Gamma"); exit(1)
        }
        let seen: BlocklistInfo? = await withCheckedContinuation { done in
            var token: AnyCancellable?
            token = client.$snapshot
                .compactMap { $0?.blocklists.first(where: { $0.id == gamma.id }) }
                .first(where: { $0.lastRefreshError != nil })
                .sink { list in done.resume(returning: list); token?.cancel() }
            client.refresh()
            script.then("Gamma", .fail)
            Task.detached { await manager.refresh() }
        }
        expect(seen?.lastRefreshError == DomainListFailure.failed.helperText,
               "the app's profile snapshot did not show the failed download: \(String(describing: seen?.lastRefreshError))")
        expect(seen?.entryCount == 0, "a list that never downloaded must show no names")

        // 2. Overlapping rounds: the older round's failure comes last.
        guard let delta = try? store.addCustomBlocklist(name: "Delta", url: "https://example.com/delta.txt",
                                                        profileName: profile) else {
            print("blocklist failure reaches app: FAIL: could not add Delta"); exit(1)
        }
        let slow = Gate()
        script.then("Gamma", .names(["g.example"]))
        script.then("Delta", .holdThenFail(slow))
        let older = Task.detached { await manager.refresh() }
        await slow.waitUntilHeld()
        script.then("Gamma", .names(["g.example"]))
        script.then("Delta", .names(["d.example"]))
        _ = await manager.refresh()
        expect(store.blocklist(id: delta.id)?.lastRefreshError == nil, "the newer round's good download did not clear the failure")
        slow.release()
        let olderResult = await older.value
        expect(olderResult.failedLists == ["Delta"], "the older round must still name its failed list, got \(olderResult.failedLists)")
        expect(store.blocklist(id: delta.id)?.lastRefreshError == nil,
               "an older round's failure covered the newer good download")
        expect(store.blocklist(id: delta.id)?.entryCount == 1, "the newer good download must stay")

        // 2b. Older round's good download lands first, newer round fails after.
        let olderGood = Gate(), newerFail = Gate()
        script.then("Gamma", .names(["g.example"]))
        script.then("Delta", .holdThenNames(olderGood, ["d2.example"]))
        let roundOne = Task.detached { await manager.refresh() }
        await olderGood.waitUntilHeld()
        script.then("Gamma", .names(["g.example"]))
        script.then("Delta", .holdThenFail(newerFail))
        let roundTwo = Task.detached { await manager.refresh() }
        await newerFail.waitUntilHeld()
        olderGood.release()
        _ = await roundOne.value
        expect(store.blocklist(id: delta.id)?.lastRefreshError == nil, "the older round's good download must clear the failure")
        newerFail.release()
        _ = await roundTwo.value
        expect(store.blocklist(id: delta.id)?.lastRefreshError == DomainListFailure.failed.helperText,
               "a newer round's failure after an older round's good download was hidden")

        // 3. A hand edit while a failing round downloads.
        let editing = Gate()
        script.then("Gamma", .names(["g.example"]))
        script.then("Delta", .holdThenFail(editing))
        let failing = Task.detached { await manager.refresh() }
        await editing.waitUntilHeld()
        expect((try? store.addBlocklistEntries(id: delta.id, domains: ["hand.example"])) != nil, "could not add a hand edit")
        editing.release()
        _ = await failing.value
        expect(store.blocklist(id: delta.id)?.lastRefreshError == DomainListFailure.failed.helperText,
               "a hand edit during a failing download hid the failure, got \(String(describing: store.blocklist(id: delta.id)?.lastRefreshError))")

        if failures.isEmpty {
            print("blocklist failure reaches app: PASS")
            exit(0)
        }
        for f in failures { print("blocklist failure reaches app: FAIL: \(f)") }
        exit(1)
    }
}
SWIFT

printf 'blocklist failure reaches app: building from the real helper, shared and app sources\n'
# shellcheck disable=SC2046
xcrun swiftc -parse-as-library \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/ProfileClient.swift" \
  "$ROOT/Sources/GUI/App/DemoMode.swift" \
  "$ROOT/Sources/GUI/App/BlocklistEntriesDemo.swift" \
  "$TMP/verify.swift" \
  -lsqlite3 -o "$TMP/verify" 2>"$TMP/build.log" || { grep -E "error" "$TMP/build.log" | sed -n 1,20p >&2 || true; fail "the harness did not compile"; }
"$TMP/verify"
