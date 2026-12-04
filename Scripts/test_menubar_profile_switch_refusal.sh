#!/usr/bin/env bash
# Replays #286: the helper refuses a profile switch asked for from the menu
# bar, and the menu bar must be told why.
#
# Compiled from the shipping ProfileClient and the real helper-side command
# handler, coordinator and RuleStore, wired together the way the XPC transport
# wires them. A profile is picked after it was deleted elsewhere (the CLI, or
# another window), and an undo is asked for after its target was deleted. Each
# refusal must reach the caller's completion with the helper's reason, must not
# land only in ProfileClient.errorMessage (which only the Profiles page shows),
# and the active profile must not change.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-switch-refusal.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() { printf 'menu bar switch refusal: FAIL: %s\n' "$*" >&2; exit 1; }

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation
import Combine

@MainActor
func activate(_ client: ProfileClient, _ name: String) async -> (Bool, String?) {
    await withCheckedContinuation { done in
        client.activate(profileName: name) { ok, message in done.resume(returning: (ok, message)) }
    }
}

@MainActor
func undo(_ client: ProfileClient) async -> (Bool, String?) {
    await withCheckedContinuation { done in
        client.undoSwitch { ok, message in done.resume(returning: (ok, message)) }
    }
}

@main
struct Verify {
    @MainActor
    static func main() async {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }

        let path = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("freesnitch-switch-refusal-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(atPath: path) }
        guard let store = try? RuleStore(path: path),
              (try? store.createProfile(name: "Work", mode: .alert, icon: "briefcase")) != nil,
              (try? store.createProfile(name: "Cafe", mode: .alert, icon: "cup.and.saucer")) != nil else {
            print("menu bar switch refusal: FAIL: could not set up the store"); exit(1)
        }
        let coordinator = ProfileCoordinator(store: store)
        let handler = ProfileCommandService(store: store, coordinator: coordinator)
        let client = ProfileClient()
        client.setTransport { data, reply in
            let (payload, message) = handler.handle(requestData: data)
            reply(payload, message)
        }
        client.setHelperReachable(true)

        // The menu lists Cafe, then Cafe is deleted before it is picked.
        let before = store.activeProfileName()
        do { _ = try store.deleteProfile(name: "Cafe") } catch {
            print("menu bar switch refusal: FAIL: could not delete Cafe: \(error)"); exit(1)
        }
        let (ok, message) = await activate(client, "Cafe")
        expect(!ok, "a switch to a profile that is gone was reported as done")
        expect(message?.contains("Cafe") == true, "the refusal did not carry the helper's reason: \(message ?? "nil")")
        // The GUI shows this with Text(String), which does not render Markdown:
        // backticks around the name would appear literally (#633).
        expect(message == "Profile \"Cafe\" was not found.",
               "the refusal is not plain text with the quoted name: \(message ?? "nil")")
        expect(client.errorMessage == nil,
               "the refusal also landed in errorMessage, which only the Profiles page shows")
        expect(store.activeProfileName() == before, "a refused switch changed the active profile")

        // A switch the helper accepts still reports success.
        let (ok2, message2) = await activate(client, "Work")
        expect(ok2 && message2 == nil, "an accepted switch was reported as refused: \(message2 ?? "nil")")
        expect(store.activeProfileName() == "Work", "an accepted switch did not change the active profile")

        // Undo from the menu bar's notice, after its target was deleted.
        expect(before != "Work", "the store started on Work, so the undo replay proves nothing")
        do {
            do { _ = try store.createProfile(name: "Spare", mode: .alert, icon: "star") } catch {
                print("menu bar switch refusal: FAIL: could not create Spare: \(error)"); exit(1)
            }
            let (ok3, _) = await activate(client, "Spare")
            expect(ok3, "could not switch to Spare")
            let (ok4, _) = await activate(client, "Work")
            expect(ok4, "could not switch back to Work")
            do { _ = try store.deleteProfile(name: "Spare") } catch {
                print("menu bar switch refusal: FAIL: could not delete Spare: \(error)"); exit(1)
            }
            let (ok5, message5) = await undo(client)
            expect(!ok5, "an undo to a profile that is gone was reported as done")
            expect(message5?.contains("Spare") == true, "the undo refusal did not carry the helper's reason: \(message5 ?? "nil")")
            expect(client.errorMessage == nil,
                   "the undo refusal also landed in errorMessage, which only the Profiles page shows")
            expect(store.activeProfileName() == "Work", "a refused undo changed the active profile")
        }

        // Callers without a completion (the Profiles page) still see the refusal there.
        let published: String? = await withCheckedContinuation { done in
            var token: AnyCancellable?
            token = client.$errorMessage.dropFirst().first().sink { value in
                done.resume(returning: value)
                token?.cancel()
            }
            client.activate(profileName: "Nowhere")
        }
        expect(published?.contains("Nowhere") == true,
               "the refusal published to errorMessage was not the helper's reason: \(published ?? "nil")")
        expect(client.errorMessage?.contains("Nowhere") == true,
               "a refusal without a completion no longer reaches the Profiles page")

        // Every store and validation refusal that names something is plain text.
        let named: [String?] = [
            RuleStore.StoreError.profileNotFound("Cafe").errorDescription,
            RuleStore.StoreError.profileAlreadyExists("Cafe").errorDescription,
            RuleStore.StoreError.blocklistNotFound(UUID()).errorDescription,
            RuleStore.StoreError.blocklistAlreadyExists("Ads").errorDescription,
            ProfileValidationError.reservedName("always").errorDescription,
            ProfileValidationError.duplicateName("Cafe").errorDescription,
            ProfileValidationError.missingProfile("Cafe").errorDescription,
            ProfileValidationError.missingBlocklist(UUID()).errorDescription
        ]
        for text in named {
            expect(text?.contains("`") == false, "a refusal still wraps a name in backticks: \(text ?? "nil")")
            expect(text?.contains("\"") == true, "a refusal does not quote the name: \(text ?? "nil")")
        }

        if failures.isEmpty {
            print("menu bar switch refusal: PASS")
        } else {
            for f in failures { print("menu bar switch refusal: FAIL: \(f)") }
            exit(1)
        }
    }
}
SWIFT

swiftc -parse-as-library \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/ProfileClient.swift" \
  "$ROOT/Sources/GUI/App/DemoMode.swift" \
  "$ROOT/Sources/GUI/App/BlocklistEntriesDemo.swift" \
  "$TMP/verify.swift" \
  -lsqlite3 -o "$TMP/verify" 2>"$TMP/build.log" || { cat "$TMP/build.log" >&2; fail "the harness did not compile"; }
"$TMP/verify"
