#!/usr/bin/env bash
# Replays #258 (and #607, the helper dropping on the first ID): `freefirewall rules disable A B` where the helper changes A and
# then stops answering before B. The command must still say that A changed,
# list B (and anything after it) as failed with a reason, and exit nonzero.
# Built from the real CLI and shared sources with a scripted helper in place
# of the real one; nothing here talks to a helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cli-partial.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func main() async {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }
        let a = UUID(), b = UUID(), c = UUID()
        let gone = CLIError(.helperUnreachable, message: "The helper connection was interrupted.",
                            remediation: "Run `freefirewall doctor`.")
        let ready: (state: String, message: String?, generation: UInt64?) = ("not-checked", "not sent", nil)

        // A changes, then the helper disconnects on B (the issue's steps), with C still to go.
        var asked: [UUID] = []
        do {
            let outcome = try await RuleMutationBatch.run([a, b, c]) { id in
                asked.append(id)
                if id == a { return nil }
                throw gone
            }
            expect(asked == [a, b], "the batch must stop asking once the helper is gone, asked \(asked)")
            expect(outcome.succeeded == [a], "A changed and must be reported as succeeded")
            expect(outcome.failed.map(\.id) == [b, c], "B and C must be listed as failed")
            expect(outcome.failed.first?.message.hasPrefix("Result unknown:") == true, "B's result is unknown, the reason must say so")
            expect(outcome.failed.first?.message.contains(gone.message) == true, "B's reason must carry the helper error")
            expect(outcome.failed.last?.message.hasPrefix("Not attempted:") == true, "C was never tried, the reason must say so")

            let result = RuleMutationBatch.result(operation: "disable", pastTense: "Disabled", ids: [a, b, c],
                                                  outcome: outcome, sync: ready)
            expect(result.exitCode == .helperUnreachable, "the exit status must be nonzero and name the cause, got \(result.exitCode)")
            expect(result.error?.code == "rule_mutation_interrupted", "the error code must say the batch was interrupted")
            expect(result.human.contains("Disabled 1 of 3 rules."), "the terminal text must say A changed: \(result.human)")
            expect(result.human.contains(b.uuidString) && result.human.contains(c.uuidString), "the terminal text must list B and C")

            // The JSON a script reads: ok false, nonzero exit, and data still holding the IDs.
            let envelope = CLIEnvelope<AnyEncodable>.failure(command: "rules disable", error: result.error!, data: result.data)
            let json = try JSONSerialization.jsonObject(with: CLIJSON.encode(envelope)) as! [String: Any]
            let data = json["data"] as? [String: Any]
            expect(json["ok"] as? Bool == false, "JSON ok must be false")
            expect(json["exitCode"] as? Int == 66, "JSON exitCode must be 66")
            expect((data?["succeeded"] as? [String]) == [a.uuidString], "JSON data.succeeded must hold A")
            expect(((data?["failed"] as? [[String: Any]]) ?? []).compactMap { $0["id"] as? String } == [b.uuidString, c.uuidString],
                   "JSON data.failed must hold B and C")
        } catch {
            failures.append("a disconnect after a success must not be thrown, got \(error)")
        }

        // A helper of another build after a success: same handling, its own exit code.
        do {
            let mismatch = CLIError(.helperVersionMismatch, message: "Helper is another build.")
            let outcome = try await RuleMutationBatch.run([a, b]) { id in
                if id == a { return nil }
                throw mismatch
            }
            let result = RuleMutationBatch.result(operation: "remove", pastTense: "Removed", ids: [a, b], outcome: outcome, sync: ready)
            expect(outcome.succeeded == [a] && result.exitCode == .helperVersionMismatch, "a version mismatch after a success must keep A and exit 67")
        } catch {
            failures.append("a version mismatch after a success must not be thrown, got \(error)")
        }

        // #607: the helper drops on the very first ID. Nothing is confirmed, so
        // the helper's error is thrown with its status, but it names A as
        // possibly changed with the `rules show` hint, and says B was not tried.
        do {
            asked = []
            _ = try await RuleMutationBatch.run([a, b]) { id in asked.append(id); throw gone }
            failures.append("a disconnect before anything changed must be thrown")
        } catch let error as CLIError {
            expect(asked == [a], "the batch must stop after the first disconnect, asked \(asked)")
            expect(error.exitCode == .helperUnreachable, "the thrown error must keep the helper's exit status")
            expect(error.code == "helper_unreachable", "the thrown error must keep the helper's code, got \(error.code)")
            expect(error.message.hasPrefix(gone.message), "the message must still carry the helper error: \(error.message)")
            expect(error.message.contains("Result unknown for rule \(a.uuidString)"), "the message must name A as possibly changed: \(error.message)")
            expect(error.message.contains("1 rule after it was not attempted"), "the message must say B was not tried: \(error.message)")
            expect(error.remediation?.contains("freefirewall rules show \(a.uuidString)") == true, "the remediation must give the rules show hint for A")
            expect(error.remediation?.contains("freefirewall doctor") == true, "the helper's own remediation must be kept")
            let envelope = CLIEnvelope<AnyEncodable>.failure(command: "rules rm", error: error, data: nil)
            let json = ((try? CLIJSON.encode(envelope)).flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]) ?? [:]
            let payload = json["error"] as? [String: Any]
            expect(json["exitCode"] as? Int == 66 && payload?["code"] as? String == "helper_unreachable",
                   "JSON must keep exit 66 and code helper_unreachable")
            expect((payload?["remediation"] as? String)?.contains("rules show \(a.uuidString)") == true, "JSON remediation must hold the hint")
        } catch {
            failures.append("unexpected error \(error)")
        }

        // Same on a single ID, and for a helper of another build: its own exit code and reported version stay.
        do {
            let mismatch = CLIError(.helperVersionMismatch, message: "Helper is another build.", observedHelperVersion: "1.0.0")
            _ = try await RuleMutationBatch.run([a]) { _ in throw mismatch }
            failures.append("a version mismatch before anything changed must be thrown")
        } catch let error as CLIError {
            expect(error.exitCode == .helperVersionMismatch && error.observedHelperVersion == "1.0.0",
                   "a first-ID mismatch must keep exit 67 and the observed helper version")
            expect(error.message.contains("Result unknown for rule \(a.uuidString)") && !error.message.contains("not attempted"),
                   "a single in-flight ID must be named without a not-attempted note: \(error.message)")
            expect(error.remediation?.hasPrefix("Run `freefirewall rules show \(a.uuidString)`") == true, "the hint must lead the remediation")
        } catch {
            failures.append("unexpected error \(error)")
        }

        // #751: `rules rm <missing> B C` where the helper refuses the first ID
        // on its own and then drops on B. Nothing changed, so the helper's
        // error is thrown with its status, but A's own failure must be in it.
        do {
            asked = []
            _ = try await RuleMutationBatch.run([a, b, c]) { id in
                asked.append(id)
                if id == a { return "rule not found" }
                throw gone
            }
            failures.append("a disconnect after only refusals must be thrown")
        } catch let error as CLIError {
            expect(asked == [a, b], "the batch must stop at the disconnect, asked \(asked)")
            expect(error.exitCode == .helperUnreachable && error.code == "helper_unreachable",
                   "the thrown error must keep the helper's exit status and code, got \(error.exitCode) \(error.code)")
            expect(error.message.hasPrefix(gone.message), "the message must still lead with the helper error: \(error.message)")
            expect(error.message.contains("Result unknown for rule \(b.uuidString)"), "the message must name B as in flight: \(error.message)")
            expect(error.message.contains("1 rule after it was not attempted"), "the message must say C was not tried: \(error.message)")
            expect(error.message.contains("Earlier failures: \(a.uuidString): rule not found"),
                   "the message must list A's own earlier failure: \(error.message)")
            let envelope = CLIEnvelope<AnyEncodable>.failure(command: "rules rm", error: error, data: nil)
            let json = ((try? CLIJSON.encode(envelope)).flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]) ?? [:]
            let payload = json["error"] as? [String: Any]
            expect(json["exitCode"] as? Int == 66, "JSON must keep the helper's exit 66")
            expect((payload?["message"] as? String)?.contains("\(a.uuidString): rule not found") == true,
                   "JSON error.message must hold A's earlier failure")
        } catch {
            failures.append("unexpected error \(error)")
        }

        // A refusal for one ID is not a disconnect: the rest are still tried.
        do {
            asked = []
            let outcome = try await RuleMutationBatch.run([a, b, c]) { id in
                asked.append(id)
                if id == b { throw CLIError(.operationFailed, message: "refused") }
                return id == c ? "rule not found" : nil
            }
            expect(asked == [a, b, c], "a per-rule refusal must not stop the batch")
            expect(outcome.succeeded == [a] && outcome.failed.map(\.id) == [b, c], "per-rule refusals must be listed")
            let result = RuleMutationBatch.result(operation: "enable", pastTense: "Enabled", ids: [a, b, c], outcome: outcome,
                                                  sync: ("ready", nil, 4))
            expect(result.exitCode == .operationFailed && result.error?.code == "rule_mutation_partial_failure",
                   "per-rule refusals keep the partial failure exit 72")
        } catch {
            failures.append("per-rule refusals must not throw, got \(error)")
        }

        // Every ID changed but the snapshot read failed: still nonzero, IDs kept.
        let all = RuleMutationOutcome(succeeded: [a, b], failed: [], interruption: nil)
        let snapshotFailed = RuleMutationBatch.result(operation: "remove", pastTense: "Removed", ids: [a, b], outcome: all,
                                                      sync: ("not-checked", "snapshot unreadable", nil), syncError: gone)
        // #257: the error says the changes were saved; the snapshot failure rides apart.
        expect(snapshotFailed.exitCode == .operationFailed && snapshotFailed.error?.code == "snapshot_after_commit_failed",
               "a failed snapshot read after the changes must exit nonzero as a saved change")
        expect(snapshotFailed.human.contains("Removed 2 of 2 rules."), "a failed snapshot read must still report the changes")

        let clean = RuleMutationBatch.result(operation: "remove", pastTense: "Removed", ids: [a, b], outcome: all, sync: ("ready", nil, 7))
        expect(clean.exitCode == .success && clean.error == nil, "a clean batch must exit 0")

        // The extension sync step, as CLIRunner runs it after the batch.
        var reads = 0
        func read() async throws -> Int { reads += 1; return 1 }
        func deliver(_: Int) async -> (state: String, message: String?, generation: UInt64?) { ("ready", nil, 9) }
        let interrupted = RuleMutationOutcome(succeeded: [a], failed: [RuleMutationFailure(id: b, message: "x")], interruption: gone)
        let skipped = await RuleMutationBatch.sync(after: interrupted, readSnapshot: read, deliver: deliver)
        expect(reads == 0 && skipped.sync.state == "not-checked" && skipped.error == nil,
               "after an interruption the snapshot must not be read again")
        let none = await RuleMutationBatch.sync(after: RuleMutationOutcome(), readSnapshot: read, deliver: deliver)
        expect(reads == 0 && none.sync.state == "not-needed", "nothing changed: no snapshot is needed")
        let delivered = await RuleMutationBatch.sync(after: all, readSnapshot: read, deliver: deliver)
        expect(reads == 1 && delivered.sync.state == "ready" && delivered.sync.generation == 9 && delivered.error == nil,
               "after a clean batch the snapshot must be read and delivered")
        let unreadable = await RuleMutationBatch.sync(after: all, readSnapshot: { () async throws -> Int in throw gone }, deliver: deliver)
        expect(unreadable.error?.exitCode == .helperUnreachable && unreadable.sync.state == "not-checked",
               "a failed snapshot read must be returned, not thrown")
        let afterUnreadable = RuleMutationBatch.result(operation: "remove", pastTense: "Removed", ids: [a, b], outcome: all,
                                                       sync: unreadable.sync, syncError: unreadable.error)
        expect(afterUnreadable.error?.code == "snapshot_after_commit_failed" && afterUnreadable.human.contains("Removed 2 of 2 rules."),
               "a failed snapshot read must exit nonzero and still report the changes")

        guard failures.isEmpty else {
            failures.forEach { FileHandle.standardError.write(Data("cli partial mutation: FAIL: \($0)\n".utf8)) }
            exit(1)
        }
        print("cli partial mutation: PASS")
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library -o "$TMP/run" \
  $(ls "$ROOT"/Sources/CLI/*.swift | grep -v '/CLIEntry.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$TMP/check.swift"
"$TMP/run"
