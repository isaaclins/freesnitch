#!/usr/bin/env bash
# The `--json` envelope (#233): every response carries both `data` and `error`,
# and the one that does not apply is an explicit null, as docs/CLI.md promises.
# Built from the real CLI and shared sources; nothing here talks to a helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cli-envelope.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func object(_ data: Data) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    }

    static func main() {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }
        func isNull(_ value: Any?) -> Bool { value is NSNull }

        let keys: Set<String> = ["schema", "command", "ok", "exitCode", "data", "error"]
        let errorKeys: Set<String> = ["code", "message", "remediation", "exitCode"]
        let unreachable = CLIError(.helperUnreachable,
                                   message: "The helper could not be reached.",
                                   remediation: "Approve FreeFirewall in Login Items.")
        let bareFailure = CLIError(.internalFailure,
                                   message: "Unexpected state.")

        // The backup DoH server (#899): shown, set and removed under `doh`.
        func backup(_ arguments: [String]) -> String {
            guard let command = try? CLIParser.parse(arguments).command else { return "refused" }
            switch command {
            case .doh(let url), .settings(.doh(let url)): return "first \(url)"
            case .dohBackup(let action), .settings(.dohBackup(let action)):
                switch action {
                case .show: return "show"
                case .set(let url): return "set \(url)"
                case .remove: return "remove"
                }
            default: return "other"
            }
        }
        for prefix in [["doh"], ["settings", "doh"]] {
            for (arguments, wanted) in [(["https://a.example/q"], "first https://a.example/q"), (["backup"], "show"),
                                        (["backup", "https://b.example/q"], "set https://b.example/q"), (["backup", "off"], "remove"),
                                        (["backup", "https://b.example/q", "extra"], "refused"), ([], "refused")] {
                let got = backup(prefix + arguments)
                expect(got == wanted, "`\((prefix + arguments).joined(separator: " "))` must be \(wanted), got \(got)")
            }
        }

        // A success: `error` is present and null.
        let success = object(try! CLIJSON.encode(
            CLIEnvelope<AnyEncodable>.success(command: "status", data: AnyEncodable(["filter": "on"]))))
        expect(Set(success.keys) == keys, "a success must carry exactly the documented keys, got \(success.keys.sorted())")
        expect(isNull(success["error"]), "a success must carry `error: null`")
        expect((success["data"] as? [String: String])?["filter"] == "on", "a success must keep its data")
        expect(success["ok"] as? Bool == true && success["exitCode"] as? Int == 0, "a success must be ok with exit code 0")

        // An empty payload is still an object, not null.
        let empty = object(try! CLIJSON.encode(CLIEnvelope<EmptyPayload>.success(command: "rules add", data: EmptyPayload())))
        expect(empty["data"] is [String: Any], "an empty payload must encode as {}")
        expect(isNull(empty["error"]), "an empty success must carry `error: null`")

        // An ordinary failure (parse or helper failure path): `data` is present and null.
        let failure = object(try! CLIJSON.encode(CLIEnvelope<EmptyPayload>.failure(command: "rules list", error: unreachable)))
        expect(Set(failure.keys) == keys, "a failure must carry exactly the documented keys, got \(failure.keys.sorted())")
        expect(isNull(failure["data"]), "a failure must carry `data: null`")
        let error = failure["error"] as? [String: Any] ?? [:]
        expect(Set(error.keys) == errorKeys, "a failure must carry exactly the documented error keys, got \(error.keys.sorted())")
        expect(error["code"] as? String == "helper_unreachable", "a failure must name its error code")
        expect(error["message"] as? String == unreachable.message, "a failure must keep its message")
        expect(error["remediation"] as? String == unreachable.remediation, "a failure must keep its remediation")
        expect(error["exitCode"] as? Int == 66 && failure["exitCode"] as? Int == 66, "a failure must carry exit code 66")
        expect(failure["ok"] as? Bool == false, "a failure must not be ok")

        // A failure without remediation still carries `remediation: null`.
        let noRemediation = object(try! CLIJSON.encode(CLIEnvelope<EmptyPayload>.failure(command: "status", error: bareFailure)))
        let noRemediationError = noRemediation["error"] as? [String: Any] ?? [:]
        expect(Set(noRemediationError.keys) == errorKeys, "a failure without remediation must carry exactly the documented error keys, got \(noRemediationError.keys.sorted())")
        expect(isNull(noRemediationError["remediation"]), "a failure without remediation must carry `remediation: null`")

        // A report that failed (doctor, partial mutation) keeps both.
        let report = object(try! CLIJSON.encode(
            CLIEnvelope<AnyEncodable>.failure(command: "doctor", error: unreachable, data: AnyEncodable(["checks": 3]))))
        expect((report["data"] as? [String: Int])?["checks"] == 3, "a failing report must keep its data")
        expect(report["error"] is [String: Any], "a failing report must carry its error")

        // A payload that cannot be encoded still yields a whole envelope.
        let broken = object(CLIOutput.encodingFailure(command: "status"))
        expect(Set(broken.keys) == keys, "an encoding failure must still carry exactly the documented keys, got \(broken.keys.sorted())")
        expect(isNull(broken["data"]) && broken["command"] as? String == "status", "an encoding failure must keep the command and carry `data: null`")
        let encodingError = broken["error"] as? [String: Any] ?? [:]
        expect(Set(encodingError.keys) == errorKeys, "an encoding failure must carry exactly the documented error keys, got \(encodingError.keys.sorted())")
        expect(encodingError["code"] as? String == "internal_failure", "an encoding failure must report internal_failure")
        expect(isNull(encodingError["remediation"]), "an encoding failure without remediation must carry `remediation: null`")
        expect(broken["exitCode"] as? Int == 73 && broken["ok"] as? Bool == false, "an encoding failure must carry exit code 73")

        // The JSONSerialization fallback path must carry the same four error keys and explicit null.
        let fallback = object(CLIOutput.encodingFailureFallback(command: "status", error: bareFailure))
        expect(Set(fallback.keys) == keys, "an encoding failure fallback must carry exactly the documented keys, got \(fallback.keys.sorted())")
        expect(isNull(fallback["data"]) && fallback["command"] as? String == "status", "an encoding failure fallback must keep the command and carry `data: null`")
        let fallbackError = fallback["error"] as? [String: Any] ?? [:]
        expect(Set(fallbackError.keys) == errorKeys, "an encoding failure fallback must carry exactly the documented error keys, got \(fallbackError.keys.sorted())")
        expect(fallbackError["code"] as? String == "internal_failure", "an encoding failure fallback must report internal_failure")
        expect(isNull(fallbackError["remediation"]), "an encoding failure fallback must carry `remediation: null`")
        expect(fallback["exitCode"] as? Int == 73 && fallback["ok"] as? Bool == false, "an encoding failure fallback must carry exit code 73")

        let fallbackWithRemediation = object(CLIOutput.encodingFailureFallback(command: "rules list", error: unreachable))
        let fallbackRemError = fallbackWithRemediation["error"] as? [String: Any] ?? [:]
        expect(Set(fallbackRemError.keys) == errorKeys, "an encoding failure fallback with remediation must carry exactly the documented error keys, got \(fallbackRemError.keys.sorted())")
        expect(fallbackRemError["remediation"] as? String == unreachable.remediation, "an encoding failure fallback must preserve non-nil remediation")

        guard failures.isEmpty else {
            failures.forEach { FileHandle.standardError.write(Data("cli envelope: FAIL: \($0)\n".utf8)) }
            exit(1)
        }
        print("cli envelope: PASS")
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library -o "$TMP/run" \
  $(ls "$ROOT"/Sources/CLI/*.swift | grep -v '/CLIEntry.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$TMP/check.swift"
"$TMP/run"
