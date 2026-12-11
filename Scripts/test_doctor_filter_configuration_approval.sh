#!/usr/bin/env bash
# Replays #600: when doctor could not tell whether the network extension is
# approved, the filter_configuration problem must not open with "The network
# extension is approved". Only an approval check that came back approved may
# say so. Built from the real CLI and shared sources; nothing here talks to
# macOS or a helper.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-doctor-filter.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func main() {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }
        let runner: CLIRunner
        do { runner = CLIRunner(invocation: try CLIParser.parse(["doctor"])) } catch { fatalError("doctor must parse: \(error)") }
        func filterFinding(approval: String, configuration: String, enabled: String) -> DoctorFinding? {
            let inspection = ExtensionInspection(
                report: ExtensionReport(identifier: AppConstants.bundleIdNetExt, approval: approval, running: "unknown",
                                        filterConfiguration: configuration, filterEnabled: enabled,
                                        snapshot: SnapshotReport(state: "unknown", mode: nil, ruleCount: nil, updatedAt: nil, generation: nil, message: nil),
                                        message: nil),
                approvalState: approval, approvalDetail: "",
                filterConfigurationState: configuration, filterEnabledState: enabled,
                snapshotState: "unknown", runningState: "unknown")
            var findings: [DoctorFinding] = []
            runner.appendExtensionFindings(findings: &findings, inspection: inspection)
            return findings.first { $0.id == "filter_configuration" }
        }

        let cases: [(configuration: String, enabled: String, text: String)] = [
            ("installed", "no", "installed and disabled"),
            ("missing", "unknown", "no content filter configuration is installed"),
        ]
        for c in cases {
            for approval in ["unknown", "not-approved", "approved"] {
                guard let finding = filterFinding(approval: approval, configuration: c.configuration, enabled: c.enabled) else {
                    failures.append("no filter_configuration finding for \(c.configuration) / \(approval)"); continue
                }
                let claims = finding.message.lowercased().contains("is approved")
                expect(claims == (approval == "approved"),
                       "\(c.configuration) with approval \(approval): \"\(finding.message)\"")
                expect(finding.message.lowercased().contains(c.text), "\(c.configuration) with approval \(approval) lost its description: \"\(finding.message)\"")
                expect(finding.state == "problem" && finding.exitCode == CLIExitCode.filterConfigurationMissing.rawValue,
                       "\(c.configuration) with approval \(approval) changed state or exit code")
                expect(finding.message.first?.isUppercase == true && finding.message.hasSuffix("."),
                       "\(c.configuration) with approval \(approval) is not a sentence: \"\(finding.message)\"")
            }
        }

        if failures.isEmpty {
            print("doctor filter configuration approval: PASS")
        } else {
            failures.forEach { print("doctor filter configuration approval: FAIL: \($0)") }
            exit(1)
        }
    }
}
SWIFT

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library -o "$TMP/run" \
  $(ls "$ROOT"/Sources/CLI/*.swift | grep -v '/CLIEntry.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$TMP/check.swift"
"$TMP/run"
