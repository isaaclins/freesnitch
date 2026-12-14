#!/usr/bin/env bash
# Regression test for #550: blocklist help must describe profile-scoped selection.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-cli-blocklist-help.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

// CLIHelp also builds alert-related help at compile time; this check only
// exercises blocklist help, so keep those unrelated references lightweight.
enum PendingAlertLimits {
    static let maxLifetime: TimeInterval = 55
    static let minRememberDuration: TimeInterval = 1
    static let maxRememberDuration: TimeInterval = 365 * 86400
    static let temporaryRememberDuration: TimeInterval = 60
}

enum PendingAlertDuration {
    static func describe(_ seconds: TimeInterval) -> String { "\(Int(seconds))s" }
}

@main
struct Check {
    static func main() {
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) {
            if !ok { failures.append(message) }
        }

        let blocklistHelp = CLIHelp.text(for: ["blocklist"])
        let normalizedBlocklistHelp = blocklistHelp.replacingOccurrences(of: "\n", with: " ")
        expect(normalizedBlocklistHelp.contains("active profile's selection"),
               "blocklist help must scope the toggle to the active profile")
        expect(normalizedBlocklistHelp.contains("other profiles keep their own selections"),
               "blocklist help must say other profiles keep their selections")
        expect(CLIHelp.text(for: ["settings", "blocklist"]) == blocklistHelp,
               "settings blocklist help must explain the same profile behavior")

        let rootHelp = CLIHelp.text(for: []).replacingOccurrences(of: "\n", with: " ")
        expect(rootHelp.contains("Toggle in the active profile's selection"),
               "root help must describe the active profile's selection")
        expect(rootHelp.contains("other profiles keep theirs."),
               "root help must say other profiles keep their selections")

        guard failures.isEmpty else {
            failures.forEach { FileHandle.standardError.write(Data("cli blocklist help: FAIL: \($0)\n".utf8)) }
            exit(1)
        }
        print("cli blocklist help: PASS")
    }
}
SWIFT

swiftc -parse-as-library -o "$TMP/run" \
  "$ROOT/Sources/CLI/CLIHelp.swift" "$TMP/check.swift"
"$TMP/run"
