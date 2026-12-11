#!/usr/bin/env bash
# Replays #396: `brew uninstall --cask freefirewall` starts the app with
# `open -n -W ... --args --remove-network-extension --removal-report <file>`.
# `open -W` drops the app's exit status and standard error, so the reason
# macOS gave for a failed removal must reach the cask through that file: one
# short line, written only into the regular file the cask created. Nothing here
# talks to macOS's extension manager.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-removal-report.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func main() {
        let dir = CommandLine.arguments[1]
        var failures: [String] = []
        func expect(_ ok: Bool, _ message: String) { if !ok { failures.append(message) } }
        func read(_ path: String) -> String { (try? String(contentsOfFile: path, encoding: .utf8)) ?? "<unreadable>" }

        // The arguments exactly as the cask passes them through `open --args`.
        let report = dir + "/report"
        FileManager.default.createFile(atPath: report, contents: Data())
        let args = ["/Applications/FreeFirewall.app/Contents/MacOS/FreeFirewall", "--remove-network-extension", "--removal-report", report]
        expect(RemovalReport.path(in: args) == report, "the report path is not read from the cask's arguments")
        expect(RemovalReport.path(in: ["app", "--remove-network-extension"]) == nil, "a path is found where the cask passed none")
        expect(RemovalReport.path(in: ["app", "--removal-report"]) == nil, "a missing path after the flag is not rejected")
        expect(RemovalReport.path(in: ["app", "--removal-report", "report"]) == nil, "a relative path is accepted")

        // A real reason from macOS, as SystemExtensionManager reports it.
        let reason = "The operation couldn\u{2019}t be completed. (OSSystemExtensionErrorDomain error 4.)"
        expect(RemovalReport.write(reason, to: report), "writing into the cask's file failed")
        expect(read(report) == reason + "\n", "the report holds \(read(report).debugDescription), not the reason")

        // A second, shorter answer replaces the first instead of mixing with it.
        expect(RemovalReport.write("short", to: report), "rewriting the report failed")
        expect(read(report) == "short\n", "an earlier reason is left behind: \(read(report).debugDescription)")

        // Several lines and control characters become one line.
        let messy = "  first line\nsecond\tline\r\n\u{1B}[31mred\u{1B}[0m  "
        let line = RemovalReport.line(for: messy)
        expect(!line.contains("\n") && !line.contains("\r") && !line.contains("\u{1B}"), "the line keeps line breaks or control characters: \(line.debugDescription)")
        expect(line == "first line second line [31mred [0m", "the line is \(line.debugDescription)")

        // A very long reason is cut to one short line.
        let long = RemovalReport.line(for: String(repeating: "x", count: 5000))
        expect(long.count == RemovalReport.maximumLength && long.hasSuffix("…"), "a long reason is \(long.count) characters")

        // Nothing is created, and nothing is written through a link or into a non-file.
        let missing = dir + "/missing"
        expect(!RemovalReport.write(reason, to: missing), "a missing file is reported as written")
        expect(!FileManager.default.fileExists(atPath: missing), "the app created a file the cask did not make")

        let target = dir + "/target"
        FileManager.default.createFile(atPath: target, contents: Data("keep\n".utf8))
        let link = dir + "/link"
        try! FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        expect(!RemovalReport.write(reason, to: link), "a symbolic link is written through")
        expect(read(target) == "keep\n", "the link's target was changed: \(read(target).debugDescription)")

        let fifo = dir + "/fifo"
        mkfifo(fifo, 0o600)
        expect(!RemovalReport.write(reason, to: fifo), "a FIFO is reported as written")
        expect(!RemovalReport.write(reason, to: dir), "a directory is reported as written")

        if failures.isEmpty {
            print("removal report: PASS")
        } else {
            failures.forEach { print("removal report: FAIL: \($0)") }
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -parse-as-library -o "$TMP/run" "$ROOT/Sources/GUI/App/RemovalReport.swift" "$TMP/check.swift"
mkdir "$TMP/files"
# A FIFO without a reader must not hang the write.
perl -e 'alarm 20; exec @ARGV' "$TMP/run" "$TMP/files"
