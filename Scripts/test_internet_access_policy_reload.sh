#!/usr/bin/env bash
# Replays #281 against the real InternetAccessPolicyLoader.
#
# Before the fix the loader cached every answer per app for as long as
# FreeFirewall ran, a broken or missing policy file included, so an app whose
# InternetAccessPolicy.json was corrected kept showing no policy details in the
# rule inspector until FreeFirewall restarted. The harness checks that:
#   - a broken policy file shows no details (unchanged)
#   - correcting it in place shows the details on the next selection
#   - an unreadable policy file that is made readable is picked up
#   - replacing a valid policy, adding a plist next to it, removing it and
#     adding one later are all picked up without a restart
#   - an unchanged file keeps answering the same details
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-iap-reload.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        FileHandle.standardError.write(Data(("policy reload harness: FAIL: " + message + "\n").utf8))
        exit(1)
    }
    print("policy reload harness: ok: " + message)
}

let root = URL(fileURLWithPath: CommandLine.arguments[1])
let app = root.appendingPathComponent("Disposable.app")
let resources = app.appendingPathComponent("Contents/Resources")
let macOS = app.appendingPathComponent("Contents/MacOS")
try! FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
try! FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
let executable = macOS.appendingPathComponent("Disposable").path
let json = resources.appendingPathComponent("InternetAccessPolicy.json")
let plist = resources.appendingPathComponent("InternetAccessPolicy.plist")
let loader = InternetAccessPolicyLoader.shared

func policyJSON(_ description: String) -> Data {
    Data("{\"ApplicationDescription\": \"\(description)\", \"DeveloperName\": \"Example\"}".utf8)
}

// 1. A broken JSON policy and no plist: no details.
try! Data("{\"ApplicationDescription\": ".utf8).write(to: json)
expect(loader.policy(forProcessPath: executable) == nil, "a broken policy file shows no details")
expect(loader.policy(forProcessPath: executable) == nil, "it still shows none while it stays broken")

// 2. Correct it in place (same inode, the way an editor saves).
let handle = try! FileHandle(forWritingTo: json)
try! handle.truncate(atOffset: 0)
try! handle.write(contentsOf: policyJSON("Fixed in place"))
try! handle.close()
expect(loader.policy(forProcessPath: executable)?.applicationDescription == "Fixed in place",
       "a policy corrected in place shows its details without a restart (#281)")

// 3. An unchanged file keeps its details.
let before = loader.policy(forProcessPath: executable)
expect(before?.applicationDescription == "Fixed in place", "an unchanged file keeps its details")

// 4. Replace it atomically with a new description of the same length.
try! policyJSON("Replaced again").write(to: json, options: .atomic)
expect(loader.policy(forProcessPath: executable)?.applicationDescription == "Replaced again",
       "a replaced policy file shows the new details")

// 5. A valid plist added next to it wins, as on a first read.
let plistData = try! PropertyListSerialization.data(
    fromPropertyList: ["ApplicationDescription": "From the plist"], format: .xml, options: 0)
try! plistData.write(to: plist)
expect(loader.policy(forProcessPath: executable)?.applicationDescription == "From the plist",
       "an added plist policy is picked up")

// 6. Removing both files hides the details again.
try! FileManager.default.removeItem(at: plist)
try! FileManager.default.removeItem(at: json)
expect(loader.policy(forProcessPath: executable) == nil, "removed policy files hide the details")

// 7. An app that had no policy at all gets one later.
try! policyJSON("Added later").write(to: json)
expect(loader.policy(forProcessPath: executable)?.applicationDescription == "Added later",
       "a policy file added later shows its details")

// 8. An unreadable file made readable (only its permissions change).
try! FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: json.path)
if (try? Data(contentsOf: json)) == nil {
    expect(loader.policy(forProcessPath: executable) == nil, "an unreadable policy file shows no details")
    try! FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: json.path)
    expect(loader.policy(forProcessPath: executable)?.applicationDescription == "Added later",
           "an unreadable policy file made readable shows its details")
} else {
    try! FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: json.path)
    print("policy reload harness: skip: running as root, chmod 000 does not hide the file")
}
SWIFT

swiftc -swift-version 5 -O -o "$TMP/harness" \
  "$ROOT/Sources/Shared/InternetAccessPolicy.swift" "$ROOT/Sources/Shared/BoundedFileRead.swift" "$TMP/main.swift"
mkdir -p "$TMP/apps"
"$TMP/harness" "$TMP/apps"
echo "policy reload harness: all checks passed"
