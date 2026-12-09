#!/usr/bin/env bash
# Replays the Rules inspector's Internet Access Policy load against the real
# InternetAccessPolicyLoader with app bundles that ship hostile policy files
# (#250).
#
# Before the fix selecting a rule read the app's whole
# Contents/Resources/InternetAccessPolicy.{plist,json} on the main thread,
# parsed every entry at full length, and kept each app's result in a cache
# that never shrank. The harness checks that:
#   - a normal policy still loads and its connection still matches a host
#   - a policy file over the size limit is refused without being parsed
#   - a FIFO named like a policy file is refused instead of blocking the GUI
#   (no check measures time: hostile cases are proven by what they keep, and
#   a read that blocked would hang the job)
#   - a policy with huge entry lists and huge strings keeps only bounded parts
#   - selecting rules for more apps than the cache holds keeps it at its size,
#     evicting the least recently used app first
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-iap-bounds.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        FileHandle.standardError.write(Data(("policy bounds harness: FAIL: " + message + "\n").utf8))
        exit(1)
    }
    print("policy bounds harness: ok: " + message)
}

let root = URL(fileURLWithPath: CommandLine.arguments[1])

func makeApp(_ name: String) -> (executable: String, resources: URL) {
    let app = root.appendingPathComponent("\(name).app")
    let resources = app.appendingPathComponent("Contents/Resources")
    try! FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
    try! FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/MacOS"),
                                             withIntermediateDirectories: true)
    return (app.appendingPathComponent("Contents/MacOS/\(name)").path, resources)
}

func writeJSON(_ object: Any, to resources: URL) {
    let data = try! JSONSerialization.data(withJSONObject: object)
    try! data.write(to: resources.appendingPathComponent("InternetAccessPolicy.json"))
}

// 1. A real-sized policy still loads.
let normal = makeApp("Normal")
writeJSON([
    "ApplicationDescription": "Syncs your notes.",
    "DeveloperName": "Example",
    "Connections": [["Host": "sync.example.com", "Purpose": "Sync", "Relevance": "Essential"]]
], to: normal.resources)
let policy = InternetAccessPolicyLoader.shared.policy(forProcessPath: normal.executable)
expect(policy?.applicationDescription == "Syncs your notes.", "a normal policy still loads")
expect(policy?.matchingConnections(for: "sync.example.com").first?.purpose == "Sync",
       "its connection still matches the rule's host")

// 2. A file over the size limit is refused before it is parsed.
let huge = makeApp("Huge")
var hugeText = "{\"ApplicationDescription\":\"big\",\"Connections\":["
let entry = "{\"Host\":\"a.example.com\",\"Purpose\":\"x\"},"
while hugeText.utf8.count <= InternetAccessPolicyLoader.maxPolicyFileBytes * 8 { hugeText += entry }
hugeText += "{\"Host\":\"b\",\"Purpose\":\"y\"}]}"
try! Data(hugeText.utf8).write(to: huge.resources.appendingPathComponent("InternetAccessPolicy.json"))
let hugePolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: huge.executable)
expect(hugePolicy == nil, "a policy file over \(InternetAccessPolicyLoader.maxPolicyFileBytes / 1024) KB is refused")

// 3. A FIFO named like the policy file does not block the read.
let fifo = makeApp("Fifo")
expect(mkfifo(fifo.resources.appendingPathComponent("InternetAccessPolicy.plist").path, 0o644) == 0, "made a FIFO policy file")
let fifoPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: fifo.executable)
// A read that blocked on the FIFO would hang here and fail the job by its timeout.
expect(fifoPolicy == nil, "a FIFO policy file is refused without blocking the reader")

// 4. A policy under the byte limit but with many entries and long strings
//    keeps only bounded parts.
let wide = makeApp("Wide")
let longText = String(repeating: "w", count: 20_000)
writeJSON([
    "ApplicationDescription": longText,
    "Connections": (0..<1_000).map { ["Host": "h\($0).example.com", "Purpose": "p"] },
    "Services": (0..<300).map { ["Name": "s\($0)", "Purpose": "p"] }
], to: wide.resources)
let widePolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: wide.executable)
expect(widePolicy != nil, "a wide policy under the byte limit still loads")
expect(widePolicy!.applicationDescription.utf16.count == InternetAccessPolicyLoader.maxFieldLength,
       "a long description is cut to \(InternetAccessPolicyLoader.maxFieldLength) UTF-16 units")
expect(widePolicy!.connections.count == InternetAccessPolicyLoader.maxConnections,
       "connections are capped at \(InternetAccessPolicyLoader.maxConnections)")
expect(widePolicy!.services.count == InternetAccessPolicyLoader.maxServices,
       "services are capped at \(InternetAccessPolicyLoader.maxServices)")
expect(widePolicy!.connections.first?.host == "h0.example.com", "the first entries are the ones kept")

// 5. A binary plist under the byte limit that reuses one object everywhere.
//    The binary format stores a repeated string once, so the file stays small
//    while every field points at it. Each character carries combining marks,
//    so cutting by characters would still keep about 100 KB per field.
func units(_ text: String?) -> Int { text?.utf16.count ?? 0 }
func keptText(_ policy: InternetAccessPolicy) -> Int {
    var fields: [String?] = [policy.applicationDescription, policy.developerName, policy.website]
    for c in policy.connections {
        fields += [c.host, c.purpose, c.denyConsequences, c.networkProtocol, c.port]
    }
    for s in policy.services {
        fields += [s.name, s.purpose, s.identifier]
    }
    return fields.reduce(0) { $0 + units($1) }
}
let marks = String(repeating: "\u{0301}", count: 25)
let heavy = String((0..<2_001).map { _ in "e" + marks }.joined()) as NSString
let shared: NSDictionary = ["Host": heavy, "Purpose": heavy, "DenyConsequences": heavy,
                            "NetworkProtocol": heavy, "Port": heavy, "Relevance": heavy]
let sharedService: NSDictionary = ["Name": heavy, "Purpose": heavy, "Identifier": heavy]
let reused = makeApp("Reused")
let reusedPlist = try! PropertyListSerialization.data(
    fromPropertyList: ["ApplicationDescription": heavy, "DeveloperName": heavy, "Website": heavy,
                       "Connections": Array(repeating: shared, count: 2_000),
                       "Services": Array(repeating: sharedService, count: 2_000)] as NSDictionary,
    format: .binary, options: 0)
expect(reusedPlist.count <= InternetAccessPolicyLoader.maxPolicyFileBytes,
       "the reused-string binary plist is under the byte limit (\(reusedPlist.count / 1024) KB)")
try! reusedPlist.write(to: reused.resources.appendingPathComponent("InternetAccessPolicy.plist"))
let reusedPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: reused.executable)
expect(reusedPolicy != nil, "it still loads")
expect(keptText(reusedPolicy!) <= InternetAccessPolicyLoader.maxPolicyTextLength,
       "it keeps at most \(InternetAccessPolicyLoader.maxPolicyTextLength) UTF-16 units of text (kept \(keptText(reusedPolicy!)))")

// Many broken entries that all point at one large dictionary with no Host.
let broken = makeApp("Broken")
let brokenEntry: NSDictionary = ["Purpose": heavy, "Port": heavy]
let brokenPlist = try! PropertyListSerialization.data(
    fromPropertyList: ["ApplicationDescription": "x",
                       "Connections": Array(repeating: brokenEntry, count: 3_000),
                       "Services": Array(repeating: brokenEntry, count: 3_000)] as NSDictionary,
    format: .binary, options: 0)
expect(brokenPlist.count <= InternetAccessPolicyLoader.maxPolicyFileBytes, "the broken-entries plist is under the byte limit")
try! brokenPlist.write(to: broken.resources.appendingPathComponent("InternetAccessPolicy.plist"))
let brokenPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: broken.executable)
expect(brokenPolicy?.connections.isEmpty == true && brokenPolicy?.services.isEmpty == true,
       "broken entries are skipped")

// An entry with thousands of keys. Apple's writer stores each dictionary
// on its own, but a hand-written binary plist can point every entry at this
// one; the loader skips it from its key count alone.
let wideKeys = makeApp("WideKeys")
let wideEntry = NSMutableDictionary(dictionary: ["Host": "a.example.com", "Purpose": "p", "Name": "n"])
for i in 0..<8_000 { wideEntry["k\(i)"] = "v" }
let wideKeysPlist = try! PropertyListSerialization.data(
    fromPropertyList: ["ApplicationDescription": "x",
                       "Connections": [wideEntry],
                       "Services": [wideEntry.copy()]] as NSDictionary,
    format: .binary, options: 0)
expect(wideKeysPlist.count <= InternetAccessPolicyLoader.maxPolicyFileBytes,
       "the many-keys plist is under the byte limit (\(wideKeysPlist.count / 1024) KB)")
try! wideKeysPlist.write(to: wideKeys.resources.appendingPathComponent("InternetAccessPolicy.plist"))
let wideKeysPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: wideKeys.executable)
expect(wideKeysPolicy?.connections.isEmpty == true && wideKeysPolicy?.services.isEmpty == true,
       "entries with thousands of keys are skipped")

// A host list longer than one field is skipped instead of cut to a partial host.
let longHosts = makeApp("LongHosts")
writeJSON([
    "ApplicationDescription": "x",
    "Connections": [["Host": (0..<400).map { "h\($0).example.com" }.joined(separator: ","), "Purpose": "long"],
                    ["Host": "ok.example.com", "Purpose": "short"]]
], to: longHosts.resources)
let longHostsPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: longHosts.executable)
expect(longHostsPolicy?.connections.map(\.purpose) == ["short"], "a host list longer than one field is skipped, not cut")

// A host list that fits one field but not the text the policy has left is
// skipped too. 31 connections of about 2013 units each, after a 2000-unit
// description, leave about 1100 units; the next host list is 1500. (A host
// cut by the budget would also spend all of it, so its Purpose could not be
// read and the entry was dropped anyway; the explicit check keeps that true
// if the order of the fields ever changes.)
let budgetHosts = makeApp("BudgetHosts")
let filler = (0..<31).map { _ in ["Host": "x.example.com", "Purpose": String(repeating: "p", count: 2_000)] }
let lateList = (0..<100).map { "h\($0).example.com" }.joined(separator: ",")
expect(lateList.utf16.count > 1_200 && lateList.utf16.count <= InternetAccessPolicyLoader.maxFieldLength,
       "the late host list fits one field (\(lateList.utf16.count) units)")
writeJSON([
    "ApplicationDescription": String(repeating: "d", count: 2_000),
    "Connections": filler + [["Host": lateList, "Purpose": "late"]]
], to: budgetHosts.resources)
let budgetHostsPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: budgetHosts.executable)
expect(budgetHostsPolicy?.connections.count == 31, "the filler connections load")
expect(budgetHostsPolicy?.connections.allSatisfy { $0.host == "x.example.com" } == true,
       "a host list that doesn't fit the text left is skipped, not cut")

// Deep nesting under the byte limit is refused by the parser itself, quickly
// and without crashing, in JSON, XML and binary plists.
let deepJSON = makeApp("DeepJSON")
let depth = 15_000
try! Data(("{\"ApplicationDescription\":\"x\",\"Connections\":" + String(repeating: "[", count: depth)
    + String(repeating: "]", count: depth) + "}").utf8)
    .write(to: deepJSON.resources.appendingPathComponent("InternetAccessPolicy.json"))
let deepPlist = makeApp("DeepPlist")
let deepXML = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>ApplicationDescription</key><string>x</string><key>Connections</key>"
    + String(repeating: "<array>", count: depth) + String(repeating: "</array>", count: depth) + "</dict></plist>"
expect(deepXML.utf8.count <= InternetAccessPolicyLoader.maxPolicyFileBytes, "the deep plist is under the byte limit")
try! Data(deepXML.utf8).write(to: deepPlist.resources.appendingPathComponent("InternetAccessPolicy.plist"))
let deepBinary = makeApp("DeepBinary")
var nested: Any = [Any]()
for _ in 0..<depth { nested = [nested] }
let deepBinaryData = try! PropertyListSerialization.data(
    fromPropertyList: ["ApplicationDescription": "x", "Connections": nested] as NSDictionary, format: .binary, options: 0)
expect(deepBinaryData.count <= InternetAccessPolicyLoader.maxPolicyFileBytes, "the deep binary plist is under the byte limit")
try! deepBinaryData.write(to: deepBinary.resources.appendingPathComponent("InternetAccessPolicy.plist"))
let deepBinaryPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: deepBinary.executable)
let deepJSONPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: deepJSON.executable)
let deepPlistPolicy = InternetAccessPolicyLoader.shared.policy(forProcessPath: deepPlist.executable)
expect(deepJSONPolicy == nil && deepPlistPolicy == nil && deepBinaryPolicy == nil, "policies nested \(depth) levels deep are refused")

// 6. The cache stays bounded and evicts the least recently used app.
var reads: [String] = []
let loader = InternetAccessPolicyLoader(reader: { path in
    reads.append(path)
    return InternetAccessPolicy(applicationDescription: path)
})
let limit = InternetAccessPolicyLoader.maxCachedBundles
for i in 0..<limit {
    _ = loader.policy(forProcessPath: "/Applications/App\(i).app/Contents/MacOS/App\(i)")
}
expect(loader.cachedBundleCount == limit, "the cache fills up to \(limit) apps")
_ = loader.policy(forProcessPath: "/Applications/App0.app/Contents/MacOS/App0")
expect(reads.count == limit, "a cached app is not read again")
for i in limit..<(limit * 4) {
    _ = loader.policy(forProcessPath: "/Applications/App\(i).app/Contents/MacOS/App\(i)")
    // App0 is used between new apps, so it stays the most recently used.
    _ = loader.policy(forProcessPath: "/Applications/App0.app/Contents/MacOS/App0")
}
expect(loader.cachedBundleCount == limit, "after \(limit * 4) apps the cache still holds \(limit)")
expect(reads.filter { $0 == "/Applications/App0.app" }.count == 1,
       "the app used most recently was never evicted")
_ = loader.policy(forProcessPath: "/Applications/App1.app/Contents/MacOS/App1")
expect(reads.filter { $0 == "/Applications/App1.app" }.count == 2,
       "the least recently used app was evicted and is read again")

print("policy bounds harness: PASS")
SWIFT

mkdir -p "$TMP/build" "$TMP/apps"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -module-name FreeSnitchPolicyBounds \
  -o "$TMP/build/run" \
  "$ROOT/Sources/Shared/InternetAccessPolicy.swift" "$ROOT/Sources/Shared/BoundedFileRead.swift" "$TMP/main.swift"

"$TMP/build/run" "$TMP/apps"
printf 'internet access policy bounds: PASS\n'
