#!/usr/bin/env bash
# Blocklist failure reasons in the app's language (#505).
#
# The helper records why a feed or list failed in English: the command-line
# tool prints it, saved feed settings carry it, and apps and helpers of other
# versions read it. The app has to turn each known reason into its own
# translated sentence instead of pasting the English into a Russian one
# ("Не загружен, поэтому ничего не блокирует: combined IP blocklist range
# limit reached by earlier feeds; this feed was not loaded").
#
# This builds the shared sources into a small app bundle that carries the
# compiled String Catalog, runs it in Russian and checks:
#   1. The English the helper writes is unchanged, byte for byte, for every
#      known reason (older apps, the CLI and saved settings depend on it).
#   2. Every known reason reads back as itself and comes out in Russian with
#      no English left in it; the issue's own example is one of them.
#   3. A reason nobody here wrote is shown exactly as it came.
#   4. A domain list refresh that failed reads in Russian too, list names
#      untouched, while the CLI's English message stays as it was.
#   5. Over a real NSXPC connection, a current helper's encoded outcome reaches
#      the app intact, while an older helper that lacks the new call never
#      answers it. So the app may only ask a helper whose status says it has
#      the call: the helper sets that flag, an older status decodes without
#      it, and HelperClient gates the call on it (checked in its source).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-failure-text.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

xcrun xcstringstool compile --output-directory "$WORK/compiled" "$ROOT/Resources/Localizable.xcstrings" >/dev/null
APP="$WORK/Probe.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp -R "$WORK/compiled/"*.lproj "$APP/Contents/Resources/"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.isaaclins.freesnitch.failure-text-probe</string>
<key>CFBundleExecutable</key><string>Probe</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>ru</string></array>
</dict></plist>
PLIST

cat > "$WORK/main.swift" <<'SWIFT'
import Foundation

var failures: [String] = []
var passed = 0
func expect(_ ok: Bool, _ what: String) {
    if ok { passed += 1 } else { failures.append(what) }
}
let latin = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
/// English words left in a Russian sentence, ignoring the few Latin tokens
/// that are names, not words (HTTP, UTF-8, https://, MB).
func englishWords(in text: String) -> [String] {
    let allowed: Set<String> = ["HTTP", "UTF", "https", "MB", "KB", "GB"]
    return text.components(separatedBy: CharacterSet.letters.inverted.union(.decimalDigits))
        .filter { !$0.isEmpty && $0.unicodeScalars.allSatisfy { latin.contains($0) } && !allowed.contains($0) }
}

// 1 + 2: every reason the helper can record.
let known: [(IPFeedFailure, String)] = [
    (.http(status: 404), "HTTP 404"),
    (.http(status: 503), "HTTP 503"),
    (.tooLarge(byteLimit: IPBlocklistLimits.maxFeedBytes), "feed is larger than the \(IPBlocklistLimits.maxFeedBytes) byte limit"),
    (.notUTF8, "feed body is not UTF-8"),
    (.notHTTPS, "feed URL is not an https URL"),
    (.rangeLimitReachedBefore, "combined IP blocklist range limit reached by earlier feeds; this feed was not loaded"),
    (.rangeLimitReachedPartway, "combined IP blocklist range limit reached; feed tail was not loaded"),
    (.notRead, "feed was not read"),
]
for (failure, english) in known {
    expect(failure.helperText == english, "the helper's text for \(failure) changed: \(failure.helperText.debugDescription)")
    expect(IPFeedFailure(helperText: english) == failure, "\(english.debugDescription) did not read back as \(failure)")
    let russian = failure.localizedReason
    expect(russian != english && englishWords(in: russian).isEmpty,
           "\(english.debugDescription) is not translated: \(russian.debugDescription)")
    print("  \(english)\n    -> \(russian)")
}
expect(IPFeedFailure.http(status: 404).localizedReason.contains("404"), "the HTTP status must stay in the sentence")
let issueExample = String(localized: "Not loaded, so it blocks nothing: \(IPFeedFailure(helperText: "combined IP blocklist range limit reached by earlier feeds; this feed was not loaded").localizedReason)")
expect(englishWords(in: issueExample).isEmpty, "the issue's example still mixes in English: \(issueExample)")
print("  issue example: \(issueExample)")

// 1 + 2 for a domain list's last failed download, shown on its row (#513).
let knownLists: [(DomainListFailure, String)] = [
    (.http(status: 503), "HTTP 503"),
    (.tooLarge(byteLimit: 128 * 1024 * 1024), "list is larger than the \(128 * 1024 * 1024) byte limit"),
    (.tooManyNames(limit: 3_000_000), "list has more than 3000000 names"),
    (.notUTF8, "list is not UTF-8 text"),
    (.invalidURL, "list address is not a valid URL"),
    (.notSaved, "download could not be saved"),
    (.failed, "download failed"),
]
for (failure, english) in knownLists {
    expect(failure.helperText == english, "the helper's text for \(failure) changed: \(failure.helperText.debugDescription)")
    expect(DomainListFailure(helperText: english) == failure, "\(english.debugDescription) did not read back as \(failure)")
    let russian = failure.localizedReason
    expect(russian != english && englishWords(in: russian).isEmpty,
           "\(english.debugDescription) is not translated: \(russian.debugDescription)")
    print("  \(english)\n    -> \(russian)")
}
let listRow = String(localized: "Couldn't download, so the list keeps its last saved names (\(513)): \(DomainListFailure(helperText: "HTTP 503").localizedReason)")
expect(englishWords(in: listRow).isEmpty && listRow.contains("503"), "a list's failure line still mixes in English: \(listRow)")
print("  list row: \(listRow)")
for raw in ["The request timed out.", "HTTP 50x", "list has more than many names"] {
    let failure = DomainListFailure(helperText: raw)
    expect(failure == .other(raw) && failure.localizedReason == raw, "\(raw.debugDescription) must be shown as it came, got \(failure)")
}

// 3: anything else is kept whole, including texts that only look close.
for raw in ["The Internet connection appears to be offline.", "HTTP", "HTTP 40x", "HTTP 404 Not Found",
            "feed is larger than the  byte limit", "feed is larger than the 12 MB byte limit", "simulated network unreachable"] {
    let failure = IPFeedFailure(helperText: raw)
    expect(failure == .other(raw) && failure.localizedReason == raw, "\(raw.debugDescription) must be shown as it came, got \(failure)")
}

// 4: domain list refreshes.
let outcome = BlocklistRefreshOutcome(failedLists: ["StevenBlack", "OISD Big"], unsavedLists: ["My list"])
expect(outcome.failureMessage == "Could not download OISD Big, StevenBlack. Downloaded My list but could not save it. Their last saved entries are still blocked.",
       "the English refresh message changed: \(outcome.failureMessage ?? "nil")")
let refreshRU = outcome.localizedFailureMessage ?? ""
for name in ["StevenBlack", "OISD Big", "My list"] {
    expect(refreshRU.contains(name), "the Russian refresh message lost \(name): \(refreshRU)")
}
let withoutNames = ["StevenBlack", "OISD Big", "My list"].reduce(refreshRU) { $0.replacingOccurrences(of: $1, with: "") }
expect(englishWords(in: withoutNames).isEmpty, "the refresh message still mixes in English: \(refreshRU)")
let feedsOnly = BlocklistRefreshOutcome(failedLists: [], feedsNotSaved: true).localizedFailureMessage ?? ""
expect(!feedsOnly.isEmpty && englishWords(in: feedsOnly).isEmpty, "the feed settings message is not translated: \(feedsOnly)")
expect(BlocklistRefreshOutcome(failedLists: []).localizedFailureMessage == nil, "a complete refresh has no message")
let wire = try! FreeSnitchWireCodec.encode(outcome)
expect((try? FreeSnitchWireCodec.decode(BlocklistRefreshOutcome.self, from: wire)) == outcome, "the outcome must survive the trip to the app")
print("  refresh: \(refreshRU)")

// Address feeds that failed in the same refresh (#497) read in Russian too,
// split by whether they still block their last download.
let feedsDown = BlocklistRefreshOutcome(failedLists: [], failedFeeds: [
    FailedAddressFeed(name: "Spamhaus DROP", keptLastDownload: true),
    FailedAddressFeed(name: "FireHOL Level 1", keptLastDownload: false),
    FailedAddressFeed(name: "Emerging Threats", keptLastDownload: false),
])
expect(!feedsDown.isComplete, "a refresh with failed feeds is not complete")
expect(feedsDown.failureMessage == "Could not download the address feed Spamhaus DROP. It still blocks the addresses from its last download. Could not download the address feeds Emerging Threats, FireHOL Level 1. They block nothing until they download.",
       "the English feed sentences changed: \(feedsDown.failureMessage ?? "nil")")
let feedsRU = feedsDown.localizedFailureMessage ?? ""
let feedNames = ["Spamhaus DROP", "FireHOL Level 1", "Emerging Threats"]
for name in feedNames { expect(feedsRU.contains(name), "the Russian feed sentences lost \(name): \(feedsRU)") }
expect(englishWords(in: feedNames.reduce(feedsRU) { $0.replacingOccurrences(of: $1, with: "") }).isEmpty,
       "the feed sentences still mix in English: \(feedsRU)")
print("  feeds: \(feedsRU)")

// The flag the app asks by: an older helper's status has no such key.
let olderStatus = try! FreeSnitchWireCodec.encode(HelperStatus(version: "1.5.0", running: true, pfctlActive: false, dnsProxyActive: false, dnsProxyPort: 0, activeRules: 0, blockedToday: 0))
expect(!(String(data: olderStatus, encoding: .utf8) ?? "").contains("answersRefreshOutcome"), "an older status must not carry the flag")
expect((try? FreeSnitchWireCodec.decode(HelperStatus.self, from: olderStatus))?.answersRefreshOutcome == nil, "an older status must read as not answering")
let newerStatus = try! FreeSnitchWireCodec.encode(HelperStatus(version: "1.5.0", running: true, pfctlActive: false, dnsProxyActive: false, dnsProxyPort: 0, activeRules: 0, blockedToday: 0, answersRefreshOutcome: true))
expect((try? FreeSnitchWireCodec.decode(HelperStatus.self, from: newerStatus))?.answersRefreshOutcome == true, "a current status must say it answers")

guard failures.isEmpty else {
    failures.forEach { print("FAIL \($0)") }
    exit(1)
}
print("blocklist failure translation: \(passed) assertions PASS")
SWIFT

xcrun swiftc -o "$APP/Contents/MacOS/Probe" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift"
# The probe must really be reading the Russian table, or the checks prove nothing.
"$APP/Contents/MacOS/Probe" -AppleLanguages '(ru)'

# 5: the transport, with an anonymous listener standing in for the helper. The
# protocol carries the two refresh selectors exactly as HelperProtocol does.
mkdir -p "$WORK/xpcsrc"
cat > "$WORK/xpcsrc/main.swift" <<'SWIFT'
import Foundation

@objc protocol RefreshProtocol {
    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void)
    @objc optional func refreshBlocklistsOutcome(reply: @escaping (Data, String?) -> Void)
}
/// The interface of a helper from before #505, which never declared the new call.
@objc protocol OlderRefreshProtocol {
    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void)
}
/// A helper from before #505: it only has the English reply.
final class OlderHelper: NSObject, OlderRefreshProtocol {
    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void) {
        reply(false, BlocklistRefreshOutcome(failedLists: ["StevenBlack"]).failureMessage)
    }
}
final class CurrentHelper: NSObject, RefreshProtocol {
    func refreshBlocklists(reply: @escaping (Bool, String?) -> Void) { reply(true, nil) }
    func refreshBlocklistsOutcome(reply: @escaping (Data, String?) -> Void) {
        reply(try! FreeSnitchWireCodec.encode(BlocklistRefreshOutcome(failedLists: ["StevenBlack"], unsavedLists: ["My list"])), nil)
    }
}
final class Delegate: NSObject, NSXPCListenerDelegate {
    let exported: NSObject
    let interface: Protocol
    init(_ exported: NSObject, _ interface: Protocol) { self.exported = exported; self.interface = interface }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: interface)
        c.exportedObject = exported
        c.resume()
        return true
    }
}
func connect(_ helper: NSObject, _ interface: Protocol) -> (RefreshProtocol, Delegate, NSXPCListener, NSXPCConnection) {
    let listener = NSXPCListener.anonymous()
    let delegate = Delegate(helper, interface)
    listener.delegate = delegate
    listener.resume()
    let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
    connection.remoteObjectInterface = NSXPCInterface(with: RefreshProtocol.self)
    connection.resume()
    let proxy = connection.remoteObjectProxyWithErrorHandler { _ in } as! RefreshProtocol
    return (proxy, delegate, listener, connection)
}
var failures: [String] = []

let current = connect(CurrentHelper(), RefreshProtocol.self)
let gotOutcome = DispatchSemaphore(value: 0)
var decoded: BlocklistRefreshOutcome?
current.0.refreshBlocklistsOutcome? { data, _ in
    decoded = try? FreeSnitchWireCodec.decode(BlocklistRefreshOutcome.self, from: data)
    gotOutcome.signal()
}
if gotOutcome.wait(timeout: .now() + 5) == .timedOut { failures.append("a current helper did not answer refreshBlocklistsOutcome") }
if decoded != BlocklistRefreshOutcome(failedLists: ["StevenBlack"], unsavedLists: ["My list"]) {
    failures.append("the outcome did not survive the connection: \(String(describing: decoded))")
}

let older = connect(OlderHelper(), OlderRefreshProtocol.self)
// Why the app must not just try the new call: the proxy claims it, and the
// older helper never answers.
if older.0.refreshBlocklistsOutcome == nil { failures.append("expected the proxy to claim the optional method") }
let silent = DispatchSemaphore(value: 0)
older.0.refreshBlocklistsOutcome? { _, _ in silent.signal() }
if silent.wait(timeout: .now() + 2) == .success { failures.append("an older helper unexpectedly answered the new call") }
let legacy = DispatchSemaphore(value: 0)
var legacyMessage: String?
older.0.refreshBlocklists { _, message in legacyMessage = message; legacy.signal() }
if legacy.wait(timeout: .now() + 5) == .timedOut || legacyMessage?.contains("StevenBlack") != true {
    failures.append("the older helper's English reply did not arrive: \(legacyMessage ?? "nil")")
}

guard failures.isEmpty else { failures.forEach { print("FAIL \($0)") }; exit(1) }
print("blocklist failure translation: refresh outcome over XPC PASS (current helper answers, older helper stays silent, its English reply still works)")
SWIFT
xcrun swiftc -o "$WORK/xpc" "$ROOT"/Sources/Shared/*.swift "$WORK/xpcsrc/main.swift"
"$WORK/xpc"

# The helper says it has the call, and an older helper's status, which lacks
# the field, reads as not having it.
grep -q 'answersRefreshOutcome: true' "$ROOT/Sources/Helper/HelperService.swift" \
  || { echo "FAIL the helper's status no longer says it answers refreshBlocklistsOutcome"; exit 1; }
# And HelperClient only asks a helper whose status says so.
CLIENT="$ROOT/Sources/GUI/App/HelperClient.swift"
grep -q 'if Self.helperAnswersRefreshOutcome(current: connection, confirmed: refreshOutcomeConnection), let outcome = proxy.refreshBlocklistsOutcome {' "$CLIENT" \
  || { echo "FAIL HelperClient asks for the refresh outcome without checking that the helper has it"; exit 1; }
[ "$(grep -c '\.refreshBlocklistsOutcome' "$CLIENT")" -eq 1 ] \
  || { echo "FAIL HelperClient calls refreshBlocklistsOutcome somewhere the version gate does not cover"; exit 1; }
grep -q 'return current === confirmed' <<<"$(awk '/static func helperAnswersRefreshOutcome/,/^    }/' "$CLIENT")" \
  || { echo "FAIL the refresh outcome gate no longer requires this connection's helper to have said it has the call"; exit 1; }
# The confirmation belongs to one connection: set only from a status reply on
# the connection still in use, and dropped when that connection goes away.
grep -q 'self.refreshOutcomeConnection = status?.answersRefreshOutcome == true ? asked : nil' "$CLIENT" \
  && grep -q 'self.refreshOutcomeConnection = nil' <<<"$(awk '/let markDisconnected/,/^        }/' "$CLIENT")" \
  || { echo "FAIL the refresh outcome confirmation is not tied to the current connection"; exit 1; }
echo "blocklist failure translation: HelperClient asks only a helper that says it has the new call PASS"
