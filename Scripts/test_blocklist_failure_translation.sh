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

guard failures.isEmpty else {
    failures.forEach { print("FAIL \($0)") }
    exit(1)
}
print("blocklist failure translation: \(passed) assertions PASS")
SWIFT

xcrun swiftc -o "$APP/Contents/MacOS/Probe" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift"
# The probe must really be reading the Russian table, or the checks prove nothing.
"$APP/Contents/MacOS/Probe" -AppleLanguages '(ru)'
