#!/usr/bin/env bash
# Store and profile refusals read as plain text in the app (#633).
#
# The GUI shows these messages with Text(String), which does not render
# Markdown, so names wrapped in backticks showed the backticks literally on
# the Profiles page and in the menu bar. Names are quoted instead, in English
# and in every translation, and the CLI prints the same text.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-store-error-text.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static func main() {
        let id = UUID()
        let errors: [(String, Error)] = [
            ("profileNotFound", RuleStore.StoreError.profileNotFound("Cafe")),
            ("profileAlreadyExists", RuleStore.StoreError.profileAlreadyExists("Cafe")),
            ("blocklistNotFound", RuleStore.StoreError.blocklistNotFound(id)),
            ("blocklistAlreadyExists", RuleStore.StoreError.blocklistAlreadyExists("Ads")),
            ("activeProfileChanged", RuleStore.StoreError.activeProfileChanged(expected: "Cafe", now: "Home")),
            ("reservedName", ProfileValidationError.reservedName("Cafe")),
            ("duplicateName", ProfileValidationError.duplicateName("Cafe")),
            ("missingProfile", ProfileValidationError.missingProfile("Cafe")),
            ("missingBlocklist", ProfileValidationError.missingBlocklist(id)),
            ("unsupportedFormat", RuleExportError.unsupportedFormat("other")),
        ]
        var failures: [String] = []
        for (name, error) in errors {
            let text = error.localizedDescription
            if text.contains("`") { failures.append("\(name) shows backticks: \(text)") }
        }
        let notFound = RuleStore.StoreError.profileNotFound("Cafe").localizedDescription
        if notFound != "Profile “Cafe” was not found." {
            failures.append("profileNotFound reads \(notFound.debugDescription)")
        }
        let renameDefault = RuleStore.StoreError.cannotRenameDefaultProfile.localizedDescription
        if renameDefault != "The default profile cannot be renamed." {
            failures.append("cannotRenameDefaultProfile reads \(renameDefault.debugDescription)")
        }
        let changed = RuleStore.StoreError.activeProfileChanged(expected: "Cafe", now: "Home").localizedDescription
        if !changed.contains("from “Cafe” to “Home”") || !changed.contains("list for “Home”") {
            failures.append("activeProfileChanged lost a name: \(changed)")
        }
        if failures.isEmpty {
            print("PASS: \(errors.count) store and profile refusals read as plain text")
        } else {
            failures.forEach { print("FAIL: \($0)") }
            exit(1)
        }
    }
}
SWIFT

xcrun swiftc -O -sdk "$(xcrun --show-sdk-path)" -target arm64-apple-macos13.0 -parse-as-library \
  -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/verify.swift" -lsqlite3
"$TMP/run"

# The translations of these messages must not bring the backticks back.
python3 - "$ROOT/Resources/Localizable.xcstrings" <<'PY'
import json, sys
strings = json.load(open(sys.argv[1]))["strings"]
keys = [k for k in strings if k.startswith((
    "Profile “%@”", "Blocklist “%@”", "The active profile changed from “%@”",
    "The profile name “%@”", "A profile named “%@”", "The profile “%@”",
    "The blocklist “%@”", "Unsupported rule export format “%@”"))]
assert len(keys) == 10, f"expected 10 quoted refusals in the catalog, found {len(keys)}"
bad = [(k, lang) for k in keys for lang, loc in strings[k].get("localizations", {}).items()
       if "`" in loc.get("stringUnit", {}).get("value", "")]
if bad:
    for k, lang in bad: print(f"FAIL: {lang} translation of {k!r} shows backticks")
    sys.exit(1)
print(f"PASS: {len(keys)} catalog entries carry no backticks in any language")
rename = strings.get("The default profile cannot be renamed.", {}).get("localizations", {}).get("ru", {}).get("stringUnit", {})
if rename.get("state") != "translated" or not rename.get("value"):
    print("FAIL: the refusal to rename the default profile has no Russian translation")
    sys.exit(1)
print("PASS: the refusal to rename the default profile is translated")
PY
