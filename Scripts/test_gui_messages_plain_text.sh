#!/usr/bin/env bash
# Messages the app shows as plain text carry no literal backticks (#758).
#
# The GUI shows helper and store messages with Text(String), which does not
# render Markdown, so a command wrapped in backticks showed up as
# Run `sudo launchctl kickstart -k …`, then retry. Commands and names are
# quoted instead, in English and in every translation. Text that the app
# renders as Markdown (a Text("literal") key, or Text(LocalizedStringKey(...))
# on the Command Line page) keeps its backticks, which show as monospace.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-gui-messages.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# 1. No String(localized:) in the app, and no message the helper sends back to
#    the app, wraps anything in backticks.
python3 - "$ROOT" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
bad = []
for path in sorted((root / "Sources").rglob("*.swift")):
    if path.parts[-2] == "CLI":
        continue  # Terminal output, where backticks read fine
    if path.name == "CommandLineSettings.swift":
        continue  # shown with Text(LocalizedStringKey(...)), which renders Markdown
    for number, line in enumerate(path.read_text().splitlines(), 1):
        code = line.split("//", 1)[0] if line.lstrip().startswith("//") else line
        if line.lstrip().startswith("//") or "`" not in code:
            continue
        in_gui = path.parts[-3] == "GUI"  # every string literal the app itself builds
        if (in_gui and re.search(r'"[^"\n]*`', code)) or re.search(r'String\(localized:\s*"[^"]*`', code) or re.search(r'reply\(false, "[^"]*`', code) \
                or re.search(r'return "[^"]*`', code) or re.search(r'notes = "[^"]*`', code) \
                or re.search(r'invalid remote IP `', code):
            bad.append(f"{path.relative_to(root)}:{number}: {line.strip()}")
if bad:
    for b in bad: print("FAIL: backticks in a plain-text message:", b)
    sys.exit(1)
print("PASS: no plain-text message in the app wraps text in backticks")
PY

# 2. The catalog follows: no key or translation that reaches Text(String) has
#    backticks. The only exception is a Text("...") literal, which renders
#    Markdown.
python3 - "$ROOT/Resources/Localizable.xcstrings" <<'PY'
import json, sys
strings = json.load(open(sys.argv[1]))["strings"]
markdown_keys = {k for k in strings if k.startswith((
    "Most of what FreeSnitch does can also be done from Terminal",
    "Type `freesnitch` in any Terminal window.", "Install Command adds `"))}
assert len(markdown_keys) == 4, f"expected 4 Markdown keys, found {len(markdown_keys)}"
bad = []
for key, entry in strings.items():
    if key in markdown_keys:
        continue
    if "`" in key:
        bad.append(f"key {key!r}")
    for lang, loc in entry.get("localizations", {}).items():
        if "`" in loc.get("stringUnit", {}).get("value", ""):
            bad.append(f"{lang} translation of {key!r}")
if bad:
    for b in bad: print("FAIL: backticks in", b)
    sys.exit(1)
assert "Run “%@”, then retry." in strings, "the retry hint lost its quoted key"
assert strings["Run “%@”, then retry."]["localizations"]["ru"]["stringUnit"]["value"] == "Выполните «%@», затем повторите попытку."
assert strings["“%@”"]["localizations"]["ru"]["stringUnit"]["value"] == "«%@»", "a quoted profile name lost its Russian quotes"
print(f"PASS: {len(strings) - len(markdown_keys)} catalog entries carry no backticks in any language")
PY

# 3. Profile names read the same way everywhere: quoted.
cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static func main() {
        var failures: [String] = []
        let gone = ProfileProblem.profileNotFound("Cafe").message
        if gone != "the profile “Cafe” no longer exists" { failures.append("profileNotFound reads \(gone.debugDescription)") }
        if Profile.quoted("Cafe") != "“Cafe”" { failures.append("Profile.quoted reads \(Profile.quoted("Cafe").debugDescription)") }
        let duplicate = ProfileValidationError.duplicateName("Cafe").localizedDescription
        if duplicate != "A profile named “Cafe” already exists." { failures.append("duplicateName reads \(duplicate.debugDescription)") }
        if failures.isEmpty {
            print("PASS: profile names are quoted in profile problems")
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

# 4. The demo profile client says the same thing as the real refusal.
grep -q 'String(localized: "A profile named “\\(trimmed)” already exists.")' "$ROOT/Sources/GUI/ViewModels/ProfileClient.swift" \
  || { echo "FAIL: the demo duplicate-name message differs from the real one"; exit 1; }
echo "PASS: the demo duplicate-name message matches the real one"
