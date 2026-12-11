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
    "Most of what FreeFirewall does can also be done from Terminal",
    "Type `freefirewall` in any Terminal window.", "Install Command adds `"))}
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
# Messages that get an already quoted profile name (Profile.quoted) must not
# quote it again in a translation, or Russian reads ««Cafe»».
quoted_arg_keys = [
    "Changing the mode here changes it for the %@ profile, which is active.",
    "Could not switch to %@. %@",
    "FreeFirewall could not switch to %@ on this network: %@. It keeps trying, and %@ stays active until it works.",
    "FreeFirewall could not switch to this network's profile: %@. It keeps trying, and %@ stays active until it works.",
    "Applies only while %@ is the active profile, which it is now.",
    "Applies only while %@ is the active profile. %@ is active, so this rule stays dormant for now.",
    "Adds this rule to %@.",
    "%@ is the active profile, so this rule applies now.",
    "Dormant until %@ is the active profile.",
    "Switch to %@ automatically on this network.",
    "Importing 1 rule replaces the rules in %@.",
    "The file has no rules for %@, so that rule stays as it is.",
    "There is no profile named %@ on this Mac. Its rules are imported but apply nowhere until you create a profile with that name.",
    "%lld rules active, %lld %@ rules paused",
    "Use %@ here",
    "Use in %@",
    "Stop Using in %@",
    "Nothing in %@",
]
def values(node):
    """Every translated text in an entry, plural and device variations included (#786)."""
    if isinstance(node, dict):
        for key, child in node.items():
            if key == "value" and isinstance(child, str):
                yield child
            else:
                yield from values(child)
    elif isinstance(node, list):
        for child in node:
            yield from values(child)
for key in quoted_arg_keys:
    assert key in strings, f"missing catalog entry {key!r}"
    for lang, loc in strings[key].get("localizations", {}).items():
        for value in values(loc):
            assert "«%" not in value and "“%" not in value, f"{lang} quotes an already quoted name twice: {value!r}"
# A name reads the same way in English and in Russian: when the Russian text
# puts a name argument in «», the English key quotes it too (#786). The few
# entries below quote something that is not a name in Russian only, where the
# grammar needs it (the name of a save operation).
russian_only_quotes = {
    "Persisted boot policy %@ failed while the filter is off: %@ Turning the filter on saves the current rules again.",
    "Persisted boot policy %@ failed: %@ Live filtering remains unchanged. FreeFirewall removes the saved policy, so after a restart the filter allows everything until this app sends the current rules.",
    "Persisted boot policy %@ failed: %@ Live filtering remains unchanged. If the filter restarts before a save succeeds, it normally skips saved rules older than the ones it last enforced and allows everything until this app sends the current ones.",
}
import re
placeholder = re.compile(r"%(?:\d+\$)?@")
for key, entry in strings.items():
    if key in russian_only_quotes:
        continue
    ru = entry.get("localizations", {}).get("ru")
    if not ru:
        continue
    # Which arguments English quotes, by position (1-based).
    quoted_in_english = {n for n, m in enumerate(placeholder.finditer(key), 1) if key[m.start() - 1:m.start()] == "“"}
    for value in values(ru):
        # Which arguments Russian puts in «», by explicit position or by order.
        n = 0
        for m in re.finditer(r"(«?)%(?:(\d+)\$)?@", value):
            n += 1
            arg = int(m.group(2)) if m.group(2) else n
            assert not m.group(1) or arg in quoted_in_english, \
                f"Russian quotes argument {arg} that English shows bare: {key!r} -> {value!r}"
assert "ru" in strings["Could not switch to %@. %@"].get("localizations", {}), "the menu bar switch failure has no Russian translation"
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

# 5. The Rules window's empty state quotes the section name, a profile or group
#    name included, the same way in every language (#796).
grep -qF 'String(localized: "Nothing in \(Profile.quoted(categoryTitle))")' "$ROOT/Sources/GUI/Views/RulesManager.swift" \
  || { echo "FAIL: the Rules window's empty state shows the section name unquoted"; exit 1; }
echo "PASS: the Rules window's empty state quotes the section name"
