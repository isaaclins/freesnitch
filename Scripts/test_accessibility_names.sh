#!/usr/bin/env bash
# Guards the VoiceOver names fixed in #394, at the source.
#
# What VoiceOver reads can only be seen in a running app with Accessibility
# access (Scripts/accessibility_tree.swift prints it), which CI does not have.
# The barriers #394 found each came from one SwiftUI pattern, so this checks
# that none of them comes back:
#
# 1. An .accessibilityLabel on a pane container without
#    .accessibilityElement(children: .contain) above it hands the pane's name
#    to every control inside: the Rules page read its add, import and export
#    buttons as "Rules".
# 2. A Toggle("", ...) (label hidden for the layout) with no
#    .accessibilityLabel is read as an unnamed checkbox.
# 3. A TextField titled with an example address is named by that address.
# 4. A Menu whose label is a bare Image is read by the symbol's name.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

python3 - "$ROOT/Sources/GUI" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
problems = []
for path in sorted(root.rglob("*.swift")):
    lines = path.read_text(encoding="utf-8").splitlines()
    rel = path.relative_to(root.parent.parent)
    for i, line in enumerate(lines):
        # A comment starts at a "//" after whitespace or at the line's start,
        # so "https://" inside a string literal is kept.
        code = re.split(r'(?:^|\s)//', line, maxsplit=1)[0]
        if ".accessibilityLabel(RulesPane." in code:
            if ".accessibilityElement(children: .contain)" not in lines[i - 1]:
                problems.append(f"{rel}:{i+1}: pane label without .accessibilityElement(children: .contain) right above it")
        if re.search(r'\bToggle\(""\s*,', code):
            window = "\n".join(lines[i:i + 12])
            if ".accessibilityLabel(" not in window:
                problems.append(f"{rel}:{i+1}: Toggle(\"\") without an .accessibilityLabel")
        if re.search(r'\bTextField\("https?://', code):
            problems.append(f"{rel}:{i+1}: TextField titled with an example address; use a label and prompt:")
        if re.search(r'\}\s*label:\s*\{', code) and i + 1 < len(lines) and re.match(r'\s*Image\(systemName:', lines[i + 1]):
            window = "\n".join(lines[i + 1:i + 14])
            if ".accessibilityLabel(" not in window:
                problems.append(f"{rel}:{i+1}: menu or button label is a bare symbol with no spoken name")

if problems:
    print("accessibility names: FAIL")
    for p in problems:
        print("  " + p)
    sys.exit(1)
print("accessibility names: PASS")
PY
