#!/usr/bin/env python3
"""Check that every Scripts/test_*.sh harness lists the app files it needs.

The harnesses compile the shipping sources with swiftc and name the files from
Sources/GUI (and single files from the other targets) by hand. When one of
those files starts using a type that lives in another app file, every harness
that compiles it stops building. The harnesses don't run on pushes to a pull
request from this repo, so before this check the break showed up on whichever
pull request was merged next, not on the one that caused it (#728, after #705
made InsightsDemoData.swift read DemoMode.isOn).

This check needs nothing but Python, so it runs on every push. For each harness
it collects the source files the script names (single files, and whole folders
named as `Sources/<Target>/*.swift`). For each named file it finds the
top-level types, functions and globals the file uses that are declared in
another file of the same target, or in Sources/Shared (every app target
compiles Shared too), and fails when the harness names none of the files that
declare it and does not declare that name itself (a harness may stub a type in
its own Swift code).

Only files that reach a swiftc command count as compiled: the command itself
and the shell variables and arrays it uses. A file a harness only greps is not
checked. Files a harness passes to a shell function that runs swiftc with
"$@" are not seen either; name them in the swiftc command itself or in a
variable it uses. The check works on names, not on a real compile: it finds uses of
top-level types, functions and globals (comments and string text ignored),
which is how a file normally starts depending on another. If a name it reports
is not really needed (two targets happen to use the same word), the harness
says so with a line `# harness-sources: not-needed <Name>`.

Usage: check_harness_sources.py [--root DIR] [harness.sh ...]
With no harness given, every Scripts/test_*.sh is checked.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DECL = re.compile(
    r"^(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|private|fileprivate|internal|final|open|nonisolated|indirect|"
    r"package|static|convenience|lazy|weak|unowned|mutating)\s+)*"
    r"(?:class|struct|enum|protocol|actor|typealias|func|let|var)\s+"
    r"`?([A-Za-z_][A-Za-z0-9_]*)`?"
)
# The same declarations anywhere in a harness, indented or not: a harness's
# Swift code sits in heredocs and stubs may be nested.
ANY_DECL = re.compile(
    r"\b(?:class|struct|enum|protocol|actor|typealias|func|let|var)\s+"
    r"`?([A-Za-z_][A-Za-z0-9_]*)`?"
)
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
SOURCE_FILE = re.compile(r"Sources/([A-Za-z0-9_]+)/([A-Za-z0-9_/]+\.swift)")
# A whole target: `Sources/<Target>/*.swift`, or the folder itself as handed to
# `find` (`find "$ROOT/Sources/Shared" -name '*.swift'`).
SOURCE_DIR = re.compile(r"Sources/([A-Za-z0-9_]+)(?:/\*\.swift|/?(?=[\"'\s)]|$))")
NOT_NEEDED = re.compile(r"#\s*harness-sources:\s*not-needed\s+([A-Za-z_][A-Za-z0-9_]*)")


def swift_code(text: str) -> str:
    """Return Swift source with comments and string literal contents blanked.

    Line breaks are kept so declarations stay at the start of their lines.
    Interpolations inside strings are kept as code, since they can use types.
    """
    out: list[str] = []
    i, n = 0, len(text)
    depth = 0  # nested /* */ depth
    # Stack of open strings: each entry is (delimiter, interpolation paren depth)
    # for a string we are inside of; an entry with depth > 0 means we are in code
    # inside its \( ).
    strings: list[list] = []
    while i < n:
        c = text[i]
        if depth:
            if text.startswith("/*", i):
                depth += 1
                out.append("  ")
                i += 2
            elif text.startswith("*/", i):
                depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue
        in_string = bool(strings) and strings[-1][1] == 0
        if in_string:
            delim = strings[-1][0]
            if c == "\\" and i + 1 < n:
                if text[i + 1] == "(":
                    strings[-1][1] = 1
                    out.append("  ")
                    i += 2
                    continue
                out.append("  ")
                i += 2
                continue
            if text.startswith(delim, i):
                strings.pop()
                out.append(" " * len(delim))
                i += len(delim)
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
            continue
        # Code (top level or inside an interpolation).
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
            continue
        if text.startswith("/*", i):
            depth = 1
            out.append("  ")
            i += 2
            continue
        if c == '"':
            delim = '"""' if text.startswith('"""', i) else '"'
            strings.append([delim, 0])
            out.append(" " * len(delim))
            i += len(delim)
            continue
        if strings and strings[-1][1] > 0:
            if c == "(":
                strings[-1][1] += 1
            elif c == ")":
                strings[-1][1] -= 1
                if strings[-1][1] == 0:
                    out.append(" ")
                    i += 1
                    continue
        out.append(c)
        i += 1
    return "".join(out)


def top_level_names(code: str) -> set[str]:
    names: set[str] = set()
    for line in code.splitlines():
        if line[:1].isspace():
            continue
        m = DECL.match(line)
        if m:
            names.add(m.group(1))
    return names


class Sources:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.code: dict[str, str] = {}
        self.declared: dict[str, set[str]] = {}
        # target -> name -> files of that target that declare it
        self.declarers: dict[str, dict[str, set[str]]] = {}
        for path in sorted((root / "Sources").rglob("*.swift")):
            rel = path.relative_to(root).as_posix()
            target = rel.split("/")[1]
            code = swift_code(path.read_text(encoding="utf-8", errors="replace"))
            self.code[rel] = code
            names = top_level_names(code)
            self.declared[rel] = names
            for name in names:
                self.declarers.setdefault(target, {}).setdefault(name, set()).add(rel)

    def target_files(self, target: str) -> set[str]:
        prefix = f"Sources/{target}/"
        return {rel for rel in self.code if rel.startswith(prefix) and "/" not in rel[len(prefix):]}

    def needs(self, rel: str) -> dict[str, set[str]]:
        """Names `rel` uses that other files of its target, or Shared, declare."""
        target = rel.split("/")[1]
        declarers = {
            name: set(files) for name, files in self.declarers.get(target, {}).items()
        }
        if target != "Shared":
            for name, files in self.declarers.get("Shared", {}).items():
                declarers.setdefault(name, set()).update(files)
        # A name the file declares itself at any depth (a nested type, a
        # local) means its own declaration, not another file's.
        own = set(ANY_DECL.findall(self.code[rel]))
        used = set(IDENT.findall(self.code[rel]))
        out: dict[str, set[str]] = {}
        for name in used - own:
            files = declarers.get(name)
            if files:
                out[name] = files - {rel}
        return {name: files for name, files in out.items() if files}


VAR_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")


def compile_text(text: str) -> str:
    """The parts of a harness that feed a swiftc command.

    That is every swiftc command (with its backslash continuation lines), plus,
    recursively, the shell assignments of the variables and arrays those
    commands use, so `SHARED=(...)` or `VIEW="$ROOT/Sources/..."` count when
    `"${SHARED[@]}"` or `"$VIEW"` is compiled. Text that only greps or reads a
    file does not count.
    """
    lines = text.splitlines()
    pieces: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.search(r"\bswiftc\b", line) and not line.lstrip().startswith("#"):
            command = [line]
            while command[-1].rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                command.append(lines[i])
            pieces.append("\n".join(command))
        i += 1
    seen: set[str] = set()
    pending = [name for piece in pieces for name in VAR_REF.findall(piece)]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for assignment in assignments(text, name):
            pieces.append(assignment)
            pending += VAR_REF.findall(assignment)
    return "\n".join(pieces)


# What may come before an assignment on its line: nothing, or a builtin that
# declares it, with or without options (`local -a NAME=(...)`,
# `declare -rx NAME=...`, `export -- NAME=...`).
DECLARE_PREFIX = re.compile(
    r"[ \t]*(?:(?:local|export|readonly|declare|typeset)(?:[ \t]+(?:[-+][A-Za-z]+|--))*[ \t]+)?"
)


def assignments(text: str, name: str) -> list[str]:
    """Every `name=...`, `name=(...)` and `name+=...` in a shell script.

    A plain assignment counts bare or after `local`, `export`, `readonly`,
    `declare` or `typeset`, with any options those take.

    An assignment brings its value; an array spanning lines brings everything
    up to its closing parenthesis. An append also brings its whole line, which
    is where `while read -r f; do name+=("$f"); done < <(find ...)` names the
    files it collects.
    """
    found: list[str] = []
    for m in re.finditer(rf"(?m)^(.*?)\b{re.escape(name)}(\+?)=", text):
        line_end = text.find("\n", m.start())
        line_end = len(text) if line_end == -1 else line_end
        if m.group(2):
            found.append(text[m.start() : line_end])
        elif not DECLARE_PREFIX.fullmatch(m.group(1)):
            continue
        start = m.end()
        if text.startswith("(", start):
            depth, j = 0, start
            while j < len(text):
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            found.append(text[start : j + 1])
        else:
            found.append(text[start:line_end])
    return found


def harness_files(text: str, sources: Sources) -> set[str]:
    """Source files named in a harness's compile text."""
    files: set[str] = set()
    for m in SOURCE_DIR.finditer(text):
        files |= sources.target_files(m.group(1))
    for m in SOURCE_FILE.finditer(text):
        rel = f"Sources/{m.group(1)}/{m.group(2)}"
        if rel in sources.code:
            files.add(rel)
    return files


def check_harness(path: Path, sources: Sources) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    compiled = compile_text(text)
    named = harness_files(compiled, sources)
    provided: set[str] = set(ANY_DECL.findall(text)) | set(NOT_NEEDED.findall(text))
    for rel in named:
        provided |= sources.declared[rel]
    problems: list[str] = []
    rel_harness = path.relative_to(sources.root).as_posix() if path.is_relative_to(sources.root) else str(path)
    for rel in sorted(named):
        for name, files in sorted(sources.needs(rel).items()):
            if name in provided or files & named:
                continue
            problems.append(
                f"{rel_harness}: {rel} uses {name}, declared in "
                f"{', '.join(sorted(files))}, which this harness does not compile"
            )
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("harnesses", nargs="*", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    sources = Sources(root)
    harnesses = [h.resolve() for h in args.harnesses] or sorted((root / "Scripts").glob("test_*.sh"))
    if not harnesses:
        print("harness sources: FAIL: no Scripts/test_*.sh found", file=sys.stderr)
        return 1
    problems: list[str] = []
    for harness in harnesses:
        problems += check_harness(harness, sources)
    for problem in problems:
        print(f"harness sources: FAIL: {problem}", file=sys.stderr)
    if problems:
        print(
            "harness sources: add the missing files to the harness's swiftc command, "
            "or stub the name in its Swift code (see the top of "
            "Scripts/check_harness_sources.py).",
            file=sys.stderr,
        )
        return 1
    print(f"harness sources: all {len(harnesses)} harnesses name the files they need")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
