#!/usr/bin/env bash
# Regression harness for #728.
#
# After #705, InsightsDemoData.swift read DemoMode.isOn, but
# test_insights_demo_data.sh still compiled it without DemoMode.swift. The
# harness stopped compiling and nobody saw it until the next full CI run, on
# another pull request. Scripts/check_harness_sources.py runs on every push and
# has to catch exactly that, without failing harnesses that are fine.
#
# Checked here: the harness as it was before #726 fails the check and names
# DemoMode.swift; the fixed harness, a harness that stubs DemoMode itself, a
# harness that only greps the file, and every harness in Scripts/ pass; a file
# passed through a shell variable or array (also one filled from find) still
# counts as compiled, also when the array is declared with options such as
# `local -a` (#771); a name in a comment or string is not a use; an app file
# using a Shared type needs Shared; a name marked not-needed passes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK="$ROOT/Scripts/check_harness_sources.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-harness-sources.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

failures=0
pass() { printf 'harness sources: PASS: %s\n' "$1"; }
fail() { printf 'harness sources: FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }

# expect <passes|fails> <what> <root> <harness> [text the output must contain]
expect() {
  local want="$1" what="$2" root="$3" harness="$4" needle="${5:-}" out status
  if out="$(python3 "$CHECK" --root "$root" "$harness" 2>&1)"; then status=0; else status=$?; fi
  if [ "$want" = passes ] && [ "$status" -ne 0 ]; then fail "$what (the check failed: $out)"; return; fi
  if [ "$want" = fails ] && [ "$status" -ne 1 ]; then fail "$what (the check exited $status: $out)"; return; fi
  if [ -n "$needle" ] && [[ "$out" != *"$needle"* ]]; then fail "$what (no '$needle' in: $out)"; return; fi
  pass "$what"
}

# The compile line of test_insights_demo_data.sh before #726, verbatim.
cat > "$TMP/before_726.sh" <<'SH'
if xcrun swiftc -O -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift \
     "$ROOT/Sources/GUI/Views/InsightsDemoData.swift" "$WORK/main.swift" 2>"$WORK/build.log"; then
  "$WORK/check"
fi
SH
expect fails "the harness as it was before #726 fails" "$ROOT" "$TMP/before_726.sh" \
  "Sources/GUI/Views/InsightsDemoData.swift uses DemoMode, declared in Sources/GUI/App/DemoMode.swift"

expect passes "the fixed harness passes" "$ROOT" "$ROOT/Scripts/test_insights_demo_data.sh"

# This script's own copies of the old compile line are test data, not a real
# compile, so the full check below leaves DemoMode alone here:
# harness-sources: not-needed DemoMode
cat > "$TMP/stubbed.sh" <<'SH'
cat > "$WORK/stubs.swift" <<'SWIFT'
enum DemoMode { static var isOn: Bool { true } }
SWIFT
xcrun swiftc -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/Views/InsightsDemoData.swift" "$WORK/stubs.swift" "$WORK/main.swift"
SH
expect passes "a harness that stubs DemoMode itself passes" "$ROOT" "$TMP/stubbed.sh"

cat > "$TMP/grep_only.sh" <<'SH'
grep -q 'DemoMode.isOn' "$ROOT/Sources/GUI/Views/InsightsDemoData.swift"
xcrun swiftc -o "$WORK/check" "$ROOT"/Sources/Shared/*.swift "$WORK/main.swift"
SH
expect passes "a harness that only greps the file passes" "$ROOT" "$TMP/grep_only.sh"

cat > "$TMP/through_variables.sh" <<'SH'
VIEW="$ROOT/Sources/GUI/Views/InsightsDemoData.swift"
SOURCES=(
  "$ROOT"/Sources/Shared/*.swift
  "$VIEW"
)
xcrun swiftc -o "$WORK/check" \
  "${SOURCES[@]}" \
  "$WORK/main.swift"
SH
expect fails "a file compiled through a variable and an array still counts" "$ROOT" "$TMP/through_variables.sh" \
  "uses DemoMode"

# A small source tree of its own for what the real one cannot show.
mkdir -p "$TMP/tree/Sources/GUI" "$TMP/tree/Sources/Shared"
cat > "$TMP/tree/Sources/GUI/Mode.swift" <<'SWIFT'
enum Mode { static let isOn = false }
func modeLabel() -> String { "mode" }
SWIFT
cat > "$TMP/tree/Sources/GUI/Quiet.swift" <<'SWIFT'
// Mode is mentioned here only in a comment, /* and Mode in a block comment */,
let quietTitle = "Mode \(1 + 1) is only in a string"
SWIFT
cat > "$TMP/tree/Sources/GUI/Loud.swift" <<'SWIFT'
let loudTitle = "on: \(Mode.isOn)"
SWIFT
cat > "$TMP/tree/Sources/GUI/Calls.swift" <<'SWIFT'
let label = modeLabel()
SWIFT
cat > "$TMP/tree/Sources/Shared/Signer.swift" <<'SWIFT'
struct Signer { let team: String }
SWIFT
cat > "$TMP/tree/Sources/GUI/SignedBy.swift" <<'SWIFT'
func signedBy(_ signer: Signer) -> String { signer.team }
SWIFT
cat > "$TMP/tree/no_shared.sh" <<'SH'
swiftc "$ROOT/Sources/GUI/SignedBy.swift" "$TMP/main.swift"
SH
cat > "$TMP/tree/shared_by_find.sh" <<'SH'
SHARED=()
while IFS= read -r file; do SHARED+=("$file"); done < <(find "$ROOT/Sources/Shared" -name '*.swift' | sort)
swiftc "${SHARED[@]}" "$ROOT/Sources/GUI/SignedBy.swift" "$TMP/main.swift"
SH
cat > "$TMP/tree/quiet.sh" <<'SH'
swiftc "$ROOT/Sources/GUI/Quiet.swift" "$TMP/main.swift"
SH
cat > "$TMP/tree/loud.sh" <<'SH'
swiftc "$ROOT/Sources/GUI/Loud.swift" "$TMP/main.swift"
SH
cat > "$TMP/tree/calls.sh" <<'SH'
swiftc "$ROOT/Sources/GUI/Calls.swift" "$TMP/main.swift"
SH
cat > "$TMP/tree/not_needed.sh" <<'SH'
# harness-sources: not-needed modeLabel
swiftc "$ROOT/Sources/GUI/Calls.swift" "$TMP/main.swift"
SH
expect passes "a name only in comments and string text is not a use" "$TMP/tree" "$TMP/tree/quiet.sh"
expect fails "a name inside a string interpolation is a use" "$TMP/tree" "$TMP/tree/loud.sh" "Loud.swift uses Mode"
expect fails "a top-level function from another file is a use" "$TMP/tree" "$TMP/tree/calls.sh" "Calls.swift uses modeLabel"
expect passes "a name the harness marks not-needed passes" "$TMP/tree" "$TMP/tree/not_needed.sh"
expect fails "an app file using a Shared type needs Shared compiled too" "$TMP/tree" "$TMP/tree/no_shared.sh" \
  "SignedBy.swift uses Signer, declared in Sources/Shared/Signer.swift"
expect passes "Shared collected into an array with find counts as compiled" "$TMP/tree" "$TMP/tree/shared_by_find.sh"

# #771: an array declared with options (`local -a`, `declare -ra`, ...) lists
# its files like a plain assignment; before, its files were silently skipped.
for decl in 'local -a' 'local -r -a' 'declare -ra' 'typeset -a' 'readonly -a' 'export --'; do
  cat > "$TMP/tree/declared.sh" <<SH
build() {
  $decl FILES=(
    "\$ROOT/Sources/GUI/Loud.swift"
  )
  swiftc "\${FILES[@]}" "\$TMP/main.swift"
}
SH
  expect fails "files in an array declared with '$decl' count as compiled" "$TMP/tree" "$TMP/tree/declared.sh" \
    "Loud.swift uses Mode"
done

if out="$(python3 "$CHECK" 2>&1)"; then
  pass "every harness in Scripts/ names the files it compiles"
else
  fail "a harness in Scripts/ is missing files: $out"
fi

if [ "$failures" -ne 0 ]; then
  printf 'harness sources: %d check(s) failed\n' "$failures" >&2
  exit 1
fi
echo "harness sources: all checks passed"
