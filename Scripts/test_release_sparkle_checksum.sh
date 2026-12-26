#!/usr/bin/env bash
# Runs sparkle_tool from Scripts/release.sh with a stub `curl` that hands it a
# local archive. The generate_appcast inside gets the update signing key, so an
# archive that isn't the pinned one must stop the release before it is
# unpacked. Nothing touches the network.
set -euo pipefail

ROOT_REAL="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE="$ROOT_REAL/Scripts/release.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freefirewall-sparkle-checksum.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() {
  printf 'RELEASE SPARKLE CHECKSUM TEST FAILED: %s\n' "$*" >&2
  failures=$((failures + 1))
}

for name in die sparkle_tool; do
  awk -v start="$name() {" 'index($0, start) == 1 { p = 1 } p { print } p && /^}/ { exit }' "$RELEASE" >>"$WORK/functions.sh"
  grep -q "^$name() {" "$WORK/functions.sh" || { echo "missing $name in release.sh" >&2; exit 1; }
done

[[ "$(grep -Ec '^SPARKLE_SHA256="[0-9a-f]{64}"$' "$RELEASE")" == 1 ]] || \
  fail "release.sh does not pin one SHA-256 in SPARKLE_SHA256"

mkdir -p "$WORK/archive/bin" "$WORK/stubs"
printf '#!/bin/sh\nexit 0\n' >"$WORK/archive/bin/generate_appcast"
chmod +x "$WORK/archive/bin/generate_appcast"
tar -cJf "$WORK/good.tar.xz" -C "$WORK/archive" bin
printf '# swapped\n' >>"$WORK/archive/bin/generate_appcast"
tar -cJf "$WORK/swapped.tar.xz" -C "$WORK/archive" bin
PINNED="$(shasum -a 256 "$WORK/good.tar.xz" | awk '{print $1}')"

# Called as: curl -fsSL -o FILE URL. Without SERVED it fails like a download
# that broke off, leaving half a file.
cat >"$WORK/stubs/curl" <<'EOF'
#!/usr/bin/env bash
if [[ -z "$SERVED" ]]; then
  printf half >"$3"
  exit 56
fi
cp "$SERVED" "$3"
EOF
chmod +x "$WORK/stubs/curl"

# run_case NAME ARCHIVE: sets STATUS, TOOL and MESSAGE. Calls sparkle_tool the
# way the release does, inside a command substitution.
run_case() {
  BUILD="$WORK/$1"
  mkdir -p "$BUILD"
  STATUS=0
  TOOL="$(PATH="$WORK/stubs:$PATH" SERVED="$2" BUILD_ROOT="$BUILD" SPARKLE_GENERATE_APPCAST='' \
    SPARKLE_VERSION=9.9.9 SPARKLE_SHA256="$PINNED" \
    bash -c 'set -euo pipefail; source "$1"; generator="$(sparkle_tool)"; printf "%s" "$generator"' \
    _ "$WORK/functions.sh" 2>"$BUILD.log")" || STATUS=$?
  MESSAGE="$(cat "$BUILD.log")"
}

run_case matching "$WORK/good.tar.xz"
[[ "$STATUS" == 0 ]] || fail "the pinned archive was refused: $MESSAGE"
[[ "$TOOL" == "$BUILD/sparkle/bin/generate_appcast" && -x "$TOOL" ]] || fail "wrong tool path: $TOOL"

run_case swapped "$WORK/swapped.tar.xz"
[[ "$STATUS" != 0 && -z "$TOOL" ]] || fail "an archive with another checksum was accepted"
[[ ! -e "$BUILD/sparkle/bin" ]] || fail "an archive with another checksum was unpacked"
[[ "$MESSAGE" == *"expected $PINNED"* ]] || fail "the refusal does not name the expected checksum: $MESSAGE"

run_case broken ""
[[ "$STATUS" != 0 && -z "$TOOL" ]] || fail "a failed download was accepted"
[[ "$MESSAGE" == *"could not download"* ]] || fail "a failed download is not reported as one: $MESSAGE"

if (( failures > 0 )); then
  exit 1
fi
printf 'Release Sparkle checksum checks passed.\n'
