#!/usr/bin/env bash
# Refreshes Resources/public_suffix_list.dat from publicsuffix.org.
#
#   Scripts/update_public_suffix_list.sh
#
# The list decides where the domain levels a connection alert offers stop
# (PublicSuffixList.swift), so a broken download must never replace it: the
# new file has to carry the list's license header and both sections, and keep
# the rules the alert depends on, before it is moved into place. Commit the
# result like any other change; the VERSION line at the top says which list it
# is.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/Resources/public_suffix_list.dat"
# The list asks to be pulled from this URL only.
URL="https://publicsuffix.org/list/public_suffix_list.dat"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-psl.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

curl -sSfL --max-time 60 -o "$TMP/list.dat" "$URL"

fail() { echo "update_public_suffix_list: $1; $DEST was not changed." >&2; exit 1; }
grep -q "Mozilla Public" "$TMP/list.dat" || fail "the download has no MPL license header"
grep -q "^// ===BEGIN ICANN DOMAINS===" "$TMP/list.dat" || fail "the download has no ICANN section"
grep -q "^// ===BEGIN PRIVATE DOMAINS===" "$TMP/list.dat" || fail "the download has no private section"
for rule in com co.uk github.io cloudfront.net; do
  grep -qx "$rule" "$TMP/list.dat" || fail "the download lacks the rule $rule"
done
rules="$(grep -cvE '^[[:space:]]*(//|$)' "$TMP/list.dat")"
[[ "$rules" -ge 5000 ]] || fail "the download has only $rules rules"

if cmp -s "$TMP/list.dat" "$DEST"; then
  echo "update_public_suffix_list: already current ($(sed -n 's|^// VERSION: ||p' "$DEST"))."
  exit 0
fi
mv "$TMP/list.dat" "$DEST"
echo "update_public_suffix_list: updated to $(sed -n 's|^// VERSION: ||p' "$DEST") ($rules rules)."
