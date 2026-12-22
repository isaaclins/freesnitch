#!/usr/bin/env bash
# Runs update_feed_copy from Scripts/release.sh against a local stand-in for
# the website repository. A release drops the oldest entry from the appcast
# (generate_appcast keeps the newest few), and that feed must still reach the
# address installed copies read. A feed that lacks the newest published
# release must not. `gh` is a stub that clones the stand-in; nothing touches
# GitHub.
set -euo pipefail

ROOT_REAL="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE="$ROOT_REAL/Scripts/release.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-feed-copy.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() {
  printf 'RELEASE FEED COPY TEST FAILED: %s\n' "$*" >&2
  failures=$((failures + 1))
}

awk 'index($0, "update_feed_copy() {") == 1 { p = 1 } p { print } p && /^}/ { exit }' "$RELEASE" >"$WORK/function.sh"
grep -q '^update_feed_copy() {' "$WORK/function.sh" || { echo "missing update_feed_copy in release.sh" >&2; exit 1; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

feed() {
  local version
  printf '<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">\n'
  for version in "$@"; do
    printf '  <item>\n    <sparkle:shortVersionString>%s</sparkle:shortVersionString>\n  </item>\n' "$version"
  done
  printf '</rss>\n'
}

# run_case NAME "published versions" "new versions" [cut]: sets STATUS and
# PUBLISHED. "cut" drops the last line of the new feed.
run_case() {
  local dir="$WORK/$1"
  mkdir -p "$dir/bin" "$dir/repo/docs"
  git init -q --bare -b main "$dir/site.git"
  git clone -q "$dir/site.git" "$dir/seed" 2>/dev/null
  mkdir -p "$dir/seed/static/feed"
  # shellcheck disable=SC2086
  feed $2 >"$dir/seed/static/feed/appcast.xml"
  git -C "$dir/seed" add -A
  git -C "$dir/seed" commit -q -m seed
  git -C "$dir/seed" push -q origin HEAD:main
  # shellcheck disable=SC2086
  feed $3 >"$dir/repo/docs/appcast.xml"
  [[ "${4:-}" != cut ]] || sed -i.bak '$d' "$dir/repo/docs/appcast.xml"
  # Called as: gh repo clone REPOSITORY DIRECTORY -- --quiet --depth 1
  printf '#!/usr/bin/env bash\nexec git clone --quiet "%s" "$4"\n' "$dir/site.git" >"$dir/bin/gh"
  chmod +x "$dir/bin/gh"
  STATUS=0
  PATH="$dir/bin:$PATH" ROOT="$dir/repo" VERSION=1.6.0 FEED_URL=https://example.com/appcast.xml \
    FEED_COPY_REPOSITORY=example/site FEED_COPY_PATH=static/feed/appcast.xml \
    bash -c 'set -euo pipefail; source "$1"; update_feed_copy' _ "$WORK/function.sh" >"$dir/output" 2>&1 || STATUS=$?
  PUBLISHED="$(git -C "$dir/site.git" show main:static/feed/appcast.xml)"
}

run_case release "1.5.0 1.4.0 1.3.0" "1.6.0 1.5.0 1.4.0"
[[ "$STATUS" == 0 ]] || fail "a release that drops the oldest entry was refused: $(cat "$WORK/release/output")"
[[ "$PUBLISHED" == "$(feed 1.6.0 1.5.0 1.4.0)" ]] || fail "the new feed did not reach the website"

run_case stale "1.10.0 1.9.0" "1.9.0 1.8.0"
[[ "$STATUS" != 0 ]] || fail "a feed without the newest published release was accepted"
[[ "$PUBLISHED" == "$(feed 1.10.0 1.9.0)" ]] || fail "a stale feed replaced the published one"

run_case empty "1.5.0" ""
[[ "$STATUS" != 0 ]] || fail "an empty feed was accepted"
[[ "$PUBLISHED" == "$(feed 1.5.0)" ]] || fail "an empty feed replaced the published one"

run_case half "1.5.0 1.4.0" "1.6.0 1.5.0" cut
[[ "$STATUS" != 0 ]] || fail "a half-written feed was accepted"
[[ "$PUBLISHED" == "$(feed 1.5.0 1.4.0)" ]] || fail "a half-written feed replaced the published one"

run_case same "1.6.0 1.5.0" "1.6.0 1.5.0"
[[ "$STATUS" == 0 ]] || fail "an unchanged feed was refused"

if (( failures > 0 )); then
  exit 1
fi
printf 'Release feed copy checks passed.\n'
