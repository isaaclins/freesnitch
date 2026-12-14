#!/usr/bin/env bash
# Regression gate for #259: when a real release fails before it is published,
# the EXIT trap in Scripts/release.sh puts every file the release wrote back to
# the commit the release started from, including files `git add` already
# staged, and only says so after checking each one. If it cannot, it names the
# files that still differ and exits with a cleanup-specific status.
#
# Runs the real trap and commit_and_publish from Scripts/release.sh inside a
# scratch git repository. gh is a stub; nothing touches this repository,
# GitHub or a network remote.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE="$ROOT/Scripts/release.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-release-rollback.XXXXXX")"
trap '[[ -n "${FREESNITCH_KEEP_WORK:-}" ]] || rm -rf "$WORK"' EXIT

# The scratch repositories must not pick up the machine's git config (global
# hooks, signing) or the test would depend on who runs it.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid

failures=0
fail() {
  printf 'RELEASE ROLLBACK TEST FAILED: %s\n' "$*" >&2
  failures=$((failures + 1))
}

extract() {
  awk -v name="$1" '
    index($0, name "() {") == 1 { p = 1 }
    p { print }
    p && /^}/ { exit }
  ' "$RELEASE"
}
for fn in die assert_file release_base_has_path rollback_release_path release_path_matches_base \
          restore_versioned_paths_on_failure commit_and_publish; do
  extract "$fn" >>"$WORK/functions.sh"
  grep -q "^$fn() {" "$WORK/functions.sh" || { printf 'missing function %s in release.sh\n' "$fn" >&2; exit 1; }
done
# The transaction state the trap reads, exactly as release.sh declares it.
awk '/^RELEASE_VERSIONS_APPLIED=0$/ { p = 1 } p { print } /^RELEASE_ROLLBACK_FAILED_STATUS=/ { exit }' \
  "$RELEASE" >"$WORK/state.sh"
grep -q '^RELEASE_ROLLBACK_PATHS=' "$WORK/state.sh" || { printf 'release.sh does not declare RELEASE_ROLLBACK_PATHS\n' >&2; exit 1; }

# The base commit has to be recorded before the trap can fire.
order="$(grep -nE '^(RELEASE_BASE_COMMIT="\$\(git rev-parse|trap restore_versioned_paths_on_failure EXIT$|apply_release_versions$)' \
  "$RELEASE" | cut -d: -f2 | cut -c1-20 | tr '\n' '|')"
[[ "$order" == 'RELEASE_BASE_COMMIT=|trap restore_version|apply_release_versio|' ]] || \
  fail "release.sh must record RELEASE_BASE_COMMIT, then install the trap, then apply versions (got: $order)"

# $1 = case name, $2 = what fails: commit (pre-commit hook), checkout (the
# commit, then git checkout and git rm during rollback), blob (the commit, and
# the base appcast's object is missing), lstree (the commit, and the base tree
# can't be listed), push (no origin remote), early (a build step after the
# bump, before anything is staged).
run_case() {
  local name="$1" mode="$2" dir="$WORK/$1"
  mkdir -p "$dir/bin" "$dir/build" "$dir/archives" "$dir/repo/docs"
  printf '#!/usr/bin/env bash\nprintf "gh %%s\\n" "$*" >>"%s/gh.log"\n' "$dir" >"$dir/bin/gh"
  chmod +x "$dir/bin/gh"

  (
    cd "$dir/repo"
    git init -q -b main
    printf 'CFBundleShortVersionString: "1.0.0"\nCFBundleVersion: "10"\n' >project.yml
    printf '<rss>1.0.0</rss>\n' >docs/appcast.xml
    git add project.yml docs/appcast.xml
    git commit -q -m base
  )

  if [[ "$mode" =~ ^(commit|checkout|blob|lstree)$ ]]; then
    printf '#!/usr/bin/env bash\nexit 1\n' >"$dir/repo/.git/hooks/pre-commit"
    chmod +x "$dir/repo/.git/hooks/pre-commit"
  fi
  if [[ "$mode" == checkout ]]; then
    # Only the rollback's restore commands fail; everything else is real git.
    cat >"$dir/bin/git" <<STUB
#!/usr/bin/env bash
case "\$1" in checkout|rm) echo "fatal: Unable to create index.lock: File exists." >&2; exit 128 ;; esac
exec "$(command -v git)" "\$@"
STUB
    chmod +x "$dir/bin/git"
  fi
  if [[ "$mode" == lstree ]]; then
    cat >"$dir/bin/git" <<STUB
#!/usr/bin/env bash
[[ "\$1" == ls-tree ]] && { echo "fatal: unable to read tree" >&2; exit 128; }
exec "$(command -v git)" "\$@"
STUB
    chmod +x "$dir/bin/git"
  fi
  if [[ "$mode" == blob ]]; then
    local blob
    blob="$(cd "$dir/repo" && git rev-parse HEAD:docs/appcast.xml)"
    rm -f "$dir/repo/.git/objects/${blob:0:2}/${blob:2}"
  fi

  printf 'disk image\n' >"$dir/build/FreeFirewall-9.9.9.dmg"
  printf 'zip archive\n' >"$dir/archives/FreeFirewall-9.9.9.zip"
  printf 'sums\n' >"$dir/build/SHA256SUMS.txt"
  printf '<rss>9.9.9</rss>\n' >"$dir/build/appcast.xml"
  printf 'notes\n' >"$dir/notes.md"
  local tail_step=commit_and_publish
  [[ "$mode" == early ]] && tail_step='die "notarization failed"'

  cat >"$dir/run.sh" <<RUN
set -euo pipefail
export PATH="$dir/bin:\$PATH"
cd "$dir/repo"
ROOT="$dir/repo" BUILD_ROOT="$dir/build" APPCAST_ARCHIVES="$dir/archives"
VERSION=9.9.9 BUILD_NUMBER=99 REPOSITORY=example/freesnitch FEED_URL=https://example.invalid/appcast.xml
NOTES_INPUT="$dir/notes.md" VERSIONED_TRACKED_PATHS=(project.yml)
DMG_PATH="\$BUILD_ROOT/FreeFirewall-9.9.9.dmg" ZIP_PATH="\$APPCAST_ARCHIVES/FreeFirewall-9.9.9.zip"
SUMS_PATH="\$BUILD_ROOT/SHA256SUMS.txt"
source "$WORK/state.sh"
source "$WORK/functions.sh"
RELEASE_BASE_COMMIT="\$(git rev-parse --verify HEAD)"
trap restore_versioned_paths_on_failure EXIT
RELEASE_VERSIONS_APPLIED=1
printf 'CFBundleShortVersionString: "9.9.9"\nCFBundleVersion: "99"\n' >project.yml
$tail_step
RUN
  local status=0
  bash "$dir/run.sh" >"$dir/out.log" 2>&1 || status=$?
  printf '%s' "$status" >"$dir/status"
}

repo_is_clean() {
  local dir="$WORK/$1"
  [[ -z "$(cd "$dir/repo" && git status --porcelain=v1 --untracked-files=all)" ]] &&
    [[ "$(cd "$dir/repo" && git rev-list --count HEAD)" == 1 ]]
}

# 1. A build step fails after the bump: project.yml is back, exit is the
#    release's own failure.
run_case early early
[[ "$(cat "$WORK/early/status")" == 1 ]] || fail "early failure should exit 1, got $(cat "$WORK/early/status")"
repo_is_clean early || fail "early failure left the tree dirty: $(cd "$WORK/early/repo" && git status --short)"
grep -q 'Restored project.yml' "$WORK/early/out.log" || fail "early failure did not confirm the restore: $(cat "$WORK/early/out.log")"

# 2. git commit fails after `git add` staged the bump, appcast and notes (the
#    case where checkout from the index restored nothing).
run_case commit-fails commit
[[ "$(cat "$WORK/commit-fails/status")" == 1 ]] || fail "failed commit should exit 1, got $(cat "$WORK/commit-fails/status")"
repo_is_clean commit-fails || \
  fail "failed commit left staged or copied files: $(cd "$WORK/commit-fails/repo" && git status --short)"
grep -q '1.0.0' "$WORK/commit-fails/repo/docs/appcast.xml" || fail "appcast was not restored to the base commit"
[[ -e "$WORK/commit-fails/repo/docs/release-notes/v9.9.9.md" ]] && fail "copied release notes were left behind"
grep -q 'Restored project.yml docs/appcast.xml docs/release-notes/v9.9.9.md to their pre-release state' \
  "$WORK/commit-fails/out.log" || fail "failed commit did not confirm the restore: $(cat "$WORK/commit-fails/out.log")"
[[ -e "$WORK/commit-fails/gh.log" ]] && fail "gh ran although the commit failed"

# 3. The rollback itself fails: the files are named, exit is cleanup-specific,
#    and nothing claims a restore.
run_case rollback-fails checkout
[[ "$(cat "$WORK/rollback-fails/status")" == 3 ]] || \
  fail "failed rollback should exit 3, got $(cat "$WORK/rollback-fails/status"): $(cat "$WORK/rollback-fails/out.log")"
grep -q 'rollback failed; these files still differ' "$WORK/rollback-fails/out.log" || \
  fail "failed rollback did not say so: $(cat "$WORK/rollback-fails/out.log")"
for path in project.yml docs/appcast.xml docs/release-notes/v9.9.9.md; do
  grep -q "^  $path\$" "$WORK/rollback-fails/out.log" || fail "failed rollback did not name $path"
done
grep -q 'Restored' "$WORK/rollback-fails/out.log" && fail "failed rollback still claimed a restore"
grep -q 'Unable to create index.lock' "$WORK/rollback-fails/out.log" || fail "the git error was hidden"

# 3b. The base appcast's object is missing, or the base tree can't be listed:
#     the appcast must not be deleted as if the release had created it, and
#     the rollback must not report success.
for case_name in blob-missing:blob tree-unreadable:lstree; do
  name="${case_name%%:*}"
  run_case "$name" "${case_name#*:}"
  [[ "$(cat "$WORK/$name/status")" == 3 ]] || \
    fail "$name: rollback should exit 3, got $(cat "$WORK/$name/status"): $(cat "$WORK/$name/out.log")"
  [[ -f "$WORK/$name/repo/docs/appcast.xml" ]] || fail "$name: the tracked appcast was deleted"
  grep -q '^  docs/appcast.xml$' "$WORK/$name/out.log" || fail "$name: the appcast was not named as still changed"
  grep -q 'Restored' "$WORK/$name/out.log" && fail "$name: rollback claimed a restore"
done

# 4. The release commit exists but the push fails: the trap must not rewrite
#    files under that commit or claim a restore; it says what is left.
run_case push-fails push
[[ "$(cat "$WORK/push-fails/status")" == 3 ]] || \
  fail "failure after the release commit should exit 3, got $(cat "$WORK/push-fails/status")"
grep -q 'after the release commit was created' "$WORK/push-fails/out.log" || \
  fail "failure after the release commit did not say so: $(cat "$WORK/push-fails/out.log")"
grep -q 'Restored' "$WORK/push-fails/out.log" && fail "failure after the release commit claimed a restore"
[[ -z "$(cd "$WORK/push-fails/repo" && git status --porcelain=v1)" ]] || fail "trap changed files under the release commit"

if (( failures > 0 )); then
  printf '%d release rollback check(s) failed.\n' "$failures" >&2
  exit 1
fi
printf 'Release rollback checks passed.\n'
