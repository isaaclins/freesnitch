#!/usr/bin/env bash
# Build, sign, notarize, publish, and release the FreeFirewall firewall flavor.
# This is the one authoritative maintainer release command.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

REPOSITORY="isaaclins/freefirewall"
PROJECT_SPEC="$ROOT/project.yml"
NETEXT_SPEC="$ROOT/project-netext.yml"
PROJECT_FILE="$ROOT/FreeFirewall.xcodeproj"
TEAM_ID="BHAF4L4726"
SIGN_ID="Developer ID Application: isaac lins (BHAF4L4726)"
APP_BUNDLE_ID="io.isaaclins.freesnitch"
NETEXT_BUNDLE_ID="io.isaaclins.freesnitch.netext"
NETEXT_BUNDLE_NAME="io.isaaclins.freesnitch.netext.systemextension"
HELPER_LABEL="io.isaaclins.freesnitch.helper"
APP_PROFILE_NAME="FreeSnitch App DeveloperID 2026-11"
NETEXT_PROFILE_NAME="FreeSnitch NetExt DeveloperID 2026-11"
NOTARY_PROFILE="${NOTARY_PROFILE:-puresnitch-dev}"
# Optional keychain that holds the notarytool profile when it is not in the
# default keychain.
NOTARY_KEYCHAIN="${NOTARY_KEYCHAIN:-}"
NOTARY_ARGS=(--keychain-profile "$NOTARY_PROFILE")
[[ -z "$NOTARY_KEYCHAIN" ]] || NOTARY_ARGS+=(--keychain "$NOTARY_KEYCHAIN")
SPARKLE_VERSION="2.11.1"
# SHA-256 of Sparkle-<version>.tar.xz as GitHub lists it on the Sparkle
# release. The generate_appcast inside gets to use the update signing key, so
# sparkle_tool refuses any other file.
SPARKLE_SHA256="d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98"
SPARKLE_ACCOUNT="puresnitch"
# Installed copies ask this address for updates, from before the rename to
# FreeFirewall (#812) as well as after, so it never changes. The repository's
# own site moved to /freefirewall/ with the rename; the website repository
# serves this path and gets a copy of docs/appcast.xml with every release, see
# update_feed_copy.
FEED_URL="https://isaaclins.com/freesnitch/appcast.xml"
FEED_COPY_REPOSITORY="isaaclins/isaaclins.github.io"
FEED_COPY_PATH="static/freesnitch/appcast.xml"
DOWNLOAD_PAGE_URL="https://github.com/isaaclins/freefirewall/releases/latest"
# `brew install --cask isaaclins/tap/freefirewall` reads this cask. Every release
# bumps its version and checksum, see update_homebrew_tap.
HOMEBREW_TAP_REPOSITORY="isaaclins/homebrew-tap"
HOMEBREW_CASK_PATH="Casks/freefirewall.rb"
# Builds below this one (1.0.0 and older) trust an EdDSA key that was lost.
# Sparkle could never verify an update signed with the current key for them,
# so new feed items are informational there: they announce the update and
# open DOWNLOAD_PAGE_URL instead of failing to install it.
SPARKLE_KEY_ROTATION_BUILD="34"

MODE="release"
VERSION=""
BUILD_NUMBER=""
NOTES_INPUT=""
POSITIONALS=()

usage() {
  cat <<'EOF'
Usage:
  Scripts/release.sh [--validate-only|--dry-run] VERSION [BUILD] [NOTES_FILE]
  Scripts/release.sh --build-only VERSION [BUILD]
  Scripts/release.sh --update-tap VERSION
  Scripts/release.sh --update-feed-copy

Examples:
  Scripts/release.sh 0.3.0 12 /tmp/freefirewall-v0.3.0.md
  Scripts/release.sh --validate-only 0.3.0 12
  Scripts/release.sh --dry-run 0.3.0 12

A real release only runs from a clean, pushed main branch. The notes file may
live outside the repository so preparing notes does not make main dirty. The
release command commits the version, appcast, and docs/release-notes file,
creates and pushes tag vVERSION, then creates the GitHub Release itself.

--validate-only checks release arguments, source version state, the repository
release gate, and the firewall safety audit without building or publishing.
Release notes are optional in validation-only mode; a supplied notes file is
still checked for existence and content.
--dry-run validates arguments and the safety audit without requiring main or
running any build, signing, notarization, tag, or GitHub operation.
--build-only does everything a release does up to the Sparkle appcast (signed,
notarized disk image and archive, an appcast entry signed with the update key)
and stops there: the version files go back to the commit it started from (main,
or a pushed pull request branch), nothing is committed,
tagged, pushed or published, and the files land in build/release. It is for
trying an update on a real Mac before it ships.

After the GitHub Release exists, a real release also bumps the version and
checksum of the FreeFirewall cask in isaaclins/homebrew-tap. If that step fails,
the release stays published and the script says so; --update-tap VERSION
repeats only that step for an already published release.

Then it copies docs/appcast.xml to static/freesnitch/appcast.xml in
isaaclins/isaaclins.github.io, the update feed every installed copy reads.
--update-feed-copy repeats only that step from the appcast on main.

The environment variables SPARKLE_RELEASE_VALIDATE_ONLY=1 and
SPARKLE_RELEASE_DRY_RUN=1 are equivalent to the corresponding options.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --validate-only)
      MODE="validate-only"
      shift
      ;;
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --update-tap)
      MODE="update-tap"
      shift
      ;;
    --update-feed-copy)
      MODE="update-feed-copy"
      shift
      ;;
    --build-only)
      MODE="build-only"
      shift
      ;;
    --notes|-n)
      [[ $# -ge 2 ]] || die "$1 requires a notes file"
      NOTES_INPUT="$2"
      shift 2
      ;;
    --build|-b)
      [[ $# -ge 2 ]] || die "$1 requires a build number"
      BUILD_NUMBER="$2"
      shift 2
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        POSITIONALS+=("$1")
        shift
      done
      ;;
    --*)
      die "unknown option: $1"
      ;;
    *)
      POSITIONALS+=("$1")
      shift
      ;;
  esac
done

if [[ -n "${SPARKLE_RELEASE_VALIDATE_ONLY:-}" && "${SPARKLE_RELEASE_VALIDATE_ONLY}" == "1" ]]; then
  MODE="validate-only"
fi
if [[ -n "${SPARKLE_RELEASE_DRY_RUN:-}" && "${SPARKLE_RELEASE_DRY_RUN}" == "1" ]]; then
  MODE="dry-run"
fi

if [[ -z "$VERSION" && ${#POSITIONALS[@]} -ge 1 ]]; then
  VERSION="${POSITIONALS[0]}"
fi
if [[ -z "$BUILD_NUMBER" && ${#POSITIONALS[@]} -ge 2 ]]; then
  BUILD_NUMBER="${POSITIONALS[1]}"
fi
if [[ -z "$NOTES_INPUT" && ${#POSITIONALS[@]} -ge 3 ]]; then
  NOTES_INPUT="${POSITIONALS[2]}"
fi
if [[ ${#POSITIONALS[@]} -gt 3 ]]; then
  usage >&2
  exit 1
fi
[[ -n "$VERSION" || "$MODE" == "update-feed-copy" ]] || { usage >&2; exit 1; }

read_unique_spec_value() {
  local key="$1"
  local values
  values="$(awk -F: -v key="$key" '$1 ~ "^[[:space:]]*" key "[[:space:]]*$" { value = $2; gsub(/[[:space:]\"]/, "", value); print value }' "$PROJECT_SPEC")"
  [[ -n "$values" ]] || die "no $key values found in $PROJECT_SPEC"

  local distinct
  distinct="$(printf '%s\n' "$values" | sort -u | wc -l | tr -d ' ')"
  if [[ "$distinct" != "1" ]]; then
    printf '%s\n' "$values" | sort -u | sed 's/^/  /' >&2
    die "$key values disagree in $PROJECT_SPEC"
  fi
  sed -n 1p <<<"$values"
}

CURRENT_VERSION="$(read_unique_spec_value CFBundleShortVersionString)"
CURRENT_BUILD="$(read_unique_spec_value CFBundleVersion)"

if [[ ! "$CURRENT_VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  die "current project version is not MAJOR.MINOR.PATCH: $CURRENT_VERSION"
fi
if [[ ! "$CURRENT_BUILD" =~ ^[1-9][0-9]*$ ]]; then
  die "current project build is not a positive integer: $CURRENT_BUILD"
fi

if [[ -z "$BUILD_NUMBER" && "$MODE" != "update-tap" && "$MODE" != "update-feed-copy" ]]; then
  BUILD_NUMBER="$((CURRENT_BUILD + 1))"
  printf 'No build supplied, using current project build plus one: %s\n' "$BUILD_NUMBER"
fi

validate_semver_and_build() {
  if [[ ! "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    die "release version must be MAJOR.MINOR.PATCH without leading zeroes: $VERSION"
  fi
  if [[ ! "$BUILD_NUMBER" =~ ^[1-9][0-9]*$ ]]; then
    die "release build must be a positive integer without leading zeroes: $BUILD_NUMBER"
  fi
  if (( BUILD_NUMBER <= CURRENT_BUILD )); then
    die "release build $BUILD_NUMBER must be greater than project build $CURRENT_BUILD"
  fi

  local requested_major requested_minor requested_patch
  local current_major current_minor current_patch
  IFS=. read -r requested_major requested_minor requested_patch <<< "$VERSION"
  IFS=. read -r current_major current_minor current_patch <<< "$CURRENT_VERSION"
  if (( requested_major < current_major )) || \
     (( requested_major == current_major && requested_minor < current_minor )) || \
     (( requested_major == current_major && requested_minor == current_minor && requested_patch < current_patch )); then
    die "release version $VERSION is lower than project version $CURRENT_VERSION"
  fi

  printf 'Validated FreeFirewall %s, build %s, against project version %s, build %s.\n' \
    "$VERSION" "$BUILD_NUMBER" "$CURRENT_VERSION" "$CURRENT_BUILD"
}

validate_notes_file() {
  [[ -n "$NOTES_INPUT" ]] || NOTES_INPUT="$ROOT/docs/release-notes/v${VERSION}.md"
  [[ -f "$NOTES_INPUT" ]] || die "release notes file not found: $NOTES_INPUT"
  [[ -s "$NOTES_INPUT" ]] || die "release notes file is empty: $NOTES_INPUT"
}

validate_notes_file_if_present() {
  if [[ -z "$NOTES_INPUT" ]]; then
    local default_notes="$ROOT/docs/release-notes/v${VERSION}.md"
    if [[ -f "$default_notes" ]]; then
      NOTES_INPUT="$default_notes"
    else
      printf 'No release notes file supplied; skipping notes validation in validate-only mode.\n'
      return 0
    fi
  fi
  [[ -f "$NOTES_INPUT" ]] || die "release notes file not found: $NOTES_INPUT"
  [[ -s "$NOTES_INPUT" ]] || die "release notes file is empty: $NOTES_INPUT"
}

run_firewall_safety_audit() {
  [[ -x "$ROOT/Scripts/audit_firewall_safety.sh" ]] || die "firewall safety audit is not executable"
  bash "$ROOT/Scripts/audit_firewall_safety.sh"
}

require_clean_main_and_pushed() {
  local branch
  branch="$(git symbolic-ref --short -q HEAD || true)"
  # A tried build may come from a pushed pull request branch, so the update
  # can be checked on a real Mac before it is merged.
  [[ "$branch" == "main" || ( "$MODE" == "build-only" && -n "$branch" ) ]] || \
    die "real releases must run on branch main, not $branch"

  local status
  status="$(git status --porcelain=v1 --untracked-files=all)"
  [[ -z "$status" ]] || die "working tree is not clean"

  local upstream
  upstream="$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || true)"
  [[ -n "$upstream" ]] || die "$branch has no upstream branch; push it before releasing"

  local counts ahead behind
  # git separates the two counters with a tab, so split on whitespace rather
  # than assuming a single space. Stripping on a space kept the whole string
  # in both variables and made this gate reject every possible state.
  counts="$(git rev-list --left-right --count "HEAD...$upstream")"
  read -r ahead behind <<<"$counts"
  [[ "$ahead" == "0" && "$behind" == "0" ]] || \
    die "$branch is not synchronized with $upstream (ahead $ahead, behind $behind)"

  local remote_url
  remote_url="$(git remote get-url origin 2>/dev/null || true)"
  # The repository was called freesnitch before #812; GitHub redirects that
  # address, so a clone made before the rename still counts.
  [[ "$remote_url" == *github.com*isaaclins/freefirewall* || "$remote_url" == *github.com*isaaclins/freesnitch* ]] || \
    die "origin is not the canonical repository: $remote_url"

  local tag="v${VERSION}"
  if git rev-parse --verify --quiet "refs/tags/$tag" >/dev/null; then
    die "tag already exists locally: $tag"
  fi
  if git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null 2>&1; then
    die "tag already exists on origin: $tag"
  fi
}

find_profile_by_name() {
  local wanted="$1"
  local profile_dir="$HOME/Library/MobileDevice/Provisioning Profiles"
  local profile profile_name
  [[ -d "$profile_dir" ]] || return 1

  for profile in "$profile_dir"/*.mobileprovision "$profile_dir"/*.provisionprofile; do
    [[ -f "$profile" ]] || continue
    profile_name="$(security cms -D -i "$profile" 2>/dev/null | plutil -extract Name raw -o - - 2>/dev/null || true)"
    if [[ "$profile_name" == "$wanted" ]]; then
      printf '%s\n' "$profile"
      return 0
    fi
  done
  return 1
}

require_release_tooling() {
  local command_name
  for command_name in xcodegen xcodebuild codesign xcrun hdiutil spctl lipo ditto security plutil curl tar file gh; do
    require_command "$command_name"
  done
  [[ -x /usr/libexec/PlistBuddy ]] || die "required command not found: /usr/libexec/PlistBuddy"

  local codesigning_identities
  codesigning_identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  grep -Fq "\"$SIGN_ID\"" <<<"$codesigning_identities" || \
    die "Developer ID identity is not installed: $SIGN_ID"
  xcrun notarytool history "${NOTARY_ARGS[@]}" >/dev/null 2>&1 || \
    die "notarytool keychain profile is unavailable: $NOTARY_PROFILE"

  local app_profile netext_profile
  app_profile="$(find_profile_by_name "$APP_PROFILE_NAME" || true)"
  netext_profile="$(find_profile_by_name "$NETEXT_PROFILE_NAME" || true)"
  [[ -n "$app_profile" ]] || die "installed provisioning profile not found: $APP_PROFILE_NAME"
  [[ -n "$netext_profile" ]] || die "installed provisioning profile not found: $NETEXT_PROFILE_NAME"
  printf 'Found provisioning profiles:\n  %s\n  %s\n' "$app_profile" "$netext_profile"

  gh auth status >/dev/null 2>&1 || die "gh is not authenticated for GitHub"
  # A tried build publishes nothing, so it doesn't need the repository.
  if [[ "$MODE" != "build-only" ]]; then
    local repo_name
    repo_name="$(gh repo view "$REPOSITORY" --json nameWithOwner --jq .nameWithOwner 2>/dev/null || true)"
    grep -Fxq "$REPOSITORY" <<<"$repo_name" || die "gh cannot access $REPOSITORY"
  fi
  if gh release view "v${VERSION}" --repo "$REPOSITORY" >/dev/null 2>&1; then
    die "a GitHub Release already exists for v${VERSION}"
  fi
  require_homebrew_tap_access
}

# Checked before anything is published, so a release never goes out with a tap
# it cannot update.
require_homebrew_tap_access() {
  local permission
  permission="$(gh repo view "$HOMEBREW_TAP_REPOSITORY" --json viewerPermission --jq .viewerPermission 2>/dev/null || true)"
  case "$permission" in
    ADMIN|MAINTAIN|WRITE) ;;
    *) die "gh cannot push to $HOMEBREW_TAP_REPOSITORY, so the Homebrew cask could not be bumped after the release" ;;
  esac
}

# Prints the version a cask file points at, or fails when it has no
# MAJOR.MINOR.PATCH version line.
cask_version() {
  sed -nE 's/^  version "((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))"$/\1/p' "$1" | \
    awk 'NR == 1 { print; found = 1 } END { exit !found }'
}

# True when MAJOR.MINOR.PATCH version $1 is lower than version $2.
version_is_older() {
  local a b i
  IFS=. read -r -a a <<<"$1"
  IFS=. read -r -a b <<<"$2"
  for i in 0 1 2; do
    (( 10#${a[i]} < 10#${b[i]} )) && return 0
    (( 10#${a[i]} > 10#${b[i]} )) && return 1
  done
  return 1
}

# Point the Homebrew cask at this release. A version lower than the one the
# cask already has is refused, so a typo cannot send every brew install back
# to an old release. The checksum is the one GitHub
# reports for the published disk image, because that file is what brew
# downloads and verifies, and in a real release it must also match the disk
# image built above. Returns non-zero without touching the tap when anything
# does not add up.
update_homebrew_tap() {
  local digest sha work cask current status=0
  digest="$(gh release view "v${VERSION}" --repo "$REPOSITORY" --json assets \
    --jq ".assets[] | select(.name == \"${DMG_NAME}\") | .digest" 2>/dev/null || true)"
  sha="${digest#sha256:}"
  if [[ "$MODE" == "release" ]]; then
    local built
    built="$(shasum -a 256 "$DMG_PATH" | awk '{print $1}')"
    # Older gh versions do not report digests. The disk image built above is
    # the file that was just uploaded, so its checksum stands in.
    [[ -n "$digest" ]] || sha="$built"
    if [[ "$built" != "$sha" ]]; then
      printf 'The published %s does not match the disk image built here.\n' "$DMG_NAME" >&2
      return 1
    fi
  fi
  if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then
    printf 'Could not read the SHA-256 of %s from the v%s GitHub Release.\n' "$DMG_NAME" "$VERSION" >&2
    return 1
  fi

  work="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-tap.XXXXXX")"
  cask="$work/tap/$HOMEBREW_CASK_PATH"
  if ! gh repo clone "$HOMEBREW_TAP_REPOSITORY" "$work/tap" -- --quiet --depth 1; then
    printf 'Could not clone %s.\n' "$HOMEBREW_TAP_REPOSITORY" >&2
    status=1
  elif ! current="$(cask_version "$cask")"; then
    printf 'Could not read the current version from %s.\n' "$HOMEBREW_CASK_PATH" >&2
    status=1
  elif version_is_older "$VERSION" "$current"; then
    printf 'The Homebrew cask already points at FreeFirewall %s, which is newer than %s; refusing to move it back.\n' "$current" "$VERSION" >&2
    status=1
  else
    sed -E \
      -e "s/^  version \"[^\"]*\"\$/  version \"${VERSION}\"/" \
      -e "s/^  sha256 \"[0-9a-f]{64}\"\$/  sha256 \"${sha}\"/" \
      "$cask" > "$cask.new"
    if ! grep -Fxq "  version \"${VERSION}\"" "$cask.new" || \
       ! grep -Fxq "  sha256 \"${sha}\"" "$cask.new"; then
      printf 'Could not find the version and sha256 lines in %s.\n' "$HOMEBREW_CASK_PATH" >&2
      status=1
    else
      mv "$cask.new" "$cask"
      if git -C "$work/tap" diff --quiet; then
        printf 'The Homebrew cask already points at FreeFirewall %s.\n' "$VERSION"
      elif git -C "$work/tap" commit --quiet -m "freefirewall ${VERSION}" -- "$HOMEBREW_CASK_PATH" && \
           git -C "$work/tap" push --quiet origin HEAD; then
        printf 'Bumped the Homebrew cask to FreeFirewall %s.\n' "$VERSION"
      else
        printf 'Could not push the cask bump to %s.\n' "$HOMEBREW_TAP_REPOSITORY" >&2
        status=1
      fi
    fi
  fi
  rm -rf -- "$work"
  return "$status"
}

# Copies docs/appcast.xml to the address installed copies read (FEED_URL).
# The copy is only replaced by a feed that still lists the newest release the
# published one lists, so a stale or half-written appcast cannot take that
# update away from anyone. Older releases may be gone: generate_appcast keeps
# only the newest few, so every release drops one. Returns non-zero without
# touching the website repository when anything does not add up.
update_feed_copy() {
  local source="$ROOT/docs/appcast.xml" work copy status=0 version
  [[ -f "$source" ]] || { printf 'There is no %s to copy.\n' "$source" >&2; return 1; }
  xmllint --noout "$source" || { printf '%s is not valid XML; not copying it.\n' "$source" >&2; return 1; }
  work="$(mktemp -d "${TMPDIR:-/tmp}/freefirewall-feed.XXXXXX")"
  copy="$work/site/$FEED_COPY_PATH"
  if ! gh repo clone "$FEED_COPY_REPOSITORY" "$work/site" -- --quiet --depth 1; then
    printf 'Could not clone %s.\n' "$FEED_COPY_REPOSITORY" >&2
    status=1
  else
    mkdir -p "$(dirname "$copy")"
    if [[ -f "$copy" ]]; then
      version="$(sed -n 's#.*<sparkle:shortVersionString>\([^<]*\)</sparkle:shortVersionString>.*#\1#p' "$copy" | \
        sort -t. -k1,1n -k2,2n -k3,3n | tail -1)"
      if [[ -n "$version" ]] && \
         ! grep -Fq "<sparkle:shortVersionString>${version}</sparkle:shortVersionString>" "$source"; then
        printf 'docs/appcast.xml does not list %s, the newest release in %s; not copying it.\n' "$version" "$FEED_COPY_PATH" >&2
        status=1
      fi
    fi
    if (( status == 0 )); then
      cp "$source" "$copy"
      if [[ -z "$(git -C "$work/site" status --porcelain -- "$FEED_COPY_PATH")" ]]; then
        printf 'The feed at %s is already up to date.\n' "$FEED_URL"
      elif git -C "$work/site" add -- "$FEED_COPY_PATH" && \
           git -C "$work/site" commit --quiet -m "FreeFirewall update feed${VERSION:+ for ${VERSION}}" -- "$FEED_COPY_PATH" && \
           git -C "$work/site" push --quiet origin HEAD; then
        printf 'Updated the feed at %s.\n' "$FEED_URL"
      else
        printf 'Could not push the feed copy to %s.\n' "$FEED_COPY_REPOSITORY" >&2
        status=1
      fi
    fi
  fi
  rm -rf -- "$work"
  return "$status"
}

BUILD_ROOT="$ROOT/build/release"
DERIVED_DATA="$BUILD_ROOT/DerivedData"
APP_BUNDLE="$DERIVED_DATA/Build/Products/Release/FreeFirewall.app"
NETEXT_BUNDLE="$APP_BUNDLE/Contents/Library/SystemExtensions/$NETEXT_BUNDLE_NAME"
APP_BINARY="$APP_BUNDLE/Contents/MacOS/FreeFirewall"
HELPER_BINARY="$APP_BUNDLE/Contents/MacOS/FreeSnitchHelper"
CLI_BINARY="$APP_BUNDLE/Contents/Helpers/freefirewall"
NETEXT_BINARY="$NETEXT_BUNDLE/Contents/MacOS/$NETEXT_BUNDLE_ID"
APPCAST_ARCHIVES="$ROOT/docs/sparkle-archives"
ZIP_NAME="FreeFirewall-${VERSION}.zip"
DMG_NAME="FreeFirewall-${VERSION}.dmg"
DOWNLOAD_PREFIX="https://github.com/${REPOSITORY}/releases/download/v${VERSION}/"
ZIP_PATH="$APPCAST_ARCHIVES/$ZIP_NAME"
DMG_PATH="$BUILD_ROOT/$DMG_NAME"
SUMS_PATH="$BUILD_ROOT/SHA256SUMS.txt"
NOTARIZE_APP_ZIP="$BUILD_ROOT/FreeFirewall-${VERSION}-app-notary.zip"

assert_file() {
  [[ -e "$1" ]] || die "release bundle is missing: $1"
}

assert_plist_value() {
  local plist="$1"
  local key="$2"
  local expected="$3"
  local actual
  actual="$(plutil -extract "$key" raw -o - "$plist" 2>/dev/null || true)"
  [[ "$actual" == "$expected" ]] || die "$plist $key is '$actual', expected '$expected'"
}

assert_universal() {
  local binary="$1"
  local arches
  arches="$(lipo -archs "$binary" 2>/dev/null || true)"
  [[ "$arches" == *arm64* ]] || die "$binary has no arm64 slice"
  [[ "$arches" == *x86_64* ]] || die "$binary has no x86_64 slice"
}

write_entitlements_dump() {
  local target="$1"
  local output="$2"
  codesign -d --entitlements :- --xml "$target" 2>/dev/null > "$output" || \
    die "could not read signed entitlements from $target"
  [[ -s "$output" ]] || die "signed entitlements are empty for $target"
  plutil -lint "$output" >/dev/null || die "signed entitlements are not valid plist XML for $target"
}

assert_no_get_task_allow() {
  local entitlements="$1"
  local value
  value="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.get-task-allow' "$entitlements" 2>/dev/null || true)"
  [[ "$value" != "true" ]] || die "get-task-allow is true in $entitlements"
}

assert_signed_by_team() {
  local target="$1"
  local details
  details="$(codesign -dv --verbose=4 "$target" 2>&1 || true)"
  grep -Fq "TeamIdentifier=$TEAM_ID" <<<"$details" || \
    die "$target is not signed by team $TEAM_ID"
  grep -Fq "Authority=$SIGN_ID" <<<"$details" || \
    die "$target is not signed with $SIGN_ID"
}

assert_profile_name() {
  local profile="$1"
  local expected="$2"
  local name
  name="$(security cms -D -i "$profile" 2>/dev/null | plutil -extract Name raw -o - - 2>/dev/null || true)"
  [[ "$name" == "$expected" ]] || die "$profile is '$name', expected provisioning profile '$expected'"
}

assert_framework_code_signatures() {
  local frameworks_dir="$APP_BUNDLE/Contents/Frameworks"
  local candidate details
  local macho_count=0
  assert_file "$frameworks_dir"

  while IFS= read -r -d '' candidate; do
    if ! grep -Fq 'Mach-O' <<<"$(file -b "$candidate")"; then
      continue
    fi

    macho_count=$((macho_count + 1))
    details="$(codesign -dvvv "$candidate" 2>&1 || true)"
    grep -Fq "TeamIdentifier=$TEAM_ID" <<<"$details" || \
      die "$candidate is not signed by team $TEAM_ID"
    grep -Fq "Authority=$SIGN_ID" <<<"$details" || \
      die "$candidate is not signed with $SIGN_ID"
    grep -Eq '^Timestamp=' <<<"$details" || \
      die "$candidate signature has no secure timestamp"
  done < <(find "$frameworks_dir" -type f -print0)

  [[ "$macho_count" -gt 0 ]] || die "no Mach-O code found under $frameworks_dir"
  printf 'Verified %s Mach-O files under Contents/Frameworks with the Developer ID identity and secure timestamps.\n' \
    "$macho_count"
}

verify_app_bundle() {
  printf 'Verifying the signed firewall bundle...\n'
  assert_file "$APP_BUNDLE"
  assert_file "$APP_BINARY"
  assert_file "$HELPER_BINARY"
  assert_file "$CLI_BINARY"
  assert_file "$APP_BUNDLE/Contents/Library/LaunchDaemons/$HELPER_LABEL.plist"
  assert_file "$NETEXT_BUNDLE"
  assert_file "$NETEXT_BINARY"
  assert_file "$APP_BUNDLE/Contents/embedded.provisionprofile"
  assert_file "$NETEXT_BUNDLE/Contents/embedded.provisionprofile"
  assert_file "$APP_BUNDLE/Contents/Resources/Assets.car"
  assert_file "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
  [[ ! -e "$APP_BUNDLE/Contents/Library/SystemExtensions/FreeSnitchNetExt.systemextension" ]] || \
    die "system extension has the stale filename FreeSnitchNetExt.systemextension"

  assert_plist_value "$APP_BUNDLE/Contents/Info.plist" CFBundleIdentifier "$APP_BUNDLE_ID"
  assert_plist_value "$NETEXT_BUNDLE/Contents/Info.plist" CFBundleIdentifier "$NETEXT_BUNDLE_ID"

  # Sparkle compares the installed CFBundleVersion against the appcast. If the
  # shipped bundle is older than what the feed advertises, every launch offers
  # an update that never appears to install.
  assert_plist_value "$APP_BUNDLE/Contents/Info.plist" CFBundleShortVersionString "$VERSION"
  assert_plist_value "$APP_BUNDLE/Contents/Info.plist" CFBundleVersion "$BUILD_NUMBER"
  assert_plist_value "$NETEXT_BUNDLE/Contents/Info.plist" CFBundleShortVersionString "$VERSION"
  assert_plist_value "$NETEXT_BUNDLE/Contents/Info.plist" CFBundleVersion "$BUILD_NUMBER"
  plutil -lint "$APP_BUNDLE/Contents/Library/LaunchDaemons/$HELPER_LABEL.plist" >/dev/null || \
    die "launchd plist is invalid"
  assert_plist_value "$APP_BUNDLE/Contents/Library/LaunchDaemons/$HELPER_LABEL.plist" Label "$HELPER_LABEL"

  assert_universal "$APP_BINARY"
  assert_universal "$HELPER_BINARY"
  assert_universal "$CLI_BINARY"
  assert_universal "$NETEXT_BINARY"

  assert_profile_name "$APP_BUNDLE/Contents/embedded.provisionprofile" "$APP_PROFILE_NAME"
  assert_profile_name "$NETEXT_BUNDLE/Contents/embedded.provisionprofile" "$NETEXT_PROFILE_NAME"

  local entitlements_dir="$BUILD_ROOT/entitlements"
  rm -rf "$entitlements_dir"
  mkdir -p "$entitlements_dir"
  local app_entitlements="$entitlements_dir/app.plist"
  local helper_entitlements="$entitlements_dir/helper.plist"
  local netext_entitlements="$entitlements_dir/netext.plist"
  write_entitlements_dump "$APP_BUNDLE" "$app_entitlements"
  write_entitlements_dump "$HELPER_BINARY" "$helper_entitlements"
  write_entitlements_dump "$NETEXT_BUNDLE" "$netext_entitlements"
  assert_no_get_task_allow "$app_entitlements"
  assert_no_get_task_allow "$helper_entitlements"
  assert_no_get_task_allow "$netext_entitlements"
  grep -Fq '<key>com.apple.developer.networking.networkextension</key>' "$app_entitlements" || \
    die "app is missing the Network Extension entitlement"
  grep -Fq 'content-filter-provider-systemextension' "$app_entitlements" || \
    die "app is missing content-filter-provider-systemextension"
  grep -Fq '<key>com.apple.developer.system-extension.install</key>' "$app_entitlements" || \
    die "app is missing the System Extension install entitlement"
  grep -Fq '<key>com.apple.developer.networking.networkextension</key>' "$netext_entitlements" || \
    die "system extension is missing the Network Extension entitlement"
  grep -Fq 'content-filter-provider-systemextension' "$netext_entitlements" || \
    die "system extension is missing content-filter-provider-systemextension"
  # Without it the sandbox refuses the signature of every app outside the
  # system folders and bundle-id allow rules stop matching them (#398).
  [[ "$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.temporary-exception.files.absolute-path.read-only:0' "$netext_entitlements" 2>/dev/null)" == "/" ]] || \
    die "system extension is missing its read-only file exception for code signatures"
  grep -Fq "$TEAM_ID.$APP_BUNDLE_ID" "$helper_entitlements" || \
    die "helper entitlement has the wrong application identifier"

  assert_signed_by_team "$APP_BUNDLE"
  assert_signed_by_team "$HELPER_BINARY"
  assert_signed_by_team "$CLI_BINARY"
  assert_signed_by_team "$NETEXT_BUNDLE"
  # Capture first, then match. Piping a still-running codesign into an
  # early-exiting grep -q kills codesign with SIGPIPE, and under pipefail that
  # 141 failed the release for a bundle that was signed correctly.
  local cli_signature
  cli_signature="$(codesign -dv --verbose=4 "$CLI_BINARY" 2>&1 || true)"
  grep -Fq "Identifier=$APP_BUNDLE_ID.cli" <<<"$cli_signature" || \
    die "$CLI_BINARY has the wrong signing identifier"
  assert_framework_code_signatures
  codesign --verify --strict --verbose=2 "$HELPER_BINARY" >/dev/null || die "helper signature verification failed"
  codesign --verify --strict --verbose=2 "$NETEXT_BUNDLE" >/dev/null || die "system extension signature verification failed"
  codesign --verify --strict --deep --verbose=2 "$APP_BUNDLE" >/dev/null || \
    die "deep app signature verification failed"
  printf 'Signed universal app, helper, and %s system extension verified.\n' "$NETEXT_BUNDLE_NAME"
}

sign_nested_code() {
  local helper_entitlements="$ROOT/Sources/Helper/Helper.entitlements"
  local netext_entitlements="$ROOT/Sources/NetExt/NetExt.entitlements"
  local app_entitlements="$ROOT/Sources/GUI/FreeSnitch-netext.entitlements"
  local sparkle_framework="$APP_BUNDLE/Contents/Frameworks/Sparkle.framework"
  local sparkle_versions_dir sparkle_version_dir
  local downloader_xpc installer_xpc updater_app autoupdate
  assert_file "$app_entitlements"
  assert_file "$sparkle_framework"

  sparkle_versions_dir="$(cd "$sparkle_framework/Versions" 2>/dev/null && pwd -P)" || \
    die "could not resolve Sparkle.framework Versions directory: $sparkle_framework"
  [[ -L "$sparkle_versions_dir/Current" ]] || \
    die "Sparkle.framework is missing its Versions/Current symlink: $sparkle_framework"
  sparkle_version_dir="$(cd "$sparkle_versions_dir/Current" 2>/dev/null && pwd -P)" || \
    die "could not resolve Sparkle.framework Versions/Current: $sparkle_framework"
  case "$sparkle_version_dir" in
    "$sparkle_versions_dir"/*) ;;
    *) die "Sparkle.framework Versions/Current points outside Versions: $sparkle_version_dir" ;;
  esac

  downloader_xpc="$sparkle_version_dir/XPCServices/Downloader.xpc"
  installer_xpc="$sparkle_version_dir/XPCServices/Installer.xpc"
  updater_app="$sparkle_version_dir/Updater.app"
  autoupdate="$sparkle_version_dir/Autoupdate"
  assert_file "$downloader_xpc"
  assert_file "$installer_xpc"
  assert_file "$updater_app"
  assert_file "$autoupdate"

  printf 'Re-signing Sparkle nested code inside-out at %s...\n' "$sparkle_version_dir"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$downloader_xpc"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$installer_xpc"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$updater_app"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$autoupdate"
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$sparkle_framework"

  printf 'Re-signing the remaining nested code inside-out with Developer ID...\n'
  codesign --force --options runtime --timestamp --entitlements "$helper_entitlements" \
    --sign "$SIGN_ID" "$HELPER_BINARY"
  codesign --force --options runtime --timestamp --identifier "$APP_BUNDLE_ID.cli" \
    --sign "$SIGN_ID" "$CLI_BINARY"
  codesign --force --options runtime --timestamp --entitlements "$netext_entitlements" \
    --sign "$SIGN_ID" "$NETEXT_BUNDLE"
  codesign --force --options runtime --timestamp --entitlements "$app_entitlements" \
    --sign "$SIGN_ID" "$APP_BUNDLE"
}

notarize_app() {
  printf 'Notarizing the app...\n'
  rm -f "$NOTARIZE_APP_ZIP"
  ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$NOTARIZE_APP_ZIP"
  xcrun notarytool submit "$NOTARIZE_APP_ZIP" "${NOTARY_ARGS[@]}" --wait
  xcrun stapler staple "$APP_BUNDLE"
  xcrun stapler validate "$APP_BUNDLE"
  spctl --assess --verbose=4 --type execute "$APP_BUNDLE"
}

make_and_notarize_dmg() {
  local stage="$BUILD_ROOT/dmg-stage"
  rm -rf "$stage" "$DMG_PATH"
  mkdir -p "$stage"
  ditto "$APP_BUNDLE" "$stage/FreeFirewall.app"
  ln -s /Applications "$stage/Applications"
  hdiutil create -volname "FreeFirewall $VERSION" -srcfolder "$stage" -ov -format UDZO "$DMG_PATH"
  codesign --force --timestamp --sign "$SIGN_ID" "$DMG_PATH"
  xcrun notarytool submit "$DMG_PATH" "${NOTARY_ARGS[@]}" --wait
  xcrun stapler staple "$DMG_PATH"
  xcrun stapler validate "$DMG_PATH"
  spctl --assess --verbose=4 --type open --context context:primary-signature "$DMG_PATH"
  printf 'Signed, notarized, stapled, and Gatekeeper-assessed %s.\n' "$DMG_NAME"
}

sparkle_tool() {
  local candidate actual
  if [[ -n "${SPARKLE_GENERATE_APPCAST:-}" ]]; then
    candidate="$SPARKLE_GENERATE_APPCAST"
    [[ -x "$candidate" ]] || die "SPARKLE_GENERATE_APPCAST is not executable: $candidate"
    printf '%s\n' "$candidate"
    return 0
  fi

  local sparkle_dir="$BUILD_ROOT/sparkle"
  local tarball="$sparkle_dir/Sparkle-${SPARKLE_VERSION}.tar.xz"
  mkdir -p "$sparkle_dir"
  # This function returns the tool path on stdout, so progress must go to
  # stderr. Printing it to stdout made the caller capture the message and the
  # path together and then try to execute the whole string.
  printf 'Downloading Sparkle %s tools...\n' "$SPARKLE_VERSION" >&2
  curl -fsSL -o "$tarball" \
    "https://github.com/sparkle-project/Sparkle/releases/download/${SPARKLE_VERSION}/Sparkle-${SPARKLE_VERSION}.tar.xz" || \
    die "could not download the Sparkle ${SPARKLE_VERSION} tools"
  actual="$(shasum -a 256 <"$tarball" | awk '{print $1}')"
  if [[ "$actual" != "$SPARKLE_SHA256" ]]; then
    rm -f "$tarball"
    die "Sparkle-${SPARKLE_VERSION}.tar.xz has SHA-256 ${actual}, expected ${SPARKLE_SHA256}; SPARKLE_SHA256 has to match SPARKLE_VERSION"
  fi
  tar -xf "$tarball" -C "$sparkle_dir" || die "could not unpack Sparkle-${SPARKLE_VERSION}.tar.xz"
  for candidate in \
    "$sparkle_dir/Sparkle-${SPARKLE_VERSION}/bin/generate_appcast" \
    "$sparkle_dir/bin/generate_appcast"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  die "Sparkle ${SPARKLE_VERSION} generate_appcast tool was not found"
}

rewrite_appcast_download_urls() {
  local appcast="$1"
  local tmp="$appcast.tmp"
  local full_pattern='<enclosure url="[^"]*/download/[^"/]+/Free(Snitch|Firewall)-[0-9]+\.[0-9]+\.[0-9]+\.zip"'
  local delta_pattern='<enclosure url="[^"]*/download/[^"/]+/Free(Snitch|Firewall)[0-9]+\.[0-9]+\.[0-9]+-[^"/]+\.delta"'
  local full_count delta_count
  full_count="$(grep -Eoc "$full_pattern" "$appcast" || true)"
  [[ "$full_count" != "0" ]] || die "Sparkle appcast has no FreeFirewall full-zip enclosure"

  sed -E \
    -e 's#(<enclosure url="[^"]*/download/)[^"/]+(/Free(Snitch|Firewall)-([0-9]+\.[0-9]+\.[0-9]+)\.zip")#\1v\4\2#g' \
    -e 's#(<enclosure url="[^"]*/download/)[^"/]+(/Free(Snitch|Firewall)([0-9]+\.[0-9]+\.[0-9]+)-[^"/]+\.delta")#\1v\4\2#g' \
    "$appcast" > "$tmp"
  mv "$tmp" "$appcast"

  local mismatch
  # Emit the BARE version here. The awk comparison builds the expected tag by
  # prefixing "v", so prefixing it in sed as well compared v0.3.0 against
  # vv0.3.0 and reported every correct URL as a mismatch.
  mismatch="$(grep -Eo "$full_pattern" "$appcast" | \
    sed -E 's#.*download/([^"/]+)/Free(Snitch|Firewall)-([0-9]+\.[0-9]+\.[0-9]+)\.zip.*#\1 \3#' | \
    awk '$1 != "v" $2 { print }' || true)"
  [[ -z "$mismatch" ]] || die "full-zip appcast URLs do not point to their matching release tags: $mismatch"

  delta_count="$(grep -Eoc "$delta_pattern" "$appcast" || true)"
  printf 'Pinned %s full-zip and %s delta appcast URLs to their release tags.\n' "$full_count" "$delta_count"
}

generate_appcast() {
  local generator="$1"
  local appcast_tmp_dir="$BUILD_ROOT/appcast-tmp"
  local appcast_tmp="$appcast_tmp_dir/appcast.xml"
  local notes_txt="$APPCAST_ARCHIVES/FreeFirewall-${VERSION}.txt"
  local key_args=(--account "$SPARKLE_ACCOUNT")
  rm -rf "$appcast_tmp_dir"
  mkdir -p "$appcast_tmp_dir" "$APPCAST_ARCHIVES"

  # Start from the published feed at the output path: generate_appcast reads an
  # existing output file as the input appcast and keeps its older items. A feed
  # beside the archives is ignored when -o points elsewhere, so a release from
  # a checkout without the old archives used to publish a feed with only the
  # new item.
  if [[ -f "$ROOT/docs/appcast.xml" ]]; then
    cp "$ROOT/docs/appcast.xml" "$appcast_tmp"
  fi
  # The archive is normally built straight into the archive directory, so this
  # would be a copy onto itself, which cp refuses and pipefail turns fatal.
  if [[ "$ZIP_PATH" -ef "$APPCAST_ARCHIVES/$ZIP_NAME" ]]; then
    printf 'Sparkle archive is already at %s; no copy needed.\n' "$APPCAST_ARCHIVES/$ZIP_NAME"
  else
    cp "$ZIP_PATH" "$APPCAST_ARCHIVES/$ZIP_NAME"
  fi
  cp "$NOTES_INPUT" "$notes_txt"

  if [[ -n "${SPARKLE_EDDSA_PRIVATE_KEY_FILE:-}" ]]; then
    [[ -f "$SPARKLE_EDDSA_PRIVATE_KEY_FILE" ]] || \
      die "SPARKLE_EDDSA_PRIVATE_KEY_FILE is not a file"
    key_args+=(--ed-key-file "$SPARKLE_EDDSA_PRIVATE_KEY_FILE")
  elif [[ -f "$ROOT/Scripts/sparkle_eddsa_private.key" ]]; then
    key_args+=(--ed-key-file "$ROOT/Scripts/sparkle_eddsa_private.key")
  fi

  printf 'Generating signed Sparkle appcast with account %s...\n' "$SPARKLE_ACCOUNT"
  "$generator" \
    "${key_args[@]}" \
    --download-url-prefix "$DOWNLOAD_PREFIX" \
    --link "$DOWNLOAD_PAGE_URL" \
    --informational-update-versions "<$SPARKLE_KEY_ROTATION_BUILD" \
    --embed-release-notes \
    -o "$appcast_tmp" \
    "$APPCAST_ARCHIVES"
  rewrite_appcast_download_urls "$appcast_tmp"
  grep -Fq "$DOWNLOAD_PREFIX$ZIP_NAME" "$appcast_tmp" || \
    die "generated appcast does not contain the current release URL"
  grep -Fq "<sparkle:belowVersion>$SPARKLE_KEY_ROTATION_BUILD</sparkle:belowVersion>" "$appcast_tmp" || \
    die "generated appcast does not mark the update informational for builds below $SPARKLE_KEY_ROTATION_BUILD"
  grep -Fq 'sparkle:edSignature' "$appcast_tmp" || \
    die "generated appcast has no Sparkle EdDSA signature"
  # Sparkle writes the element with attributes, for example
  # <description sparkle:format="plain-text">, so match the tag rather than a
  # bare <description>, which never appears and failed every release.
  grep -Eq '<description[ >]' "$appcast_tmp" || \
    die "generated appcast does not embed release notes"
  grep -Fq 'CDATA' "$appcast_tmp" || \
    die "generated appcast has an empty release notes description"
  cp "$appcast_tmp" "$BUILD_ROOT/appcast.xml"
  printf 'Generated appcast staged at %s (published feed: %s).\n' "$BUILD_ROOT/appcast.xml" "$FEED_URL"
}

# Tracked files that carry the release version. project-netext.yml includes
# project.yml, so bumping the shared spec covers the firewall flavor too.
VERSIONED_TRACKED_PATHS=(
  "project.yml"
  "Sources/GUI/Info.plist"
  "Sources/NetExt/Info.plist"
)
RELEASE_VERSIONS_APPLIED=0
RELEASE_PUBLISHED=0
RELEASE_COMMITTED=0
# The commit the release started from. Rollback restores from it, not from the
# index: once commit_and_publish has run `git add`, the index already holds the
# bumped versions (#259).
RELEASE_BASE_COMMIT=""
# Every repository path the release writes before it commits. The appcast and
# notes are added by commit_and_publish right before it copies them.
RELEASE_ROLLBACK_PATHS=("${VERSIONED_TRACKED_PATHS[@]}")
# Exit status when a failed release could not put the tree back, so a caller
# can tell "release failed, tree clean" from "release failed, tree dirty".
RELEASE_ROLLBACK_FAILED_STATUS=3

# Whether RELEASE_BASE_COMMIT has the path: 0 yes, 1 no, 2 could not tell.
# ls-tree reads only the tree, so an unreadable blob still counts as present
# and is never mistaken for a file the release created.
release_base_has_path() {
  local entry
  entry="$(git ls-tree --name-only "$RELEASE_BASE_COMMIT" -- "$1")" || return 2
  [[ -n "$entry" ]]
}

# Puts one release path back to RELEASE_BASE_COMMIT, in the index and on disk.
# A path the base commit does not have was created by the release (the clean
# tree gate rules out an untracked file of the same name), so it is removed.
# When the base commit or the file's object in it can't be read, the path is
# left alone: git checkout would delete the file before failing on the object.
rollback_release_path() {
  local path="$1" has=0
  release_base_has_path "$path" || has=$?
  case "$has" in
    0) git cat-file -e "$RELEASE_BASE_COMMIT:$path" &&
         git checkout "$RELEASE_BASE_COMMIT" -- "$path" ;;
    1) git rm -q --cached --ignore-unmatch -- "$path" && rm -f -- "$path" ;;
    *) return 1 ;;
  esac
}

# True only when the path matches RELEASE_BASE_COMMIT in the index and on disk.
release_path_matches_base() {
  local path="$1" has=0
  release_base_has_path "$path" || has=$?
  case "$has" in
    0) [[ -f "$path" ]] &&
         git diff --quiet "$RELEASE_BASE_COMMIT" -- "$path" &&
         git diff --cached --quiet "$RELEASE_BASE_COMMIT" -- "$path" ;;
    1) [[ ! -e "$path" ]] && ! git ls-files --error-unmatch -- "$path" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

# A failed release must not leave a bumped version behind, otherwise the next
# attempt starts from a dirty tree and the clean-main gate blocks it. It only
# says the files were restored after checking each one against the base commit.
restore_versioned_paths_on_failure() {
  local status=$?
  if (( status == 0 )) || (( RELEASE_VERSIONS_APPLIED == 0 )) || (( RELEASE_PUBLISHED == 1 )); then
    return $status
  fi

  if (( RELEASE_COMMITTED == 1 )); then
    # The release commit (and maybe its tag or a push) exists; rewriting files
    # under it would hide that. Say what is left instead.
    printf 'Release failed after the release commit was created; the version files were not rolled back.\n' >&2
    printf 'Check `git log %s..HEAD`, `git tag -l v%s` and whether main was pushed before retrying.\n' \
      "$RELEASE_BASE_COMMIT" "$VERSION" >&2
    exit "$RELEASE_ROLLBACK_FAILED_STATUS"
  fi

  printf 'Release failed, restoring tracked release files to %s...\n' "$RELEASE_BASE_COMMIT" >&2
  local path still_changed=()
  for path in "${RELEASE_ROLLBACK_PATHS[@]}"; do
    rollback_release_path "$path" || true
  done
  for path in "${RELEASE_ROLLBACK_PATHS[@]}"; do
    release_path_matches_base "$path" || still_changed+=("$path")
  done

  if (( ${#still_changed[@]} > 0 )); then
    printf 'ERROR: rollback failed; these files still differ from %s:\n' "$RELEASE_BASE_COMMIT" >&2
    printf '  %s\n' "${still_changed[@]}" >&2
    printf 'Restore them with `git checkout %s -- <path>` (remove files that commit does not have) before releasing again.\n' \
      "$RELEASE_BASE_COMMIT" >&2
    exit "$RELEASE_ROLLBACK_FAILED_STATUS"
  fi
  printf 'Restored %s to their pre-release state.\n' "${RELEASE_ROLLBACK_PATHS[*]}" >&2
  return $status
}

update_project_versions() {
  local temp="$PROJECT_SPEC.tmp.$$"
  local version_count build_count updated_version_count updated_build_count
  version_count="$(grep -Ec '^[[:space:]]*CFBundleShortVersionString:' "$PROJECT_SPEC" || true)"
  build_count="$(grep -Ec '^[[:space:]]*CFBundleVersion:' "$PROJECT_SPEC" || true)"
  [[ "$version_count" != "0" ]] || die "no CFBundleShortVersionString entries found in $PROJECT_SPEC"
  [[ "$build_count" != "0" ]] || die "no CFBundleVersion entries found in $PROJECT_SPEC"

  sed -E \
    -e "s#^([[:space:]]*CFBundleShortVersionString:)[[:space:]]*\"[^\"]*\"#\1 \"$VERSION\"#" \
    -e "s#^([[:space:]]*CFBundleVersion:)[[:space:]]*\"[^\"]*\"#\1 \"$BUILD_NUMBER\"#" \
    "$PROJECT_SPEC" > "$temp"
  mv "$temp" "$PROJECT_SPEC"

  updated_version_count="$(grep -Ec "^[[:space:]]*CFBundleShortVersionString:[[:space:]]*\"$VERSION\"$" "$PROJECT_SPEC" || true)"
  updated_build_count="$(grep -Ec "^[[:space:]]*CFBundleVersion:[[:space:]]*\"$BUILD_NUMBER\"$" "$PROJECT_SPEC" || true)"
  [[ "$updated_version_count" == "$version_count" ]] || die "not all project version entries were updated"
  [[ "$updated_build_count" == "$build_count" ]] || die "not all project build entries were updated"
}

# The generated Info.plist files hold literal values copied from project.yml,
# not $(MARKETING_VERSION), so the version has to be applied before xcodegen
# runs. Bumping after the build would ship a bundle whose CFBundleVersion is
# older than the appcast advertises, and Sparkle would offer the same update
# forever because the installed build never reaches the advertised version.
apply_release_versions() {
  # Mark the transaction before writing so a validation failure after the
  # first write still restores the clean release tree.
  RELEASE_VERSIONS_APPLIED=1
  update_project_versions
  printf 'Applied version %s, build %s to %s before generating the project.\n' \
    "$VERSION" "$BUILD_NUMBER" "$(basename "$PROJECT_SPEC")"
}

assert_only_version_files_changed() {
  local changed unexpected
  changed="$(git status --porcelain=v1 --untracked-files=all | awk '{ print $2 }')"
  unexpected="$(printf '%s\n' "$changed" | \
    grep -Ev '^(project\.yml|Sources/GUI/Info\.plist|Sources/NetExt/Info\.plist)$' || true)"
  [[ -z "$unexpected" ]] || \
    die "xcodegen changed tracked files beyond the release version bump:"$'\n'"$unexpected"
}

# Checksums come from the files being uploaded, so nobody copies a hash by
# hand into the README or the site again (#370). Check a download with
# `shasum -a 256 -c --ignore-missing SHA256SUMS.txt` in the folder it was saved
# to. They only depend on the disk image and zip, so they are written and
# checked before the release commit: a failure here stops the release before
# anything is tagged or pushed (#376).
write_checksums() {
  local sum_file sum_line name
  : >"$SUMS_PATH"
  for sum_file in "$DMG_PATH" "$ZIP_PATH"; do
    assert_file "$sum_file"
    sum_line="$(shasum -a 256 "$sum_file")" || die "could not compute the SHA-256 of $sum_file"
    [[ "$sum_line" =~ ^[0-9a-f]{64}\  ]] || die "unexpected shasum output for $sum_file"
    printf '%s  %s\n' "${sum_line%% *}" "$(basename "$sum_file")" >>"$SUMS_PATH"
  done

  [[ "$(wc -l <"$SUMS_PATH" | tr -d ' ')" == "2" ]] || die "$SUMS_PATH must list exactly two files"
  for sum_file in "$DMG_PATH" "$ZIP_PATH"; do
    name="$(basename "$sum_file")"
    grep -q "^[0-9a-f]\{64\}  ${name}\$" "$SUMS_PATH" || die "$SUMS_PATH does not list $name"
    ( cd "$(dirname "$sum_file")" && grep "  ${name}\$" "$SUMS_PATH" | shasum -a 256 -c --status ) || \
      die "$SUMS_PATH does not match $name"
  done
  printf 'Wrote %s.\n' "$SUMS_PATH"
}

commit_and_publish() {
  local notes_destination="$ROOT/docs/release-notes/v${VERSION}.md"
  local tag="v${VERSION}"

  # Sparkle names deltas by BUILD number, not marketing version:
  # FreeFirewall40-39.delta patches build 39 up to build 40. Globbing these
  # with "$VERSION" silently matched nothing, so every release published
  # signed delta enclosures whose files were never uploaded and 404'd.
  local assets=("$DMG_PATH" "$ZIP_PATH")
  local delta
  for delta in "$APPCAST_ARCHIVES"/FreeFirewall"${BUILD_NUMBER}"-*.delta; do
    [[ -f "$delta" ]] || continue
    assets+=("$delta")
  done
  assets+=("$SUMS_PATH")

  # Every enclosure the new appcast item advertises must be in the upload set.
  # A feed that points at a file we never attached is indistinguishable from a
  # tampered feed, so refuse to publish rather than ship one.
  local advertised missing=() asset found
  while IFS= read -r advertised; do
    [[ -n "$advertised" ]] || continue
    found=0
    for asset in "${assets[@]}"; do
      [[ "$(basename "$asset")" == "$advertised" ]] && { found=1; break; }
    done
    (( found )) || missing+=("$advertised")
  done < <(grep -o "releases/download/${tag}/[^\"]*" "$BUILD_ROOT/appcast.xml" | sed 's#.*/##' | sort -u)
  (( ${#missing[@]} == 0 )) || \
    die "appcast advertises files that are not being uploaded: ${missing[*]}"
  # This runs before anything is copied, committed, tagged or pushed, so a
  # mismatch leaves the tree for the version trap to restore (#376).

  RELEASE_ROLLBACK_PATHS+=("docs/appcast.xml" "docs/release-notes/v${VERSION}.md")
  mkdir -p "$(dirname "$notes_destination")"
  cp "$NOTES_INPUT" "$notes_destination"
  cp "$BUILD_ROOT/appcast.xml" "$ROOT/docs/appcast.xml"

  local staged_files unexpected
  git add -- "${VERSIONED_TRACKED_PATHS[@]}" "$ROOT/docs/appcast.xml" "$notes_destination"
  git diff --cached --check
  staged_files="$(git diff --cached --name-only)"
  unexpected="$(printf '%s\n' "$staged_files" | grep -Ev '^(project\.yml|Sources/GUI/Info\.plist|Sources/NetExt/Info\.plist|docs/appcast\.xml|docs/release-notes/v[0-9]+\.[0-9]+\.[0-9]+\.md)$' || true)"
  [[ -z "$unexpected" ]] || die "release staged unexpected files:\n$unexpected"
  git diff --cached --quiet && die "release has no staged version, appcast, or notes changes"

  git commit -m "chore(release): FreeFirewall ${VERSION}"
  RELEASE_COMMITTED=1
  git tag -a "$tag" -m "FreeFirewall $VERSION"
  git push origin main
  git push origin "$tag"

  gh release create "$tag" "${assets[@]}" \
    --repo "$REPOSITORY" \
    --verify-tag \
    --title "FreeFirewall $VERSION" \
    --notes-file "$notes_destination"
  RELEASE_PUBLISHED=1

  printf 'Published FreeFirewall %s.\n' "$VERSION"
  printf '  GitHub Release: https://github.com/%s/releases/tag/%s\n' "$REPOSITORY" "$tag"
  printf '  Sparkle feed: %s\n' "$FEED_URL"
}

if [[ "$MODE" == "update-tap" ]]; then
  (( ${#POSITIONALS[@]} == 1 )) && [[ -z "$BUILD_NUMBER" && -z "$NOTES_INPUT" ]] || \
    die "--update-tap takes only VERSION"
  [[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || \
    die "release version must be MAJOR.MINOR.PATCH without leading zeroes: $VERSION"
  require_command gh
  require_homebrew_tap_access
  update_homebrew_tap || die "the Homebrew cask was not bumped to $VERSION"
  exit 0
fi

if [[ "$MODE" == "update-feed-copy" ]]; then
  (( ${#POSITIONALS[@]} == 0 )) && [[ -z "$BUILD_NUMBER" && -z "$NOTES_INPUT" ]] || \
    die "--update-feed-copy takes no arguments"
  require_command gh
  update_feed_copy || die "the feed at $FEED_URL was not updated"
  exit 0
fi

validate_semver_and_build
run_firewall_safety_audit

if [[ "$MODE" == "validate-only" ]]; then
  validate_notes_file_if_present
  require_clean_main_and_pushed
  printf 'Validation-only mode passed. No build, tracked-file mutation, tag, push, or GitHub Release was performed.\n'
  exit 0
fi

if [[ "$MODE" == "dry-run" ]]; then
  printf 'Dry run passed. Would generate %s, build the firewall flavor, notarize it, update the appcast, commit, tag, push, and publish.\n' "$NETEXT_SPEC"
  exit 0
fi

if [[ "$MODE" == "build-only" && -z "$NOTES_INPUT" ]]; then
  # The appcast entry needs notes; a tried build gets a line saying what it is.
  NOTES_INPUT="$(mktemp "${TMPDIR:-/tmp}/freefirewall-build-only-notes.XXXXXX")"
  printf 'Test build %s (%s), not a release.\n' "$VERSION" "$BUILD_NUMBER" > "$NOTES_INPUT"
fi
validate_notes_file
require_clean_main_and_pushed
require_release_tooling

# Validation-only and dry-run return above, before this transaction trap or any
# release mutation is installed. The trap restores version inputs on failures
# until GitHub confirms that the release exists.
RELEASE_BASE_COMMIT="$(git rev-parse --verify HEAD)"
trap restore_versioned_paths_on_failure EXIT
apply_release_versions

rm -rf "$BUILD_ROOT"
mkdir -p "$BUILD_ROOT"
printf 'Generating the firewall Xcode project from %s...\n' "$NETEXT_SPEC"
xcodegen generate --spec "$NETEXT_SPEC"

# xcodegen writes the generated project and netext entitlements, both ignored.
# It may update the tracked Info.plist files from project.yml, but no other
# tracked source or release input may change before artifacts pass.
assert_only_version_files_changed

XCODEBUILD_LOG="$BUILD_ROOT/xcodebuild.log"
printf 'Building universal Release FreeFirewall with Developer ID and both profiles...\n'
if ! xcodebuild \
  -project "$PROJECT_FILE" \
  -scheme FreeFirewall \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath "$DERIVED_DATA" \
  ARCHS='arm64 x86_64' \
  ONLY_ACTIVE_ARCH=NO \
  MARKETING_VERSION="$VERSION" \
  CURRENT_PROJECT_VERSION="$BUILD_NUMBER" \
  CODE_SIGN_STYLE=Manual \
  CODE_SIGN_IDENTITY="$SIGN_ID" \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO \
  OTHER_CODE_SIGN_FLAGS='--timestamp --options=runtime' \
  clean build > "$XCODEBUILD_LOG" 2>&1; then
  tail -100 "$XCODEBUILD_LOG" >&2 || true
  die "xcodebuild failed"
fi

assert_file "$APP_BUNDLE"
sign_nested_code
verify_app_bundle
notarize_app

mkdir -p "$APPCAST_ARCHIVES"
rm -f "$ZIP_PATH"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"
make_and_notarize_dmg

generator="$(sparkle_tool)"
generate_appcast "$generator"

if [[ "$MODE" == "build-only" ]]; then
  # The archive and its deltas leave the archive folder, so the real release
  # builds its own and never reuses one from a build that was only tried.
  for artifact in "$ZIP_PATH" "$APPCAST_ARCHIVES"/FreeFirewall"${BUILD_NUMBER}"-*.delta \
                  "$APPCAST_ARCHIVES/FreeFirewall-${VERSION}.txt"; do
    [[ -e "$artifact" ]] && mv -f -- "$artifact" "$BUILD_ROOT/"
  done
  for path in "${RELEASE_ROLLBACK_PATHS[@]}"; do
    rollback_release_path "$path" || die "could not put $path back; restore it with git checkout $RELEASE_BASE_COMMIT -- $path"
  done
  printf 'Build only: nothing was committed, tagged, pushed or published.\n'
  printf '  Disk image: %s\n  Sparkle archive and deltas: %s\n  Appcast for this build: %s\n' \
    "$DMG_PATH" "$BUILD_ROOT" "$BUILD_ROOT/appcast.xml"
  exit 0
fi

write_checksums
commit_and_publish

# The release is public at this point. A failed tap bump must not look like a
# failed release, so it only warns and says how to finish it.
if ! update_homebrew_tap; then
  printf 'WARNING: FreeFirewall %s is released, but the Homebrew cask still points at the previous version.\n' "$VERSION" >&2
  printf '         Finish it with: Scripts/release.sh --update-tap %s\n' "$VERSION" >&2
fi

# Without this, installed copies don't see the release, so it is loud, but
# like the tap it doesn't undo a release that is already public.
if ! update_feed_copy; then
  printf 'WARNING: FreeFirewall %s is released, but installed copies read %s and it does not list it yet.\n' "$VERSION" "$FEED_URL" >&2
  printf '         Finish it with: Scripts/release.sh --update-feed-copy\n' >&2
  exit 1
fi
