#!/usr/bin/env bash
# Remove the pre-FreeFirewall installation without touching FreeFirewall state.
set -euo pipefail

readonly TEAM_ID="BHAF4L4726"
readonly OLD_APP_BUNDLE_ID="io.isaaclins.puresnitch"
readonly OLD_NETEXT_BUNDLE_ID="io.isaaclins.puresnitch.netext"
readonly OLD_HELPER_LABEL="io.isaaclins.puresnitch.helper"

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

# Scripts/test_uninstall_puresnitch.sh runs this script against a fake root
# with stub tools. Outside a test root every path and tool is the real one.
TEST_ROOT="${PURESNITCH_UNINSTALL_TEST_ROOT:-}"
if [[ -n "$TEST_ROOT" ]]; then
  [[ "$TEST_ROOT" == /* && "$TEST_ROOT" != */ && -d "$TEST_ROOT" ]] \
    || die "the test root must be an existing absolute directory without a trailing slash: $TEST_ROOT"
  case "$TEST_ROOT" in
    /|/Applications|/Library|/System|/usr|/bin|/sbin|/etc|/var|/Users|/opt|/private)
      die "refusing a system path as the test root: $TEST_ROOT"
      ;;
  esac
  LAUNCHCTL="${PURESNITCH_LAUNCHCTL:-launchctl}"
  SYSTEMEXTENSIONSCTL="${PURESNITCH_SYSTEMEXTENSIONSCTL:-systemextensionsctl}"
  CONFIRM_DELAY=0
else
  LAUNCHCTL="launchctl"
  SYSTEMEXTENSIONSCTL="systemextensionsctl"
  CONFIRM_DELAY=1
fi
readonly TEST_ROOT LAUNCHCTL SYSTEMEXTENSIONSCTL CONFIRM_DELAY

readonly OLD_APP="${TEST_ROOT}/Applications/PureSnitch.app"
readonly OLD_DAEMON_PLIST="${TEST_ROOT}/Library/LaunchDaemons/${OLD_HELPER_LABEL}.plist"

if [[ -z "${HOME:-}" || "${HOME:-}" != /* ]]; then
  printf 'ERROR: HOME must be a non-empty absolute path.\n' >&2
  exit 1
fi

readonly OLD_USER_SUPPORT="${HOME}/Library/Application Support/PureSnitch"
readonly OLD_APP_GROUP="BHAF4L4726.io.isaaclins.puresnitch"
readonly OLD_APP_GROUP_PATH="${HOME}/Library/Group Containers/${OLD_APP_GROUP}"

remove_user_data=0

usage() {
  cat <<'EOF'
Usage: Scripts/uninstall_puresnitch.sh [--remove-user-data]

Deactivates the old PureSnitch system extension, unloads its helper daemon,
and removes /Applications/PureSnitch.app. Legacy user data and the old app
 group are reported but retained unless --remove-user-data is supplied.

The script never modifies FreeFirewall bundles, identifiers, app-group data,
or Application Support directories.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --remove-user-data)
      remove_user_data=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

if [[ -n "$TEST_ROOT" ]] || (( EUID == 0 )); then
  run_privileged() {
    "$@"
  }
else
  run_privileged() {
    sudo "$@"
  }
fi

assert_old_path() {
  local path="$1"
  [[ -n "$path" ]] || die "refusing to operate on an empty path"
  case "$path" in
    *io.isaaclins.freesnitch*|*FreeFirewall*)
      die "refusing to touch a FreeFirewall path: $path"
      ;;
  esac
  case "$path" in
    "$OLD_APP"|"$OLD_DAEMON_PLIST"|"$OLD_USER_SUPPORT"|"$OLD_APP_GROUP_PATH")
      ;;
    *)
      die "refusing to operate on an unexpected path: $path"
      ;;
  esac
}

report_path() {
  local path="$1"
  assert_old_path "$path"
  if [[ -e "$path" || -L "$path" ]]; then
    printf 'Legacy data found at %s\n' "$path"
    du -sh -- "$path" 2>/dev/null || true
  else
    printf 'Legacy path is not present: %s\n' "$path"
  fi
}

# The legacy user-data paths are built from HOME, and the folders between HOME
# and each leaf belong to the user, so one of them can be a symlink to a
# folder outside the home (#275). Deleting through it as root would remove
# whatever it points to. The parent is resolved to its real location and must
# be exactly where it would be inside the real home; the leaf itself must not
# be a symlink either. The removal then uses the resolved path, never the
# literal one, so it deletes only what was checked.
LEGACY_REMOVAL_PATH=""
resolve_home_child() {
  local path="$1" relative_parent="$2"
  local parent home_real parent_real leaf
  LEGACY_REMOVAL_PATH=""
  parent="${path%/*}"
  leaf="${path##*/}"
  [[ "$parent" == "${HOME}${relative_parent}" && -n "$leaf" && "$leaf" != "." && "$leaf" != ".." ]] \
    || die "refusing to operate on an unexpected path: $path"
  home_real="$(cd -P -- "$HOME" 2>/dev/null && pwd -P)" \
    || die "could not resolve the home folder $HOME, so $path was left in place"
  [[ "$home_real" == /* && "$home_real" != "/" ]] \
    || die "the home folder $HOME resolves to $home_real, so $path was left in place"
  parent_real="$(cd -P -- "$parent" 2>/dev/null && pwd -P)" \
    || die "could not resolve $parent, so $path was left in place"
  if [[ "$parent_real" != "${home_real}${relative_parent}" ]]; then
    die "refusing to remove $path: $parent resolves to $parent_real, outside ${home_real}${relative_parent}. A folder on the way is a symlink; the legacy data was left in place."
  fi
  if [[ -L "$parent_real/$leaf" ]]; then
    die "refusing to remove $path: it is a symlink. Remove the link yourself if you do not need it; the legacy data was left in place."
  fi
  LEGACY_REMOVAL_PATH="$parent_real/$leaf"
}

remove_directory() {
  local path="$1" relative_parent="$2"
  assert_old_path "$path"
  if [[ -e "$path" || -L "$path" ]]; then
    resolve_home_child "$path" "$relative_parent"
    printf 'Removing legacy directory %s\n' "$path"
    run_privileged rm -rf -- "$LEGACY_REMOVAL_PATH"
  else
    printf 'Legacy directory already absent: %s\n' "$path"
  fi
}

printf 'Removing the pre-FreeFirewall installation only.\n'
printf 'FreeFirewall paths are never modified by this script.\n'

if command -v "$SYSTEMEXTENSIONSCTL" >/dev/null 2>&1; then
  printf 'Requesting uninstall of system extension %s.\n' "$OLD_NETEXT_BUNDLE_ID"
  # The answer decides what is said: only systemextensionsctl's own words
  # name SIP as the cause. Any other failure is shown as it came back, with its
  # exit status, and its cause is called unknown (#261).
  sysext_status=0
  sysext_output="$(run_privileged "$SYSTEMEXTENSIONSCTL" uninstall "$TEAM_ID" "$OLD_NETEXT_BUNDLE_ID" 2>&1)" || sysext_status=$?
  if (( sysext_status == 0 )); then
    printf 'Uninstall request accepted for %s; removal is not complete yet.\n' "$OLD_NETEXT_BUNDLE_ID"
  else
    if [[ "$sysext_output" == *"System Integrity Protection"* ]]; then
      printf 'systemextensionsctl refused because System Integrity Protection is enabled; this is expected on a normal macOS installation.\n'
    else
      printf 'systemextensionsctl could not uninstall %s (exit status %d); the cause is unknown.\n' "$OLD_NETEXT_BUNDLE_ID" "$sysext_status"
      if [[ -n "$sysext_output" ]]; then
        printf 'systemextensionsctl said:\n'
        printf '%s\n' "$sysext_output" | sed 's/^/  /'
      else
        printf 'systemextensionsctl printed nothing.\n'
      fi
    fi
    printf 'After the containing app is deleted, macOS removes the orphaned system extension, typically completing on reboot.\n'
    printf 'You can also remove it under System Settings > General > Login Items and Extensions > Network Extensions.\n'
  fi
  printf 'A reboot is required to finish system extension removal; this script does not reboot.\n'
else
  printf 'systemextensionsctl is unavailable; no system extension was changed.\n'
fi

# What launchd says about the old helper right now: loaded, absent, or unknown
# when launchctl could not be asked or gave an answer that says neither.
HELPER_STATE=""
read_helper_state() {
  HELPER_STATE="unknown"
  command -v "$LAUNCHCTL" >/dev/null 2>&1 || return 0
  local output status
  set +e
  output="$(run_privileged "$LAUNCHCTL" print "system/${OLD_HELPER_LABEL}" 2>&1)"
  status=$?
  set -e
  if (( status == 0 )); then
    HELPER_STATE="loaded"
  elif (( status == 113 )) || [[ "$output" == *"Could not find service"* ]]; then
    HELPER_STATE="absent"
  fi
}

# The plist and the app are what a user needs to find and stop a running root
# daemon, so neither is removed until launchd confirms the helper is gone
# (#262). A bootout can take a moment to finish, so a loaded answer is asked
# again a few times; an unknown answer is never taken as stopped.
require_helper_stopped() {
  local attempt
  for attempt in 1 2 3 4 5; do
    read_helper_state
    [[ "$HELPER_STATE" == "loaded" ]] || break
    if (( attempt < 5 )); then
      sleep "$CONFIRM_DELAY"
    fi
  done
  case "$HELPER_STATE" in
    absent)
      printf 'Confirmed LaunchDaemon %s is not loaded.\n' "$OLD_HELPER_LABEL"
      ;;
    loaded)
      die "LaunchDaemon ${OLD_HELPER_LABEL} is still loaded, so ${OLD_DAEMON_PLIST} and ${OLD_APP} were left in place. Stop it with 'sudo launchctl bootout system/${OLD_HELPER_LABEL}', check that 'sudo launchctl print system/${OLD_HELPER_LABEL}' says it could not find the service, then run this script again."
      ;;
    *)
      die "could not confirm that LaunchDaemon ${OLD_HELPER_LABEL} is stopped, so ${OLD_DAEMON_PLIST} and ${OLD_APP} were left in place. Check with 'sudo launchctl print system/${OLD_HELPER_LABEL}'. If it is still listed, stop it with 'sudo launchctl bootout system/${OLD_HELPER_LABEL}'. Once print says it could not find the service, run this script again."
      ;;
  esac
}

assert_old_path "$OLD_DAEMON_PLIST"
printf 'Unloading LaunchDaemon %s.\n' "$OLD_HELPER_LABEL"
if run_privileged "$LAUNCHCTL" bootout system "$OLD_DAEMON_PLIST"; then
  printf 'launchctl accepted the unload from the plist.\n'
elif run_privileged "$LAUNCHCTL" bootout "system/${OLD_HELPER_LABEL}"; then
  printf 'launchctl accepted the unload by label.\n'
else
  printf 'launchctl did not unload the LaunchDaemon; checking whether it is loaded at all.\n'
fi
require_helper_stopped
if [[ -e "$OLD_DAEMON_PLIST" || -L "$OLD_DAEMON_PLIST" ]]; then
  run_privileged rm -f -- "$OLD_DAEMON_PLIST"
  printf 'Removed %s.\n' "$OLD_DAEMON_PLIST"
else
  printf 'Legacy LaunchDaemon plist is already absent: %s\n' "$OLD_DAEMON_PLIST"
fi

assert_old_path "$OLD_APP"
if [[ -e "$OLD_APP" || -L "$OLD_APP" ]]; then
  printf 'Removing %s.\n' "$OLD_APP"
  run_privileged rm -rf -- "$OLD_APP"
else
  printf 'Legacy application is already absent: %s\n' "$OLD_APP"
fi

report_path "$OLD_USER_SUPPORT"
report_path "$OLD_APP_GROUP_PATH"
if (( remove_user_data == 1 )); then
  # Both paths are checked before either is removed, so a refusal never
  # leaves the legacy data half deleted.
  if [[ -e "$OLD_USER_SUPPORT" || -L "$OLD_USER_SUPPORT" ]]; then
    resolve_home_child "$OLD_USER_SUPPORT" "/Library/Application Support"
  fi
  if [[ -e "$OLD_APP_GROUP_PATH" || -L "$OLD_APP_GROUP_PATH" ]]; then
    resolve_home_child "$OLD_APP_GROUP_PATH" "/Library/Group Containers"
  fi
  remove_directory "$OLD_USER_SUPPORT" "/Library/Application Support"
  remove_directory "$OLD_APP_GROUP_PATH" "/Library/Group Containers"
else
  printf 'Leaving legacy user data untouched. Pass --remove-user-data to remove only the two reported paths.\n'
fi

printf 'The legacy PF anchor name puresnitch is intentionally not modified; FreeFirewall reuses it so active firewall rules are not stranded.\n'
printf 'Migration complete. Reboot if macOS reports that system extension removal is pending.\n'
