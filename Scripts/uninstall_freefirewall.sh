#!/usr/bin/env bash
# Remove the current FreeFirewall installation without touching legacy PureSnitch data.
#
# This script finishes an uninstall; it cannot start one. Under System
# Integrity Protection, which is the default, `systemextensionsctl uninstall`
# refuses to run even as root, so the app itself is the only component macOS
# lets deactivate the system extension. Do that first in FreeFirewall under
# Settings > Uninstall, then run this.
#
# Everything here is a deliberate, user-initiated teardown. Nothing in this
# script is a repair path: it is never correct to run any of it to fix a
# misbehaving helper (see #24, where unregistering the helper as a repair
# removed the service).
set -euo pipefail

# Test seam. Scripts/test_uninstall_safety.sh sources this file with a fake
# root so the guards can be exercised without ever touching the real
# /Applications, /Library, launchd, or pf. The overrides below are honoured
# only when that fake root is set, so a stray environment variable cannot
# redirect pfctl or launchctl during a real uninstall.
readonly TEST_ROOT="${FREESNITCH_UNINSTALL_TEST_ROOT:-}"
SCRIPT_PATH="$(CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd)/$(basename "${BASH_SOURCE[0]}")"
readonly SCRIPT_PATH

readonly TEAM_ID="BHAF4L4726"
readonly APP_BUNDLE_ID="io.isaaclins.freesnitch"
readonly NETEXT_BUNDLE_ID="io.isaaclins.freesnitch.netext"
readonly HELPER_LABEL="io.isaaclins.freesnitch.helper"
readonly APP="${TEST_ROOT}/Applications/FreeFirewall.app"
# The app's name before the rename (#812). FreeFirewall renames itself after
# an update from FreeSnitch; this is still there when that rename could not
# happen, and the helper then runs from it.
readonly LEGACY_APP="${TEST_ROOT}/Applications/FreeSnitch.app"
readonly SUPPORT="${TEST_ROOT}/Library/Application Support/FreeSnitch"
readonly INSIGHTS="${SUPPORT}/Insights"
readonly DATABASE="${SUPPORT}/freesnitch.sqlite"
# SQLite keeps recent writes beside the database in WAL mode (RuleStore turns
# it on), and a rollback journal can be left by an interrupted write. They hold
# policy records too, so removing the database removes them with it (#237).
readonly DATABASE_WAL="${DATABASE}-wal"
readonly DATABASE_SHM="${DATABASE}-shm"
readonly DATABASE_JOURNAL="${DATABASE}-journal"
readonly HELPER_PLIST="${APP}/Contents/Library/LaunchDaemons/${HELPER_LABEL}.plist"
readonly LEGACY_HELPER_PLIST="${LEGACY_APP}/Contents/Library/LaunchDaemons/${HELPER_LABEL}.plist"
readonly PF_ANCHOR="${TEST_ROOT}/etc/pf.anchors/puresnitch"
# The `freefirewall` command link Settings > Command Line installs (#423), and
# the one target it may point at.
readonly COMMAND_LINK="${TEST_ROOT}/usr/local/bin/freefirewall"
readonly COMMAND_TARGET="/Applications/FreeFirewall.app/Contents/Helpers/freefirewall"
# The link Install Command made before the rename, and its target.
readonly LEGACY_COMMAND_LINK="${TEST_ROOT}/usr/local/bin/freesnitch"
readonly LEGACY_COMMAND_TARGET="/Applications/FreeSnitch.app/Contents/Helpers/freesnitch"
# What the Mac's DNS settings were before "Use FreeFirewall for this Mac's DNS"
# pointed them at the proxy (#160). The helper puts them back itself when it is
# stopped; this file is only still here when it could not.
readonly SYSTEM_DNS_BACKUP="${SUPPORT}/system-dns-backup.json"

assume_yes=0
remove_database=0

usage() {
  cat <<'EOF'
Usage: Scripts/uninstall_freefirewall.sh [--yes] [--remove-database]

Finishes a FreeFirewall uninstall: flushes the reused puresnitch PF anchor,
removes the FreeFirewall app and the root Insights data, and leaves the legacy
PureSnitch user data untouched. It needs root: run it with sudo, or it asks
for your password once before it starts.

Deactivate the system extension FIRST, in FreeFirewall under Settings >
Uninstall. `systemextensionsctl uninstall` cannot do it while System Integrity
Protection is enabled, which is the default, so this script refuses to remove
the app while macOS still holds a record for the extension. Deactivation
usually completes only after a restart.

  --yes                Do not prompt for confirmation.
  --remove-database    Also delete freesnitch.sqlite (and its -wal, -shm and
                       -journal files), which holds your rules,
                       profiles and blocklists and the record of every
                       connection FreeFirewall has seen. It can exceed 300 MB. Without
                       this flag the database is kept and a later reinstall
                       picks it up again.

The puresnitch anchor file is intentionally retained empty because pf.conf
still references that established anchor. This avoids stranding a live PF
configuration. Refuse the uninstall if the anchor cannot be flushed safely.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf '%s\n' "$*"
}

# A fake root must be an obviously disposable absolute directory. Anything that
# could resolve to a real system location is refused before a single path is
# derived from it.
assert_test_root() {
  local root="$1"
  [[ "$root" == /* ]] || die "the test root must be an absolute path: $root"
  [[ "$root" != */ ]] || die "the test root must not end in a slash: $root"
  [[ -d "$root" ]] || die "the test root does not exist: $root"
  case "$root" in
    /|/Applications|/Library|/System|/usr|/bin|/sbin|/etc|/var|/Users|/opt|/private)
      die "refusing a system path as the test root: $root"
      ;;
  esac
  [[ "$root" == */* && "${root#/}" == */* ]] || die "refusing a top-level test root: $root"
}

if [[ -n "$TEST_ROOT" ]]; then
  assert_test_root "$TEST_ROOT"
  PFCTL="${FREESNITCH_PFCTL:-/sbin/pfctl}"
  SYSTEMEXTENSIONSCTL="${FREESNITCH_SYSTEMEXTENSIONSCTL:-systemextensionsctl}"
  LAUNCHCTL="${FREESNITCH_LAUNCHCTL:-launchctl}"
  CSRUTIL="${FREESNITCH_CSRUTIL:-csrutil}"
  NETWORKSETUP="${FREESNITCH_NETWORKSETUP:-/usr/sbin/networksetup}"
  # Escalation is off in a test root unless a test passes a sudo stub, and
  # the user id it sees can be faked so that stub is reachable as non-root.
  SUDO="${FREESNITCH_SUDO:-}"
  CURRENT_UID="${FREESNITCH_UNINSTALL_TEST_EUID:-$EUID}"
else
  PFCTL="/sbin/pfctl"
  SYSTEMEXTENSIONSCTL="systemextensionsctl"
  LAUNCHCTL="launchctl"
  CSRUTIL="csrutil"
  NETWORKSETUP="/usr/sbin/networksetup"
  SUDO="sudo"
  CURRENT_UID="$EUID"
fi
readonly PFCTL SYSTEMEXTENSIONSCTL LAUNCHCTL CSRUTIL NETWORKSETUP SUDO CURRENT_UID

parse_arguments() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --yes)
        assume_yes=1
        shift
        ;;
      --remove-database)
        remove_database=1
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
}

confirm() {
  (( assume_yes == 0 )) || return 0
  if (( remove_database == 1 )); then
    printf 'This removes the FreeFirewall app, the root Insights data, AND %s with all your rules. Continue? [y/N] ' "$DATABASE"
  else
    printf 'This removes the FreeFirewall app and root Insights data. %s is kept. Continue? [y/N] ' "$DATABASE"
  fi
  read -r answer
  [[ "$answer" == "y" || "$answer" == "Y" ]] || { log 'Uninstall cancelled.'; exit 0; }
}

# The script runs as root from start to end (see require_root), so privileged
# steps run directly. In a test root nothing may escalate either: a guard test
# must never be able to ask the real system for privileges.
run_privileged() { "$@"; }

# /Library/Application Support/FreeSnitch is root only (0700). Run as another
# user, every test for a file in it reads "absent", so removing Insights or the
# database was skipped and still reported as done (#802). Get root once, before
# the first check, by running this script again through sudo. Cancelling the
# password prompt stops the uninstall before anything was touched.
require_root() {
  (( CURRENT_UID == 0 )) && return 0
  [[ -n "$SUDO" ]] || return 0
  log "FreeFirewall's data folder can only be read by root, so this runs itself again as root through sudo."
  exec "$SUDO" -- /bin/bash "$SCRIPT_PATH" "$@"
}

assert_exact_path() {
  local path="$1"
  [[ -n "$path" && "$path" == /* ]] || die "refusing a non-absolute path: $path"
  case "$path" in
    "$APP"|"$LEGACY_APP"|"$LEGACY_COMMAND_LINK"|"$SUPPORT"|"$INSIGHTS"|"$DATABASE"|"$DATABASE_WAL"|"$DATABASE_SHM"|"$DATABASE_JOURNAL"|"$HELPER_PLIST"|"$LEGACY_HELPER_PLIST"|"$PF_ANCHOR"|"$COMMAND_LINK"|"$SYSTEM_DNS_BACKUP") ;;
    *) die "refusing an unexpected uninstall path: $path" ;;
  esac
}

# Keep the guard literal and separate from the variable names. This makes a
# future path edit fail closed rather than broadening rm -rf accidentally. Each
# path is compared with the test root stripped, so with no test root these are
# the same literal assertions as before.
assert_fixed_paths() {
  [[ "${APP#"$TEST_ROOT"}" == "/Applications/FreeFirewall.app" ]] || die "FreeFirewall app guard changed"
  [[ "${LEGACY_APP#"$TEST_ROOT"}" == "/Applications/FreeSnitch.app" ]] || die "FreeSnitch app guard changed"
  [[ "${SUPPORT#"$TEST_ROOT"}" == "/Library/Application Support/FreeSnitch" ]] || die "FreeFirewall support guard changed"
  [[ "${INSIGHTS#"$TEST_ROOT"}" == "/Library/Application Support/FreeSnitch/Insights" ]] || die "Insights guard changed"
  [[ "${DATABASE#"$TEST_ROOT"}" == "/Library/Application Support/FreeSnitch/freesnitch.sqlite" ]] || die "policy database guard changed"
  [[ "${HELPER_PLIST#"$TEST_ROOT"}" == "/Applications/FreeFirewall.app/Contents/Library/LaunchDaemons/io.isaaclins.freesnitch.helper.plist" ]] || die "helper plist guard changed"
  [[ "${LEGACY_HELPER_PLIST#"$TEST_ROOT"}" == "/Applications/FreeSnitch.app/Contents/Library/LaunchDaemons/io.isaaclins.freesnitch.helper.plist" ]] || die "old helper plist guard changed"
  [[ "${PF_ANCHOR#"$TEST_ROOT"}" == "/etc/pf.anchors/puresnitch" ]] || die "PF anchor guard changed"
  [[ "${COMMAND_LINK#"$TEST_ROOT"}" == "/usr/local/bin/freefirewall" ]] || die "command link guard changed"
  [[ "${SYSTEM_DNS_BACKUP#"$TEST_ROOT"}" == "/Library/Application Support/FreeSnitch/system-dns-backup.json" ]] || die "DNS backup guard changed"
  [[ "$COMMAND_TARGET" == "/Applications/FreeFirewall.app/Contents/Helpers/freefirewall" ]] || die "command target guard changed"
  [[ "${LEGACY_COMMAND_LINK#"$TEST_ROOT"}" == "/usr/local/bin/freesnitch" ]] || die "old command link guard changed"
  [[ "$LEGACY_COMMAND_TARGET" == "/Applications/FreeSnitch.app/Contents/Helpers/freesnitch" ]] || die "old command target guard changed"
  [[ "$APP_BUNDLE_ID" == "io.isaaclins.freesnitch" && "$NETEXT_BUNDLE_ID" == "io.isaaclins.freesnitch.netext" ]] || die "bundle identifier guard changed"
  [[ "$HELPER_LABEL" == "io.isaaclins.freesnitch.helper" ]] || die "helper label guard changed"
  [[ "$TEAM_ID" == "BHAF4L4726" ]] || die "team identifier guard changed"
}

safe_remove_directory() {
  local path="$1"
  assert_exact_path "$path"
  [[ "$path" == "$INSIGHTS" || "$path" == "$APP" || "$path" == "$LEGACY_APP" ]] || die "refusing to remove a non-removable path: $path"
  [[ -L "$path" ]] && die "refusing to remove a symlink: $path"
  if [[ -e "$path" ]]; then
    run_privileged rm -rf -- "$path"
    log "Removed $path"
  else
    log "Path already absent: $path"
  fi
}

# The database and every SQLite companion file of it. All are checked before
# any is removed, so a refusal never leaves the database half deleted.
safe_remove_database() {
  local path
  local -a paths=("$DATABASE" "$DATABASE_WAL" "$DATABASE_SHM" "$DATABASE_JOURNAL")
  for path in "${paths[@]}"; do
    assert_exact_path "$path"
    [[ "$path" == "$DATABASE"* ]] || die "refusing to remove a non-removable path: $path"
    [[ -L "$path" ]] && die "refusing to remove a symlink: $path"
  done
  if [[ -e "$DATABASE" ]]; then
    run_privileged rm -f -- "$DATABASE"
    log "Removed $DATABASE"
  else
    log "Path already absent: $DATABASE"
  fi
  for path in "$DATABASE_WAL" "$DATABASE_SHM" "$DATABASE_JOURNAL"; do
    if [[ -e "$path" ]]; then
      run_privileged rm -f -- "$path"
      log "Removed $path"
    fi
  done
}

# Only a symlink to the tool inside the app is FreeFirewall's. Anything else at
# that path, a file or a link elsewhere, is the user's and stays.
remove_command_link() {
  local path="$1" target="$2"
  assert_exact_path "$path"
  if [[ -L "$path" && "$(readlink "$path")" == "$target" ]]; then
    run_privileged rm -f -- "$path"
    log "Removed $path"
  elif [[ -e "$path" || -L "$path" ]]; then
    log "Left $path alone: it is not FreeFirewall's command link."
  fi
}

sip_enabled() {
  command -v "$CSRUTIL" >/dev/null 2>&1 || return 1
  local status
  status="$("$CSRUTIL" status 2>/dev/null || true)"
  [[ "$status" == *"status: enabled"* ]]
}

# Ask macOS, do not infer. The answer is one of three, in EXTENSION_STATE:
#   present  macOS lists the extension and it still runs
#   absent   macOS gave a real listing and the extension is not running in it
#   unknown  the listing failed or was not a listing at all (empty, cut off,
#            an error message); EXTENSION_QUERY_ERROR says what came back
# Only "absent" lets the uninstall go on: a query that failed is not evidence
# that the extension is gone (#260).
#
# The same rule as the app (#391): an entry still runs unless macOS is
# uninstalling it ("terminated waiting to uninstall on reboot") or it is not
# enabled (an empty first column; enabled ones are marked "*"). Anything else,
# known state or not, counts as still running.
EXTENSION_STATE=""
EXTENSION_QUERY_ERROR=""
read_extension_state() {
  EXTENSION_STATE="unknown"
  EXTENSION_QUERY_ERROR=""
  local listing errors_file errors status=0 line
  errors_file="$(mktemp "${TMPDIR:-/tmp}/freesnitch-sysext.XXXXXX")" || {
    EXTENSION_QUERY_ERROR="could not create a temporary file to capture '$SYSTEMEXTENSIONSCTL list' errors"
    return 0
  }
  listing="$("$SYSTEMEXTENSIONSCTL" list 2>"$errors_file")" || status=$?
  errors="$(cat "$errors_file" 2>/dev/null || true)"
  rm -f -- "$errors_file"

  if (( status != 0 )); then
    EXTENSION_QUERY_ERROR="'$SYSTEMEXTENSIONSCTL list' failed with exit status $status"
    [[ -n "$errors" ]] && EXTENSION_QUERY_ERROR+=": $errors"
    return 0
  fi
  # A real listing always starts its report with "N extension(s)", even when
  # there are none ("0 extension(s)" on macOS 27). Without it, an empty or
  # garbled answer would read as "not listed". Surrounding whitespace is
  # tolerated so a formatting change alone cannot block every uninstall.
  if ! grep -Eq '^[[:space:]]*[0-9]+[[:space:]]+extension\(s\)[[:space:]]*$' <<<"$listing"; then
    EXTENSION_QUERY_ERROR="'$SYSTEMEXTENSIONSCTL list' did not return an extension listing"
    if [[ -n "$errors" ]]; then
      EXTENSION_QUERY_ERROR+=": $errors"
    elif [[ -z "$listing" ]]; then
      EXTENSION_QUERY_ERROR+=" (no output)"
    fi
    return 0
  fi

  while IFS= read -r line; do
    [[ "$line" == *"$NETEXT_BUNDLE_ID"* ]] || continue
    [[ "$line" == *"uninstall"* ]] && continue
    [[ "$line" == $'\t'* ]] && continue
    EXTENSION_STATE="present"
    return 0
  done <<<"$listing"
  EXTENSION_STATE="absent"
}

# Best effort only, and it never claims the extension was removed. Under SIP
# this cannot work at all, which is precisely why the app owns deactivation.
attempt_extension_deactivation() {
  if ! command -v "$SYSTEMEXTENSIONSCTL" >/dev/null 2>&1; then
    log "systemextensionsctl is unavailable, so the system extension state cannot be read here."
    return 0
  fi

  if sip_enabled; then
    log "System Integrity Protection is enabled, so systemextensionsctl cannot uninstall $NETEXT_BUNDLE_ID. Deactivate it in FreeFirewall under Settings > Uninstall; the app is the only component macOS permits to do this."
    return 0
  fi

  local output
  output="$(run_privileged "$SYSTEMEXTENSIONSCTL" uninstall "$TEAM_ID" "$NETEXT_BUNDLE_ID" 2>&1 || true)"
  if [[ "$output" == *"System Integrity Protection"* ]]; then
    log "systemextensionsctl refused: System Integrity Protection is enabled. Nothing was deactivated. Deactivate the extension in FreeFirewall under Settings > Uninstall."
    return 0
  fi
  log "Asked systemextensionsctl to deactivate $NETEXT_BUNDLE_ID. Whether the record is gone is verified below, not assumed."
}

require_extension_unregistered() {
  if ! command -v "$SYSTEMEXTENSIONSCTL" >/dev/null 2>&1; then
    die "cannot verify whether $NETEXT_BUNDLE_ID is still registered, so the app is left in place. Removing it now could strand an extension record whose bundle is gone."
  fi
  read_extension_state
  case "$EXTENSION_STATE" in
    absent) ;;
    present)
      die "macOS still holds a record for $NETEXT_BUNDLE_ID, so the app is left in place. Removing it now would strand an extension whose bundle is gone. Uninstall from FreeFirewall under Settings > Uninstall instead."
      ;;
    *)
      die "could not read the system extension state, so the app is left in place and nothing was removed. ${EXTENSION_QUERY_ERROR:-the query gave no answer}. Run 'systemextensionsctl list' to check that $NETEXT_BUNDLE_ID is gone, then rerun this script."
      ;;
  esac
  log "$NETEXT_BUNDLE_ID is not running any more."
}

# A deliberate uninstall may stop the service the user asked to remove. This is
# NOT the repair path and must never be reused as one: #24 exists because
# removing the service to fix something removed the service.
deactivate_helper_for_uninstall() {
  command -v "$LAUNCHCTL" >/dev/null 2>&1 || return 0
  local plist="$HELPER_PLIST"
  [[ -e "$plist" ]] || plist="$LEGACY_HELPER_PLIST"
  [[ -e "$plist" ]] || return 0
  if run_privileged "$LAUNCHCTL" bootout system "$plist" >/dev/null 2>&1; then
    log "Stopped helper $HELPER_LABEL as part of this uninstall."
  elif run_privileged "$LAUNCHCTL" bootout "system/${HELPER_LABEL}" >/dev/null 2>&1; then
    log "Stopped helper $HELPER_LABEL by label as part of this uninstall."
  else
    log "Helper was not running, or launchctl could not stop it."
  fi
}

# Puts back the DNS servers "Use FreeFirewall for this Mac's DNS" saved (#160),
# for each service that still points at the proxy. A service the user set to
# something else meanwhile keeps that. Once the helper is stopped nothing
# answers on 127.0.0.1, so a Mac left pointing there could not look up names.
restore_system_dns() {
  assert_exact_path "$SYSTEM_DNS_BACKUP"
  [[ -e "$SYSTEM_DNS_BACKUP" || -L "$SYSTEM_DNS_BACKUP" ]] || return 0
  [[ -f "$SYSTEM_DNS_BACKUP" && ! -L "$SYSTEM_DNS_BACKUP" ]] || die "refusing to read $SYSTEM_DNS_BACKUP: it is not a regular file"
  local count i j name current server_count
  local -a servers
  count="$(/usr/bin/plutil -extract services raw -o - "$SYSTEM_DNS_BACKUP" 2>/dev/null)" \
    || die "could not read $SYSTEM_DNS_BACKUP. Check System Settings > Network > Details > DNS for each network, set any DNS server of 127.0.0.1 back, then remove that file and rerun this script."
  for (( i = 0; i < count; i++ )); do
    name="$(/usr/bin/plutil -extract "services.$i.name" raw -o - "$SYSTEM_DNS_BACKUP")"
    current="$("$NETWORKSETUP" -getdnsservers "$name" 2>/dev/null || true)"
    if [[ "$current" != "127.0.0.1" ]]; then
      log "Left the DNS servers of $name alone: they no longer point at FreeFirewall."
      continue
    fi
    servers=()
    if server_count="$(/usr/bin/plutil -extract "services.$i.servers" raw -o - "$SYSTEM_DNS_BACKUP" 2>/dev/null)"; then
      for (( j = 0; j < server_count; j++ )); do
        servers+=("$(/usr/bin/plutil -extract "services.$i.servers.$j" raw -o - "$SYSTEM_DNS_BACKUP")")
      done
    fi
    (( ${#servers[@]} > 0 )) || servers=(Empty)
    run_privileged "$NETWORKSETUP" -setdnsservers "$name" "${servers[@]}" \
      || die "could not put the DNS servers of $name back. Set them in System Settings > Network > $name > Details > DNS, then rerun this script."
    log "Put the DNS servers of $name back."
  done
  run_privileged rm -f -- "$SYSTEM_DNS_BACKUP"
}

helper_running_from_bundle() {
  command -v "$LAUNCHCTL" >/dev/null 2>&1 || return 1
  local output
  output="$(run_privileged "$LAUNCHCTL" print "system/${HELPER_LABEL}" 2>/dev/null || true)"
  [[ -n "$output" ]] || return 1
  [[ "$output" == *"${APP}/"* || "$output" == *"${LEGACY_APP}/"* ]]
}

require_helper_not_running_from_bundle() {
  if helper_running_from_bundle; then
    die "the privileged helper is still running from FreeFirewall.app or FreeSnitch.app in ${TEST_ROOT}/Applications. Removing the bundle underneath a live root daemon is refused. Switch FreeFirewall off in System Settings > General > Login Items & Extensions, or run 'launchctl bootout system/${HELPER_LABEL}' as root, then rerun this script."
  fi
}

# What the anchor file holds once FreeFirewall is gone: no rules at all.
readonly EMPTY_PF_ANCHOR="# FreeFirewall pf anchor - FreeFirewall was uninstalled, so it holds no rules."

# /etc/pf.conf loads the anchor from this file at boot, and so does any VPN or
# tool that reloads pf.conf. Flushing only the kernel left the last rules in
# the file, so they came back after FreeFirewall was gone, with nothing left on
# the Mac to turn them off (issue #192). Empty it, never delete it: pf.conf
# still names it, and a missing file would make that load fail.
empty_pf_anchor_file() {
  assert_exact_path "$PF_ANCHOR"
  [[ -e "$PF_ANCHOR" || -L "$PF_ANCHOR" ]] || return 0
  [[ -f "$PF_ANCHOR" && ! -L "$PF_ANCHOR" ]] || die "refusing to write $PF_ANCHOR: it is not a regular file"
  printf '%s\n' "$EMPTY_PF_ANCHOR" | run_privileged /usr/bin/tee "$PF_ANCHOR" >/dev/null \
    || die "could not empty $PF_ANCHOR, so the next boot would load FreeFirewall's last rules again; empty it by hand, then rerun with --yes"
}

# FreeFirewall intentionally reuses this old anchor name. Flush the exact anchor
# before removing the app and store; never disable PF globally or leave rules
# active with the anchor file gone.
flush_pf_anchor() {
  [[ -x "$PFCTL" ]] || die "$PFCTL is unavailable; refusing to remove FreeFirewall while the reused PF anchor cannot be flushed"
  empty_pf_anchor_file
  if ! run_privileged "$PFCTL" -a puresnitch -F all >/dev/null 2>&1 \
     || ! run_privileged "$PFCTL" -a puresnitch -f /dev/null >/dev/null 2>&1; then
    die "could not flush and disable the reused puresnitch PF anchor; run '$PFCTL -a puresnitch -F all' and '$PFCTL -a puresnitch -f /dev/null', then rerun with --yes"
  fi
  log "Emptied and flushed the reused puresnitch PF anchor. The empty anchor file is retained because pf.conf still references it."
}

main() {
  parse_arguments "$@"
  require_root "$@"
  confirm
  assert_fixed_paths

  attempt_extension_deactivation
  require_extension_unregistered

  deactivate_helper_for_uninstall
  require_helper_not_running_from_bundle

  restore_system_dns

  flush_pf_anchor

  safe_remove_directory "$INSIGHTS"
  if (( remove_database == 1 )); then
    safe_remove_database
  else
    log "Kept $DATABASE with your rules, profiles, blocklists and the record of connections it has seen. Rerun with --remove-database to delete it."
  fi
  remove_command_link "$COMMAND_LINK" "$COMMAND_TARGET"
  remove_command_link "$LEGACY_COMMAND_LINK" "$LEGACY_COMMAND_TARGET"
  safe_remove_directory "$APP"
  safe_remove_directory "$LEGACY_APP"
  log "FreeFirewall uninstall complete. Legacy PureSnitch user data was not touched."
}

# Sourcing this file defines the guards without running them, which is how the
# safety test exercises them against a fake root.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
