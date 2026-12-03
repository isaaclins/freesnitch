#!/usr/bin/env bash
# Regression gate for #262: Scripts/uninstall_puresnitch.sh must not delete the
# old helper's LaunchDaemon plist or PureSnitch.app unless launchd confirms the
# helper is gone. A helper that would not stop, or a launchd answer that says
# nothing, aborts the teardown with a recovery instruction and leaves both.
#
# Everything runs against a FAKE root with stub tools. Nothing here touches the
# real /Applications, /Library, launchd or system extensions.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNINSTALL="$ROOT/Scripts/uninstall_puresnitch.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/puresnitch-uninstall-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

failures=0
fail() {
  printf 'PURESNITCH UNINSTALL TEST FAILED: %s\n' "$*" >&2
  failures=$((failures + 1))
}

LABEL="io.isaaclins.puresnitch.helper"

# One case: a fake root with the old plist and app, a stub launchctl whose
# bootout and print answers come from FAKE_* variables, and the script's exit
# status and output.
RUN_STATUS=0
RUN_OUTPUT=""
CASE_ROOT=""
SCRIPT_ARGS=()
# A case can lay out its fake home before the script runs.
prepare_home() { :; }
run_case() {
  local name="$1"; shift
  local dir="$WORK/$name"
  CASE_ROOT="$dir/root"
  mkdir -p "$CASE_ROOT/Applications/PureSnitch.app/Contents" "$CASE_ROOT/Library/LaunchDaemons" "$dir/home" "$dir/stubs"
  : >"$CASE_ROOT/Library/LaunchDaemons/$LABEL.plist"
  : >"$CASE_ROOT/Applications/PureSnitch.app/Contents/Info.plist"

  cat >"$dir/stubs/launchctl" <<'STUB'
#!/usr/bin/env bash
printf 'launchctl %s\n' "$*" >>"$STUB_LOG"
case "${1:-}" in
  bootout)
    exit "${FAKE_BOOTOUT_STATUS:-0}"
    ;;
  print)
    # FAKE_PRINT is a space-separated list of answers, one per call; the last
    # one repeats. loaded = exit 0, absent = exit 113 like launchd, other =
    # an error that says nothing about the service.
    count_file="$STUB_LOG.print"
    n=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
    printf '%s\n' "$n" >"$count_file"
    read -r -a answers <<<"${FAKE_PRINT:-absent}"
    i=$(( n <= ${#answers[@]} ? n - 1 : ${#answers[@]} - 1 ))
    case "${answers[$i]}" in
      loaded)
        printf 'system/io.isaaclins.puresnitch.helper = {\n\tstate = running\n}\n'
        exit 0
        ;;
      absent)
        printf 'Could not find service "io.isaaclins.puresnitch.helper" in domain for system\n' >&2
        exit 113
        ;;
      *)
        printf 'Unrecognized target specifier.\n' >&2
        exit 1
        ;;
    esac
    ;;
esac
exit 0
STUB
  cat >"$dir/stubs/systemextensionsctl" <<'STUB'
#!/usr/bin/env bash
# FAKE_SYSEXT picks the answer: sip (the default, what a normal Mac says),
# ok, other (a failure that is not about SIP) or silent (fails, says nothing).
case "${FAKE_SYSEXT:-sip}" in
  ok) exit 0 ;;
  other)
    printf 'Error: extension io.isaaclins.puresnitch.netext not found\n' >&2
    exit 64
    ;;
  silent) exit 3 ;;
  *)
    printf 'At this time, this tool cannot be used if System Integrity Protection is enabled.\n'
    exit 1
    ;;
esac
STUB
  chmod +x "$dir/stubs/launchctl" "$dir/stubs/systemextensionsctl"
  prepare_home "$dir/home" "$dir"

  export STUB_LOG="$dir/stub.log"
  : >"$STUB_LOG"
  set +e
  RUN_OUTPUT="$(env "$@" \
    HOME="$dir/home" \
    STUB_LOG="$STUB_LOG" \
    PURESNITCH_UNINSTALL_TEST_ROOT="$CASE_ROOT" \
    PURESNITCH_LAUNCHCTL="$dir/stubs/launchctl" \
    PURESNITCH_SYSTEMEXTENSIONSCTL="$dir/stubs/systemextensionsctl" \
    bash "$UNINSTALL" ${SCRIPT_ARGS[@]+"${SCRIPT_ARGS[@]}"} 2>&1)"
  RUN_STATUS=$?
  set -e
}

plist_present() { [[ -e "$CASE_ROOT/Library/LaunchDaemons/$LABEL.plist" ]]; }
app_present() { [[ -e "$CASE_ROOT/Applications/PureSnitch.app" ]]; }

expect_kept() {
  local name="$1"
  (( RUN_STATUS != 0 )) || fail "$name: the script exited 0"
  plist_present || fail "$name: the LaunchDaemon plist was deleted"
  app_present || fail "$name: PureSnitch.app was deleted"
  [[ "$RUN_OUTPUT" == *"launchctl bootout system/$LABEL"* ]] \
    || fail "$name: no recovery instruction in: $RUN_OUTPUT"
  [[ "$RUN_OUTPUT" == *"left in place"* ]] || fail "$name: it did not say what was kept"
}

expect_removed() {
  local name="$1"
  (( RUN_STATUS == 0 )) || fail "$name: exited $RUN_STATUS: $RUN_OUTPUT"
  plist_present && fail "$name: the LaunchDaemon plist was kept"
  app_present && fail "$name: PureSnitch.app was kept"
  [[ "$RUN_OUTPUT" == *"Confirmed LaunchDaemon $LABEL is not loaded."* ]] \
    || fail "$name: no confirmation in: $RUN_OUTPUT"
}

# 1. The issue's case: both bootout forms fail and the helper is still loaded.
run_case bootout-fails-still-loaded FAKE_BOOTOUT_STATUS=5 FAKE_PRINT=loaded
expect_kept "both bootouts fail, helper still loaded"
grep -q '^launchctl bootout system .*\.plist$' "$STUB_LOG" || fail "the plist form of bootout was not tried"
grep -q "^launchctl bootout system/$LABEL$" "$STUB_LOG" || fail "the label form of bootout was not tried"

# 2. bootout says it worked but launchd still has the service after every retry.
run_case bootout-ok-still-loaded FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=loaded
expect_kept "bootout succeeds but the helper stays loaded"
[[ "$(grep -c '^launchctl print' "$STUB_LOG")" -ge 2 ]] || fail "a loaded answer was not asked again"

# 3. launchctl print gives an answer that says neither loaded nor absent.
run_case state-unknown FAKE_BOOTOUT_STATUS=5 FAKE_PRINT=error
expect_kept "the helper's state cannot be read"
[[ "$RUN_OUTPUT" == *"could not confirm"* ]] || fail "unknown state: it did not say it could not confirm"

# 4. Both bootouts fail because the helper was never loaded: nothing to stop,
#    so the leftovers are removed.
run_case not-loaded FAKE_BOOTOUT_STATUS=5 FAKE_PRINT=absent
expect_removed "the helper was not loaded"

# 5. The normal path: bootout works and launchd confirms the helper is gone.
run_case normal FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
expect_removed "normal uninstall"

# 6. launchd still finishes the bootout on the first check, then lets go.
run_case slow-bootout FAKE_BOOTOUT_STATUS=0 "FAKE_PRINT=loaded loaded absent"
expect_removed "bootout that takes a moment"

# 7-11. #275: --remove-user-data deletes as root, and the folders between
# HOME and the legacy data belong to the user. A symlink on the way must not
# send the deletion outside the home.
SUPPORT_REL="Library/Application Support/PureSnitch"
GROUP_REL="Library/Group Containers/BHAF4L4726.io.isaaclins.puresnitch"
make_legacy_data() {
  mkdir -p "$1/$SUPPORT_REL" "$1/$GROUP_REL"
  : >"$1/$SUPPORT_REL/rules.json"
  : >"$1/$GROUP_REL/state.json"
}
SCRIPT_ARGS=(--remove-user-data)

# 7. Both legacy folders are real folders in the home: both are removed.
prepare_home() { make_legacy_data "$1"; }
run_case user-data-normal FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
expect_removed "user data removal"
[[ ! -e "$WORK/user-data-normal/home/$SUPPORT_REL" ]] || fail "user data: Application Support/PureSnitch was kept"
[[ ! -e "$WORK/user-data-normal/home/$GROUP_REL" ]] || fail "user data: the old app group was kept"

# 8. The issue's case: ~/Library is a symlink to a folder outside the home
#    that has a matching legacy leaf. Nothing outside the home is deleted.
prepare_home() {
  make_legacy_data "$2/outside"
  ln -s "$2/outside/Library" "$1/Library"
}
run_case user-data-symlinked-library FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
(( RUN_STATUS != 0 )) || fail "symlinked Library: the script exited 0"
[[ -e "$WORK/user-data-symlinked-library/outside/$SUPPORT_REL/rules.json" ]] \
  || fail "symlinked Library: data outside the home was deleted"
[[ -e "$WORK/user-data-symlinked-library/outside/$GROUP_REL/state.json" ]] \
  || fail "symlinked Library: the app group outside the home was deleted"
[[ "$RUN_OUTPUT" == *"is a symlink"* || "$RUN_OUTPUT" == *"outside"* ]] \
  || fail "symlinked Library: it did not say why: $RUN_OUTPUT"

# 9. Only Group Containers is a symlink. The refusal comes before anything is
#    removed, so the real Application Support data is not half deleted either.
prepare_home() {
  make_legacy_data "$1"
  make_legacy_data "$2/outside"
  rm -rf "$1/Library/Group Containers"
  ln -s "$2/outside/Library/Group Containers" "$1/Library/Group Containers"
}
run_case user-data-symlinked-group FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
(( RUN_STATUS != 0 )) || fail "symlinked Group Containers: the script exited 0"
[[ -e "$WORK/user-data-symlinked-group/outside/$GROUP_REL/state.json" ]] \
  || fail "symlinked Group Containers: the app group outside the home was deleted"
[[ -e "$WORK/user-data-symlinked-group/home/$SUPPORT_REL/rules.json" ]] \
  || fail "symlinked Group Containers: Application Support was removed before the refusal"

# 10. The legacy folder itself is a symlink to a folder outside the home.
prepare_home() {
  make_legacy_data "$1"
  make_legacy_data "$2/outside"
  rm -rf "${1:?}/$SUPPORT_REL"
  ln -s "$2/outside/$SUPPORT_REL" "$1/$SUPPORT_REL"
}
run_case user-data-symlinked-leaf FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
(( RUN_STATUS != 0 )) || fail "symlinked leaf: the script exited 0"
[[ -e "$WORK/user-data-symlinked-leaf/outside/$SUPPORT_REL/rules.json" ]] \
  || fail "symlinked leaf: data outside the home was deleted"

# 11. HOME itself is reached through a symlink (like /var -> /private/var).
#    Everything below it is real, so the data is still removed.
prepare_home() { make_legacy_data "$1"; }
run_case user-data-home-link-target FAKE_BOOTOUT_STATUS=0 FAKE_PRINT=absent
ln -s "$WORK/user-data-home-link-target/home" "$WORK/home-link"
make_legacy_data "$WORK/user-data-home-link-target/home"
set +e
RUN_OUTPUT="$(HOME="$WORK/home-link" STUB_LOG="$WORK/home-link.log" \
  PURESNITCH_UNINSTALL_TEST_ROOT="$CASE_ROOT" \
  PURESNITCH_LAUNCHCTL="$WORK/user-data-home-link-target/stubs/launchctl" \
  PURESNITCH_SYSTEMEXTENSIONSCTL="$WORK/user-data-home-link-target/stubs/systemextensionsctl" \
  FAKE_PRINT=absent bash "$UNINSTALL" --remove-user-data 2>&1)"
RUN_STATUS=$?
set -e
(( RUN_STATUS == 0 )) || fail "symlinked HOME: exited $RUN_STATUS: $RUN_OUTPUT"
[[ ! -e "$WORK/user-data-home-link-target/home/$SUPPORT_REL" ]] || fail "symlinked HOME: the legacy data was kept"

# 12. A home folder whose name has a | in it is checked like any other: the
#     symlinked Group Containers is refused before Application Support goes.
mkdir -p "$WORK/pipe/a|b" "$WORK/pipe/outside"
make_legacy_data "$WORK/pipe/a|b"
make_legacy_data "$WORK/pipe/outside"
rm -rf "$WORK/pipe/a|b/Library/Group Containers"
ln -s "$WORK/pipe/outside/Library/Group Containers" "$WORK/pipe/a|b/Library/Group Containers"
set +e
RUN_OUTPUT="$(HOME="$WORK/pipe/a|b" STUB_LOG="$WORK/pipe.log" \
  PURESNITCH_UNINSTALL_TEST_ROOT="$CASE_ROOT" \
  PURESNITCH_LAUNCHCTL="$WORK/user-data-home-link-target/stubs/launchctl" \
  PURESNITCH_SYSTEMEXTENSIONSCTL="$WORK/user-data-home-link-target/stubs/systemextensionsctl" \
  FAKE_PRINT=absent bash "$UNINSTALL" --remove-user-data 2>&1)"
RUN_STATUS=$?
set -e
(( RUN_STATUS != 0 )) || fail "HOME with |: the script exited 0"
[[ -e "$WORK/pipe/a|b/$SUPPORT_REL/rules.json" ]] || fail "HOME with |: Application Support was removed before the refusal"
[[ -e "$WORK/pipe/outside/$GROUP_REL/state.json" ]] || fail "HOME with |: the app group outside the home was deleted"

SCRIPT_ARGS=()
prepare_home() { :; }

# 13-16. #261: what the script says about the system extension follows
# systemextensionsctl's answer. Only its own SIP message is called a SIP
# refusal; any other failure shows the exit status and the output and calls
# the cause unknown. The rest of the teardown goes on in every case.
SIP_CLAIM="because System Integrity Protection is enabled"
run_case sysext-sip FAKE_SYSEXT=sip FAKE_PRINT=absent
expect_removed "systemextensionsctl refused under SIP"
[[ "$RUN_OUTPUT" == *"$SIP_CLAIM"* ]] || fail "SIP refusal: SIP was not named: $RUN_OUTPUT"
[[ "$RUN_OUTPUT" != *"cause is unknown"* ]] || fail "SIP refusal: called unknown: $RUN_OUTPUT"

run_case sysext-other FAKE_SYSEXT=other FAKE_PRINT=absent
expect_removed "systemextensionsctl failed for another reason"
[[ "$RUN_OUTPUT" != *"System Integrity Protection"* ]] || fail "other failure: blamed on SIP: $RUN_OUTPUT"
[[ "$RUN_OUTPUT" == *"exit status 64"*"cause is unknown"* ]] || fail "other failure: no status or unknown cause: $RUN_OUTPUT"
[[ "$RUN_OUTPUT" == *"  Error: extension io.isaaclins.puresnitch.netext not found"* ]] \
  || fail "other failure: systemextensionsctl's own output was not shown: $RUN_OUTPUT"

run_case sysext-silent FAKE_SYSEXT=silent FAKE_PRINT=absent
expect_removed "systemextensionsctl failed without output"
[[ "$RUN_OUTPUT" != *"System Integrity Protection"* ]] || fail "silent failure: blamed on SIP: $RUN_OUTPUT"
[[ "$RUN_OUTPUT" == *"exit status 3"*"cause is unknown"* && "$RUN_OUTPUT" == *"printed nothing"* ]] \
  || fail "silent failure: did not say what came back: $RUN_OUTPUT"

run_case sysext-ok FAKE_SYSEXT=ok FAKE_PRINT=absent
expect_removed "systemextensionsctl accepted"
[[ "$RUN_OUTPUT" == *"Uninstall request accepted"* ]] || fail "accepted: not reported: $RUN_OUTPUT"
[[ "$RUN_OUTPUT" != *"System Integrity Protection"* && "$RUN_OUTPUT" != *"cause is unknown"* ]] \
  || fail "accepted: reported a failure: $RUN_OUTPUT"

if (( failures > 0 )); then
  printf 'uninstall_puresnitch: %d check(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'uninstall_puresnitch: PASS: the plist and app are only removed once launchd confirms the old helper is gone, and legacy user data is never removed through a symlink out of the home, and a system extension failure is only blamed on SIP when systemextensionsctl says so\n'
