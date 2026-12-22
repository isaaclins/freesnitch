#!/usr/bin/env bash
# Regression harness for #837.
#
# test_boot_policy_save_failure.sh and test_filter_off_save_race.sh run their
# mutations in the background and stop the others when one is not caught. Bash
# then reported every job they had stopped ("Killed: 9 ... cycle_mutations")
# after the "not caught" line, and a mutation that finished in the meantime
# printed its own line after it too, so the log did not end with the reason.
#
# This runs both harnesses with stand-ins for swiftc and the audit, so nothing
# is compiled. One mutation is missed while an older one is still being checked
# and the others hang. The harness must exit 1, end with the "not caught" line,
# report no killed job and leave nothing running.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOOT=test_boot_policy_save_failure.sh
OFF=test_filter_off_save_race.sh
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-missed-mutation.XXXXXX")"
# Everything started below has $TMP in its command line.
trap 'pkill -KILL -f "$TMP" || true; rm -rf "$TMP"' EXIT

fail() {
  echo "MISSED MUTATION TEST FAILED: $*" >&2
  exit 1
}

# The harnesses copy their tree for every mutation, so this one holds only
# them, the files their mutations edit and what else they expect to find.
mkdir -p "$TMP/bin" "$TMP/tmp" "$TMP/tree/Scripts"
cp "$ROOT/Scripts/$BOOT" "$ROOT/Scripts/$OFF" "$TMP/tree/Scripts/"
for file in $(grep -oh 'Sources/[A-Za-z/]*\.swift' "$ROOT/Scripts/$BOOT" "$ROOT/Scripts/$OFF" | sort -u); do
  mkdir -p "$TMP/tree/${file%/*}"
  cp "$ROOT/$file" "$TMP/tree/$file"
done
touch "$TMP/tree/Sources/Shared/Other.swift" "$TMP/tree/project.yml" "$TMP/tree/project-netext.yml"

# An audit or a swiftc that is still busy. It ends by itself after a minute, so
# a harness that does not stop it can't block this test. In the harness's own
# process group it only leaves a note: pausing it there can send SIGHUP to this
# test and to whoever started it (see start_job in the harnesses).
cat > "$TMP/bin/hang" <<'SH'
#!/usr/bin/env bash
if [ "$(ps -o pgid= -p $$)" = "$TEST_GROUP" ]; then touch "$SHARED_GROUP"; exit 0; fi
for _ in {1..60}; do sleep 1; done
SH

# Writes a program that fails its check, except for the real tree and for the
# cycle mutation to miss. With no cycle mutation to miss, the cycle job hangs
# in its first compile.
cat > "$TMP/bin/swiftc" <<'SH'
#!/usr/bin/env bash
out="${!#}"
if [ "${out##*/}" = libSharedBase.a ] && [ -z "${MISSED_CYCLE:-}" ]; then hang; fi
cat > "$out" <<'PROGRAM'
#!/usr/bin/env bash
case "$0" in */harness/harness | */"harness-${MISSED_CYCLE:-}/harness") exit 0 ;; esac
echo 'boot save harness: FAIL: stand-in'
exit 1
PROGRAM
chmod +x "$out"
SH
chmod +x "$TMP/bin/hang" "$TMP/bin/swiftc"

# Passes for the real tree and for the mutation to miss. The older mutation is
# caught once the missed one has printed its line and is gone. The others hang,
# or are caught at once when it is a cycle mutation that is missed.
cat > "$TMP/tree/Scripts/audit_firewall_safety.sh" <<'SH'
#!/usr/bin/env bash
tree="$(cd "$(dirname "$0")/.." && pwd)"
case "${tree##*/}" in
  tree) exit 0 ;;
  "${MISSED:-}") echo "$PPID" > "$MISSED_PID"; exit 0 ;;
  "${OLDER:-}")
    for _ in {1..100}; do
      if [ -s "$MISSED_PID" ] && ! kill -0 "$(cat "$MISSED_PID")" 2>/dev/null; then break; fi
      sleep 0.1
    done ;;
  *) [ -n "${MISSED_CYCLE:-}" ] || hang ;;
esac
exit 1
SH

# expect_last_line <harness> <its last line> <which mutations to miss and hold>
expect_last_line() {
  local harness="$1" last="$2" log="$TMP/log" status=0
  shift 2
  rm -f "$TMP/missed-pid" "$TMP/shared-group"
  env PATH="$TMP/bin:$PATH" TMPDIR="$TMP/tmp" MISSED_PID="$TMP/missed-pid" MUTATION_JOBS=4 \
    TEST_GROUP="$(ps -o pgid= -p $$)" SHARED_GROUP="$TMP/shared-group" "$@" \
    bash "$TMP/tree/Scripts/$harness" > "$log" 2>&1 || status=$?
  [ ! -e "$TMP/shared-group" ] || fail "$harness runs its jobs in its own process group"
  [ "$status" -eq 1 ] || fail "$harness exited $status instead of 1: $(tail -n 5 "$log")"
  [ "$(tail -n 1 "$log")" = "$last" ] || fail "$harness does not end with '$last' but with:
$(tail -n 6 "$log")"
  if grep -q 'Killed' "$log"; then fail "$harness reports the jobs it stopped: $(cat "$log")"; fi
  # A killed process can take a moment to disappear.
  for _ in {1..50}; do
    pgrep -f "$TMP" >/dev/null || break
    sleep 0.1
  done
  if pgrep -fl "$TMP" >&2; then fail "$harness left the processes above running"; fi
  echo "ok - $harness ends with: $last"
}

# The names of a harness's mutations, in the order they start.
mutations() {
  sed -n "s/^ *$2 \([a-z-]*\) .*/\1/p" "$ROOT/Scripts/$1"
}
boot=($(mutations "$BOOT" 'in_background mutate_and_expect_failure'))
cycle=($(mutations "$BOOT" mutate_cycle_and_expect_harness_failure))
off=($(mutations "$OFF" 'in_background mutate_and_expect_failure'))

expect_last_line "$BOOT" "boot save audit: FAIL: mutation ${boot[1]} was not caught" \
  OLDER="${boot[0]}" MISSED="${boot[1]}"
expect_last_line "$BOOT" "boot save harness: FAIL: cycle mutation ${cycle[0]} was not caught" \
  MISSED_CYCLE="${cycle[0]}"
expect_last_line "$OFF" "filter off audit: FAIL: mutation ${off[1]} was not caught" \
  OLDER="${off[0]}" MISSED="${off[1]}"

echo "missed mutation test passed"
