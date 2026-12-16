#!/usr/bin/env bash
# Replays #234: docs/CLI.md listed extension XPC reachability and rule snapshot
# delivery among the things `doctor` checks, but the shipping CLI cannot ask
# the extension and always reports both as unknown. As long as the inspector
# hard-codes that, the guide must say so and must not list them as checks.
# Reads the guide and the source only; nothing here runs the CLI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOC="$ROOT/docs/CLI.md"
INSPECTOR="$ROOT/Sources/CLI/CLIDiagnostics.swift"

failures=0
fail() {
  echo "doctor docs checks: FAIL: $1"
  failures=$((failures + 1))
}

for text in 'SnapshotReport(state: "unknown"' 'runningState: "unknown"'; do
  grep -Fq "$text" "$INSPECTOR" ||
    fail "ExtensionInspector no longer has '$text'; update what docs/CLI.md says about doctor, and this harness"
done

# With an empty RS, awk reads the guide paragraph by paragraph.
checks="$(awk -v RS= 'found {print; exit} $0 == "`doctor` checks:" {found=1}' "$DOC")"
[ -n "$checks" ] || fail "docs/CLI.md has no list after '\`doctor\` checks:'"
for phrase in "extension XPC reachability" "rule snapshot delivery"; do
  if grep -Fiq "$phrase" <<<"$checks"; then
    fail "docs/CLI.md lists $phrase as a doctor check, but the shipping CLI always reports it as unknown"
  fi
done
awk -v RS= '/`extension_running`/ && /`filter_snapshot`/ && /`unknown`/ {said=1} END {exit !said}' "$DOC" ||
  fail "docs/CLI.md does not say that extension_running and filter_snapshot are reported as unknown"

[ "$failures" -eq 0 ] || exit 1
echo "doctor docs checks: PASS"
