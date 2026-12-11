#!/usr/bin/env bash
# Replays #388 and #389: FREESNITCH_DEMO=1 on a Mac where FreeFirewall is really
# installed, under the same bundle id. The demo must leave that install alone:
# no reads or saves of the content filter configuration, no system extension
# requests, no helper registration, repair or removal, no login item change and
# no files removed.
#
# Those calls need the signed app's entitlements and would change the real
# install, so they are not run here. The filter-off harness proves a closed
# preferences line runs nothing; this script proves the firewall safety audit
# requires every guard, by taking each one out of a copy of the tree in turn
# and checking that the audit then fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-demo-mode.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

copy_tree() {
  mkdir -p "$1"
  cp -R "$ROOT/Sources" "$ROOT/Scripts" "$1/"
  cp "$ROOT/project.yml" "$ROOT/project-netext.yml" "$1/"
}

mutate_and_expect_failure() {
  local label="$1" file="$2" old="$3" new="$4"
  local tree="$TMP/$label"
  copy_tree "$tree"
  python3 - "$tree/$file" "$old" "$new" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
if sys.argv[2] not in text:
    raise SystemExit(f"mutation target not found: {path}")
path.write_text(text.replace(sys.argv[2], sys.argv[3], 1))
PY
  if bash "$tree/Scripts/audit_firewall_safety.sh" >/dev/null 2>&1; then
    printf 'demo mode isolation: FAIL: mutation %s was not caught\n' "$label" >&2
    exit 1
  fi
  printf 'demo mode isolation: mutation %s caught\n' "$label"
}

bash "$ROOT/Scripts/audit_firewall_safety.sh" >/dev/null
printf 'demo mode isolation: audit passed on the real tree\n'

SEM=Sources/GUI/App/SystemExtensionManager.swift
HELPER=Sources/GUI/App/HelperClient.swift
PRIV=Sources/GUI/App/PrivilegedUninstall.swift
UNINSTALL=Sources/GUI/Views/UninstallView.swift

# #388: the content filter configuration.
mutate_and_expect_failure filter-line-open "$SEM" \
  'FilterPreferencesLine(closed: demo)' 'FilterPreferencesLine()'
mutate_and_expect_failure closed-line-runs-anyway Sources/Shared/FilterPreferencesLine.swift \
  '        guard !closed else { return }' ''
mutate_and_expect_failure follows-system-settings "$SEM" \
  $'        guard !demo else { return }\n        // The filter can be turned on or off' \
  $'        // The filter can be turned on or off'
mutate_and_expect_failure submits-extension-requests "$SEM" \
  $'        guard !demo else { return .absent }\n        return InstallLocation' \
  $'        return InstallLocation'
mutate_and_expect_failure unreadable-activates "$SEM" \
  $'then open it again.")\n            return' \
  $'then open it again.")'
mutate_and_expect_failure unreadable-silent "$SEM" \
  $'        case .unreadable(let error):\n            fail(' \
  $'        case .unreadable(let error):\n            _ = ('
mutate_and_expect_failure unreadable-uninstall-skips-macos "$SEM" \
  $'skips macOS\'s answer (#602).\n        guard embeddedExtension != .absent else {' \
  $'skips macOS\'s answer (#602).\n        guard embeddedExtension == .present else {'
mutate_and_expect_failure unreadable-deactivate-skips-macos "$SEM" \
  'guard embeddedExtension != .absent else { return }' 'guard embeddedExtension == .present else { return }'
mutate_and_expect_failure filter-on-when-unknown "$SEM" \
  'embeddedExtension == .present' 'embeddedExtension != .absent'
mutate_and_expect_failure manager-not-told "$SEM" \
  'demo: Bool = DemoMode.isOn' 'demo: Bool = false'
mutate_and_expect_failure flag-not-from-env Sources/GUI/App/DemoMode.swift \
  'environment["FREESNITCH_DEMO"] == "1"' 'environment["FREESNITCH_DEMO"] == "yes"'
# #296: release builds have no demo.
mutate_and_expect_failure release-has-demo Sources/GUI/App/DemoMode.swift \
  'static let buildHasDemo = false' 'static let buildHasDemo = true'
mutate_and_expect_failure demo-not-gated-on-build Sources/GUI/App/DemoMode.swift \
  'static let isOn = buildHasDemo && ' 'static let isOn = '
mutate_and_expect_failure demo-read-outside-demomode Sources/GUI/Views/InsightsDemoData.swift \
  'DemoMode.isOn' 'ProcessInfo.processInfo.environment["FREESNITCH_DEMO"] == "1"'

# #389: the extension, the helper, the login item and files.
mutate_and_expect_failure uninstall-deactivates-extension "$SEM" \
  $'        guard !demo else {\n            uninstallState = .removed' \
  $'        if false {\n            uninstallState = .removed'
mutate_and_expect_failure unregisters-helper "$HELPER" \
  '        guard !DemoMode.isOn else { return nil }' ''
mutate_and_expect_failure registers-helper "$HELPER" \
  $'    func registerDaemon() {\n        guard !DemoMode.isOn else { return }' \
  $'    func registerDaemon() {'
mutate_and_expect_failure repairs-helper "$HELPER" \
  'guard !DemoMode.isOn, repairGate.begin(state: repairState) else { return }' 'guard repairGate.begin(state: repairState) else { return }'
mutate_and_expect_failure kickstarts-helper "$HELPER" \
  $'    private func performPrivilegedKickstart() {\n        guard !DemoMode.isOn else { return }' \
  $'    private func performPrivilegedKickstart() {'
mutate_and_expect_failure runs-privileged-uninstall "$PRIV" \
  '        guard !DemoMode.isOn else { return .success(()) }' ''
mutate_and_expect_failure removes-user-data "$PRIV" \
  $'    static func removeUserData() -> [String] {\n        // A demo never deletes the real install\'s data (#389).\n        guard !DemoMode.isOn else { return [] }' \
  $'    static func removeUserData() -> [String] {'
mutate_and_expect_failure trashes-app "$PRIV" \
  '        guard !DemoMode.isOn else { completion(nil); return }' ''
mutate_and_expect_failure uninstall-begin-acts "$UNINSTALL" \
  $'    func begin() {\n        guard !DemoMode.isOn else {' \
  $'    func begin() {\n        if false {'
mutate_and_expect_failure uninstall-finish-acts "$UNINSTALL" \
  $'    func finish() {\n        guard !DemoMode.isOn else {' \
  $'    func finish() {\n        if false {'
mutate_and_expect_failure changes-login-item Sources/GUI/Views/SettingsView.swift \
  $'        guard !DemoMode.isOn else { return }\n        do {' \
  $'        do {'
mutate_and_expect_failure asks-helper-for-rules Sources/GUI/ViewModels/AppState.swift \
  $'    func syncSharedRules() {\n        guard !DemoMode.isOn else { return }' \
  $'    func syncSharedRules() {'

# #296: FREESNITCH_DEMO=1 on a release build. The demo marks the helper
# connected and enforcement on without either being true, so a release build
# must not enter it. Built the way Xcode builds each configuration: Debug
# defines DEBUG, Release does not.
cat >"$TMP/demo_flag.swift" <<'SWIFT'
@main
struct DemoFlag {
    static func main() { print(DemoMode.isOn ? "on" : "off") }
}
SWIFT
demo_flag() {
  local label="$1"; shift
  xcrun swiftc -parse-as-library "$@" \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/Sources/GUI/App/DemoMode.swift" "$TMP/demo_flag.swift" \
    -lsqlite3 -o "$TMP/demo_flag_$label" 2>"$TMP/demo_flag_$label.log" \
    || { cat "$TMP/demo_flag_$label.log" >&2; printf 'demo mode isolation: FAIL: %s harness did not compile\n' "$label" >&2; exit 1; }
}
demo_flag debug -D DEBUG
demo_flag release -O
expect_flag() {
  local label="$1" env_value="$2" want="$3" got
  got="$(env -u FREESNITCH_DEMO ${env_value:+FREESNITCH_DEMO=$env_value} "$TMP/demo_flag_$label")"
  if [[ "$got" != "$want" ]]; then
    printf 'demo mode isolation: FAIL: %s build with FREESNITCH_DEMO=%s reads demo %s, expected %s\n' "$label" "${env_value:-unset}" "$got" "$want" >&2
    exit 1
  fi
  printf 'demo mode isolation: %s build with FREESNITCH_DEMO=%s reads demo %s\n' "$label" "${env_value:-unset}" "$got"
}
expect_flag debug 1 on
expect_flag debug '' off
expect_flag release 1 off
expect_flag release '' off

printf 'demo mode isolation: PASS\n'
