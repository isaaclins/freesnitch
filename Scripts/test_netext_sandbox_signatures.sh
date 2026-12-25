#!/usr/bin/env bash
# The sandboxed extension can read the code signature of an app wherever it
# runs from (#398).
#
# The network extension runs in the app sandbox. To check a process's
# signature, the Security framework reads the process's executable file, and
# the sandbox alone refuses every file outside the system folders: an app in
# ~/Applications, /Users/Shared, /opt or on a mounted disk image got no signed
# bundle id, so every bundle-id allow rule for it turned into an alert.
#
# The harness compiles the real CodeSigningIdentity into a small tool, signs it
# with the extension's own sandbox entitlements (the keys that need a
# provisioning profile left out), and asks it about real running processes,
# started suspended so nothing of theirs runs:
#   - with the sandbox alone, Safari in /Applications resolves but copies of
#     Xcode's FileMerge under the home folder and in the temp folder do not, and the
#     failure is logged: the failure this fixes, replayed
#   - with the extension's entitlements, all three resolve to their signed
#     ids, and the kernel's code hash is readable for each
# The real extension runs as root. When passwordless sudo works (it does on
# GitHub's macOS runners), both checks run a second time as root; without it
# the root pass is skipped and said so.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-sandbox-sig.XXXXXX")"
HOMECOPY="$(mktemp -d "$HOME/.freesnitch-sandbox-sig.XXXXXX")"
trap 'rm -rf "$TMP" "$HOMECOPY"' EXIT
ENTITLEMENTS="$ROOT/Sources/NetExt/NetExt.entitlements"
PB=/usr/libexec/PlistBuddy
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation
import Security
import os.log

/// Stand-in for the shared logger: the check below reads what was logged on stderr.
enum PSLog {
    static let app = OSLog.disabled
    static func error(_ log: OSLog, _ msg: PSLogMessage) {
        FileHandle.standardError.write(Data((msg.unredacted + "\n").utf8))
    }
}

@_silgen_name("csops_audittoken")
func csops_audittoken(_ pid: pid_t, _ ops: UInt32, _ useraddr: UnsafeMutableRawPointer?,
                      _ usersize: Int, _ token: UnsafeMutablePointer<audit_token_t>?) -> Int32

func bytes(_ hex: String) -> Data {
    var data = Data()
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        data.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return data
}

// Arguments: pairs of <executable path> <audit token as hex>.
let sandboxed = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil
print("sandboxed \(sandboxed)")
print("uid \(getuid())")
var i = 1
while i + 1 < CommandLine.arguments.count {
    let path = CommandLine.arguments[i]
    let token = bytes(CommandLine.arguments[i + 1])
    i += 2
    var audit = audit_token_t()
    _ = withUnsafeMutableBytes(of: &audit) { token.copyBytes(to: $0, count: $0.count) }
    var hash = [UInt8](repeating: 0, count: 20)
    let cs = hash.withUnsafeMutableBytes { csops_audittoken(pid_t(bitPattern: audit.val.5), 5, $0.baseAddress, 20, &audit) }
    let id: String
    switch CodeSigningIdentity.resolve(executablePath: path, auditToken: token, pid: 0, fileFallback: false) {
    case .resolved(let signed?): id = "\(signed.identifier)/\(signed.team)"
    case .resolved(nil): id = "untrusted"
    case .unavailable: id = "unavailable"
    case .noBundle: id = "nobundle"
    }
    print("\(path)\thash=\(cs == 0 ? "ok" : "failed")\tid=\(id)")
}
SWIFT

# Starts each target suspended, reads its audit token, hands both to the tool.
cat > "$TMP/launcher.swift" <<'SWIFT'
import Foundation
var pids: [pid_t] = []
var args: [String] = []
for path in CommandLine.arguments.dropFirst(2) {
    var attr: posix_spawnattr_t?
    posix_spawnattr_init(&attr)
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_START_SUSPENDED))
    var pid: pid_t = 0
    let argv: [UnsafeMutablePointer<CChar>?] = [strdup(path), nil]
    guard posix_spawn(&pid, path, nil, &attr, argv, environ) == 0 else { print("spawn failed: \(path)"); exit(2) }
    pids.append(pid)
    var task: mach_port_t = 0
    guard task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else { print("no task: \(path)"); exit(2) }
    var token = audit_token_t()
    var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
    _ = withUnsafeMutablePointer(to: &token) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
    }
    args += [path, withUnsafeBytes(of: &token) { Data($0) }.map { String(format: "%02x", $0) }.joined()]
}
let tool = Process()
tool.executableURL = URL(fileURLWithPath: CommandLine.arguments[1])
tool.arguments = args
try tool.run()
tool.waitUntilExit()
for pid in pids { kill(pid, SIGKILL) }
exit(tool.terminationStatus)
SWIFT

xcrun swiftc -O -o "$TMP/tool" "$TMP/main.swift" "$ROOT/Sources/Shared/CodeSigningIdentity.swift" "$ROOT/Sources/Shared/LogMessage.swift" 2>"$TMP/build.log" || { cat "$TMP/build.log"; fail "tool did not build"; }
xcrun swiftc -O -o "$TMP/launcher" "$TMP/launcher.swift" 2>"$TMP/build.log" || { cat "$TMP/build.log"; fail "launcher did not build"; }

# The sandbox needs the tool inside an app bundle with its own identifier.
make_tool() {  # make_tool <name> <entitlements plist>
  local app="$TMP/$1.app"
  mkdir -p "$app/Contents/MacOS"
  cp "$TMP/tool" "$app/Contents/MacOS/tool"
  "$PB" -c "Add :CFBundleIdentifier string io.isaaclins.freesnitch.test-sandbox-sig.$1" \
    -c "Add :CFBundleExecutable string tool" -c "Add :CFBundlePackageType string APPL" \
    "$app/Contents/Info.plist" >/dev/null
  codesign --force -s - --entitlements "$2" "$app" 2>/dev/null
}

# Only the sandbox keys: the Network Extension entitlement and the app group
# need a provisioning profile, and without one the tool would not launch.
"$PB" -c "Add :com.apple.security.app-sandbox bool true" "$TMP/plain.plist" >/dev/null
cp "$TMP/plain.plist" "$TMP/extension.plist"
grep -qx true <<<"$("$PB" -c "Print :com.apple.security.app-sandbox" "$ENTITLEMENTS")" || fail "the extension is not sandboxed any more"
key=com.apple.security.temporary-exception.files.absolute-path.read-only
if "$PB" -c "Print :$key" "$ENTITLEMENTS" >/dev/null 2>&1; then
  "$PB" -c "Add :$key array" "$TMP/extension.plist"
  n=0
  while value="$("$PB" -c "Print :$key:$n" "$ENTITLEMENTS" 2>/dev/null)"; do
    "$PB" -c "Add :$key:$n string $value" "$TMP/extension.plist"
    n=$((n + 1))
  done
fi
# Nothing else may be loosened: the read-only exception for / is the only
# sandbox exception the extension has.
others="$(grep -oE 'com\.apple\.security\.(temporary-exception|files|network|device|personal-information|automation|assets|print|cs)[a-zA-Z0-9.-]*' "$ENTITLEMENTS" | grep -vx "$key" || true)"
[[ -z "$others" ]] || fail "the extension's sandbox has other exceptions: $others"
[[ "$("$PB" -c "Print :$key" "$ENTITLEMENTS" | grep -c '^ ')" == 1 ]] || fail "the read-only exception names more than one path"

make_tool plain "$TMP/plain.plist"
make_tool extension "$TMP/extension.plist"

# The copies are of Xcode's FileMerge, an Apple-signed app whose copy still
# passes Gatekeeper. A copy of an app from /System/Applications (Calculator
# before #845) does not ("resource envelope is obsolete"): starting it made
# Gatekeeper put a "damaged" dialog on the desktop that nobody answered.
SOURCE="$(xcode-select -p 2>/dev/null)/../Applications/FileMerge.app"
if [[ ! -x "$SOURCE/Contents/MacOS/FileMerge" ]]; then
  if [[ -n "${CI:-}" ]]; then fail "Xcode's FileMerge.app is missing ($SOURCE)"; fi
  printf 'SKIP: needs Xcode (its FileMerge.app is the app copied for the test)\n'
  exit 0
fi
mkdir -p "$TMP/apps"
cp -R "$SOURCE" "$HOMECOPY/FileMerge.app"
cp -R "$SOURCE" "$TMP/apps/FileMerge.app"
for copy in "$HOMECOPY/FileMerge.app" "$TMP/apps/FileMerge.app"; do
  spctl -a -t exec "$copy" 2>/dev/null || fail "Gatekeeper rejects the copy $copy; starting it would leave a dialog on the desktop"
done
TARGETS=(/Applications/Safari.app/Contents/MacOS/Safari "$HOMECOPY/FileMerge.app/Contents/MacOS/FileMerge" "$TMP/apps/FileMerge.app/Contents/MacOS/FileMerge")

run() {  # run <tool name> [command prefix...]: prints the tool's report, its log in $TMP/<name>.err
  local name="$1"; shift
  "$@" "$TMP/launcher" "$TMP/$name.app/Contents/MacOS/tool" "${TARGETS[@]}" 2>"$TMP/$name.err"
}

if ! plain="$(run plain)" || ! grep -qx 'sandboxed true' <<<"$plain"; then
  # A shell without a login session (some agent and launchd contexts) cannot
  # start sandboxed processes at all ("does not match secinitd uid").
  if [[ -n "${CI:-}" ]]; then printf '%s\n' "$plain"; cat "$TMP/plain.err"; fail "could not start a sandboxed process"; fi
  printf 'SKIP: this shell cannot start sandboxed processes; run it from a login session\n'
  exit 0
fi
expect() {  # expect <report> <path> <field=value>
  grep -Fq "$3" <<<"$(grep -F "$2"$'\t' <<<"$1")" || fail "$WHO: $2: expected $3"
}
filemerge=com.apple.FileMerge/apple
check() {  # check <plain report> <extension report>: both runs as expected
  local plain="$1" extension="$2"
  printf '%s, sandbox alone:\n%s\n%s, with the extension entitlements:\n%s\n' "$WHO" "$plain" "$WHO" "$extension"
  # The failure this fixes: the sandbox alone refuses the copies, and says so.
  expect "$plain" "${TARGETS[0]}" "id=com.apple.Safari/apple"
  expect "$plain" "${TARGETS[1]}" "id=unavailable"
  expect "$plain" "${TARGETS[2]}" "id=unavailable"
  grep -q 'could not read a code signature to verify a bundle id' "$TMP/plain.err" || \
    fail "$WHO: a refused signature check was not logged"
  # With the extension's entitlements every copy resolves.
  grep -qx 'sandboxed true' <<<"$extension" || fail "$WHO: the tool with the extension entitlements did not run sandboxed"
  expect "$extension" "${TARGETS[0]}" "id=com.apple.Safari/apple"
  for t in "${TARGETS[@]:1}"; do expect "$extension" "$t" "id=$filemerge"; done
  for t in "${TARGETS[@]}"; do expect "$extension" "$t" "hash=ok"; done
  if grep -q 'could not read a code signature' "$TMP/extension.err"; then
    cat "$TMP/extension.err"; fail "$WHO: the extension still logs a refused signature check"
  fi
}

# A run that fails prints what it got and which run it was, then stops.
ran() {  # ran <tool name> <report>
  printf '%s\n' "$2"; cat "$TMP/$1.err"; fail "$WHO: the $1 tool did not run"
}

WHO="as $(id -un)"
extension="$(run extension)" || ran extension "$extension"
check "$plain" "$extension"

# The extension itself runs as root.
if sudo -n true 2>/dev/null; then
  WHO="as root"
  plain="$(run plain sudo -n)" || ran plain "$plain"
  grep -qx 'sandboxed true' <<<"$plain" || { printf '%s\n' "$plain"; cat "$TMP/plain.err"; fail "as root: the tool did not run sandboxed"; }
  grep -qx 'uid 0' <<<"$plain" || { printf '%s\n' "$plain"; cat "$TMP/plain.err"; fail "as root: the tool did not run as root"; }
  extension="$(run extension sudo -n)" || ran extension "$extension"
  grep -qx 'uid 0' <<<"$extension" || { printf '%s\n' "$extension"; cat "$TMP/extension.err"; fail "as root: the tool with the extension entitlements did not run as root"; }
  check "$plain" "$extension"
  printf 'PASS: the sandboxed extension reads signatures outside the system folders, as %s and as root\n' "$(id -un)"
else
  printf 'SKIP (root): no passwordless sudo, so only the %s run was checked\n' "$(id -un)"
  printf 'PASS: the sandboxed extension reads signatures outside the system folders\n'
fi
