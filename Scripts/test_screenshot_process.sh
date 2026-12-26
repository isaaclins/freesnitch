#!/usr/bin/env bash
# Exercise #238 without building an app, reading real windows or capturing the screen.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/screenshot-process.XXXXXX")"
cleanup() {
  while read -r pid; do kill "$pid" 2>/dev/null || true; done < "$TMP/children"
  rm -rf "$TMP"
}
touch "$TMP/children"
trap cleanup EXIT

BIN="$TMP/build/screenshot-build/Build/Products/Debug/FreeFirewall.app/Contents/MacOS/FreeFirewall"
mkdir -p "$(dirname "$BIN")" "$TMP/Scripts"
cat > "$BIN" <<'APP'
#!/bin/bash
echo "$$" >> children
echo "${FREESNITCH_DEMO:-}${FREESNITCH_DEMO_BACKGROUND:-}" >> modes
exec /bin/sleep 30
APP
chmod +x "$BIN"

# Prepend stubs to a private copy. A name-wide kill must never reach the system.
cat > "$TMP/Scripts/screenshots.sh" <<'STUBS'
xcodegen() { :; }
xcodebuild() { :; }
pkill() { echo "$*" >> broad-kill; }
sleep() {
  # Wait until this capture's child has written its pid.
  [ "$1" != 6 ] && return 0
  for ((i=0; i<100; i++)); do
    if [ "$(wc -l < children)" -gt "$(wc -l < captures)" ]; then return 0; fi
    /bin/sleep 0.02
  done
  return 1
}
swift() {
  local source
  source=$(cat)
  if [[ "$source" == *NSScreen* ]]; then echo '0 0 1920 1080'; return; fi
  # Run the actual Swift filter. Only replace the OS query with a larger
  # same-name window, the demo window and a small status item.
  {
    cat <<'SWIFT'
import CoreGraphics
import Foundation
func CGWindowListCopyWindowInfo(_ options: CGWindowListOption, _ window: CGWindowID) -> CFArray? {
    let demo = Int(ProcessInfo.processInfo.environment["TEST_PID"]!)!
    func entry(_ owner: Int, _ id: Int, _ width: Int) -> [String: Any] {
        [kCGWindowOwnerPID as String: owner, kCGWindowOwnerName as String: "FreeFirewall",
         kCGWindowNumber as String: id, kCGWindowLayer as String: 0,
         kCGWindowBounds as String: ["Width": width]]
    }
    return [entry(demo + 1, 99, 1800), entry(demo, 42, 1440), entry(demo, 88, 14)] as CFArray
}
SWIFT
    echo "$source"
  } | TEST_PID="$(tail -1 children)" command swift "$@"
}
screencapture() {
  echo "$4" >> captures
  if [ "$CAPTURE_STATUS" = interrupt ]; then kill -TERM "$$"; fi
  return "$CAPTURE_STATUS"
}
STUBS
cat "$ROOT/Scripts/screenshots.sh" >> "$TMP/Scripts/screenshots.sh"
cd "$TMP"
touch captures
WINDOWS=monitor CAPTURE_STATUS=0 bash Scripts/screenshots.sh
status=0
WINDOWS=monitor CAPTURE_STATUS=17 bash Scripts/screenshots.sh || status=$?
signal_status=0
WINDOWS=monitor CAPTURE_STATUS=interrupt bash Scripts/screenshots.sh || signal_status=$?
[ ! -e broad-kill ] || { echo 'Unexpected process-name kill' >&2; exit 1; }
[ "$status" -eq 17 ] || { echo 'Lost capture failure status' >&2; exit 1; }
[ "$signal_status" -eq 143 ] || { echo 'Lost interrupt status' >&2; exit 1; }
[ "$(cat captures)" = "$(printf '42\n42\n42\n42')" ] || { echo 'Captured a different instance' >&2; exit 1; }
[ "$(sort -u modes)" = 11 ] || { echo 'Started a demo that comes to the front (#943)' >&2; exit 1; }
while read -r pid; do
  if kill -0 "$pid" 2>/dev/null; then echo "Demo $pid still running" >&2; exit 1; fi
done < children
: > children
echo 'Screenshot process isolation passed'
