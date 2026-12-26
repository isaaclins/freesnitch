#!/bin/bash
# Captures the README and website screenshots from the demo harness.
#
#   Scripts/screenshots.sh [output-dir]      (default: build/screenshots)
#
# Builds the contributor (monitor) flavour, ad-hoc signed, and runs it with
# FREESNITCH_DEMO=1. In demo mode the app shows fixed sample data, never
# registers or contacts the privileged helper and never activates the system
# extension, so nothing is installed and no real traffic from this Mac can end
# up in a picture. Each screen is captured as its own window, without shadow,
# in dark and light mode (the menu bar popover follows the menu bar).
#
# Needs: macOS with Xcode, xcodegen, and Screen Recording permission for the
# terminal that runs this. The demo stays in the background, so the Mac can be
# used while it runs. Only the popover opens above other windows for a few
# seconds. The system dialogs (WINDOWS=move or puresnitch) do come to the front.
#
# To check a translation, pass its language code, for example
#   APP_LANGUAGE=ru Scripts/screenshots.sh build/screenshots-ru
# WINDOWS picks the screens, for example WINDOWS="settings alert".
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="${1:-build/screenshots}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
# Main window size in points. The README and website use 1440x880.
WIDTH="${WIDTH:-1440}"
HEIGHT="${HEIGHT:-880}"
WINDOWS="${WINDOWS:-monitor rules insights profiles alert popover}"
LANGUAGE_ARGS=()
if [ -n "${APP_LANGUAGE:-}" ]; then
  LANGUAGE_ARGS=(-AppleLanguages "($APP_LANGUAGE)")
fi

xcodegen generate --spec project.yml >/dev/null
xcodebuild -project FreeFirewall.xcodeproj -scheme FreeFirewall -configuration Debug \
  -derivedDataPath build/screenshot-build ONLY_ACTIVE_ARCH=YES \
  CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= \
  PROVISIONING_PROFILE_SPECIFIER= CODE_SIGNING_REQUIRED=NO build >/dev/null
BIN="build/screenshot-build/Build/Products/Debug/FreeFirewall.app/Contents/MacOS/FreeFirewall"

# The installed app can be running under the same name as the demo.
demo_pid=""
stop_demo() {
  if [ -n "$demo_pid" ]; then
    kill "$demo_pid" 2>/dev/null || true
    wait "$demo_pid" 2>/dev/null || true
    demo_pid=""
  fi
}
trap stop_demo EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Window ids of the running demo app: "<id> <layer> <width>" per window.
window_ids() {
  swift - "$demo_pid" <<'SWIFT'
import CoreGraphics
let pid = Int(CommandLine.arguments[1])!
let all = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as! [[String: Any]]
for w in all where (w[kCGWindowOwnerPID as String] as? Int) == pid {
    let b = w[kCGWindowBounds as String] as! [String: Any]
    print(w[kCGWindowNumber as String]!, w[kCGWindowLayer as String]!, b["Width"]!)
}
SWIFT
}

# The main window frame is passed in the argument domain, so the size is
# fixed for the run and nothing is written to the app's saved preferences.
SCREEN=$(swift - <<'SWIFT'
import AppKit
let f = NSScreen.main!.visibleFrame
print(Int(f.minX), Int(f.minY), Int(f.width), Int(f.height))
SWIFT
)
read -r SX SY SW SH <<<"$SCREEN"
FRAME="$((SX + (SW - WIDTH) / 2)) $((SY + (SH - HEIGHT) / 2)) $WIDTH $HEIGHT $SX $SY $SW $SH "

shoot() { # <window> <appearance>
  local window=$1 appearance=$2 extra=()
  [ "$appearance" = light ] && extra=(-NSRequiresAquaSystemAppearance YES)
  FREESNITCH_DEMO=1 FREESNITCH_DEMO_BACKGROUND=1 FREESNITCH_DEMO_WINDOW="$window" "$BIN" \
    -"NSWindow Frame FreeSnitch.MainWindow" "$FRAME" ${extra[@]+"${extra[@]}"} \
    ${LANGUAGE_ARGS[@]+"${LANGUAGE_ARGS[@]}"} >/dev/null 2>&1 &
  demo_pid=$!
  sleep 6
  # The largest window is the screen under review: the main window, the alert
  # panel or the popover. The status item itself is a few points tall.
  local id
  id=$(window_ids | sort -k3 -n -r | awk '$3 > 60 && !found { print $1; found = 1 }')
  if [ -z "$id" ]; then echo "no window for $window" >&2; return 1; fi
  screencapture -x -o -l "$id" "$OUT/$window-$appearance.png"
  stop_demo
  echo "$OUT/$window-$appearance.png"
}

for appearance in dark light; do
  for window in $WINDOWS; do
    shoot "$window" "$appearance"
  done
done
