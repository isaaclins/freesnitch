#!/usr/bin/env bash
# A rule's details name the developer that signed its app in plain words (#406).
#
# A rule records only the team id that signed its app (#364). The name is read
# from the certificate Apple issued to that team, on an app on this Mac. The
# harness compiles the real DeveloperName and checks it against real code:
#   - a Developer ID app gives the organization its certificate names, the
#     same one `codesign` prints ("Developer ID Application: <name> (<team>)")
#   - the same app asked for any other team gives nothing, so a name is never
#     shown for a team that did not sign the code that was read
#   - Apple's own code, ad-hoc and unsigned code give nothing
#   - a copy of the app whose executable was swapped gives nothing
#   - a malformed team or the Apple marker is never looked up
#   - names are cut to one short line
#   - the details row asks the rule's own path first, then its app, keeps found
#     names per team only, and never shows a name found for one team on a rule
#     of another (a lookup finishing after the selection moved on)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-developer-name.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# Any Developer ID app on this Mac (Chrome on GitHub's macOS runners).
DEVID_APP=""
for app in "/Applications/Google Chrome.app" /Applications/*.app; do
  [ -d "$app" ] || continue
  # Captured first: grep -q stopping early would fail the pipe under pipefail.
  signature="$(codesign -dvv "$app" 2>&1 || true)"
  if grep -q '^Authority=Developer ID Application: ' <<<"$signature"; then
    DEVID_APP="$app"; break
  fi
done
if [ -z "$DEVID_APP" ]; then
  echo "FAIL: no Developer ID signed app in /Applications to test against" >&2
  exit 1
fi
signature="$(codesign -dvv "$DEVID_APP" 2>&1)"
AUTHORITY="$(sed -n 's/^Authority=Developer ID Application: //p' <<<"$signature" | sed -n 1p)"
TEAM="$(sed -n 's/^TeamIdentifier=//p' <<<"$signature")"
# "Google LLC (EQHXZ8M8AV)" -> "Google LLC"
EXPECTED="${AUTHORITY% ($TEAM)}"
echo "Testing with $DEVID_APP: team $TEAM, expecting \"$EXPECTED\""

# The same app with its executable swapped for an unsigned one.
SWAPPED="$TMP/Swapped.app"
ditto "$DEVID_APP" "$SWAPPED"
EXEC_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$SWAPPED/Contents/Info.plist")"
printf 'int main(void){return 0;}\n' > "$TMP/tool.c"
xcrun clang -o "$TMP/tool" "$TMP/tool.c"
cp "$TMP/tool" "$SWAPPED/Contents/MacOS/$EXEC_NAME"

# An ad-hoc signed and an unsigned tool.
cp "$TMP/tool" "$TMP/adhoc"; codesign -s - "$TMP/adhoc"
cp "$TMP/tool" "$TMP/unsigned"; codesign --remove-signature "$TMP/unsigned" 2>/dev/null || true

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

let args = CommandLine.arguments
let (app, team, expected, swapped, adhoc, unsigned) = (args[1], args[2], args[3], args[4], args[5], args[6])
var failures = 0
func check(_ ok: Bool, _ what: String) {
    print((ok ? "ok   " : "FAIL ") + what)
    if !ok { failures += 1 }
}

check(DeveloperName.name(team: team, codeAt: app) == expected,
      "a Developer ID app names its developer (\(DeveloperName.name(team: team, codeAt: app) ?? "nil"))")
let executable = Bundle(path: app)?.executablePath ?? ""
check(DeveloperName.name(team: team, codeAt: executable) == expected, "its executable names the developer too")
let otherTeam = team == "EQHXZ8M8AV" ? "ABCDE12345" : "EQHXZ8M8AV"
check(DeveloperName.name(team: otherTeam, codeAt: app) == nil, "the app gives no name for another team")
check(DeveloperName.name(team: "apple", codeAt: "/System/Applications/Calculator.app") == nil, "Apple's code is not looked up")
check(DeveloperName.name(team: team, codeAt: "/System/Applications/Calculator.app") == nil, "Apple's code gives no name for the team")
check(DeveloperName.name(team: team, codeAt: swapped) == nil, "a copy with a swapped executable gives no name")
check(DeveloperName.name(team: team, codeAt: adhoc) == nil, "ad-hoc code gives no name")
check(DeveloperName.name(team: team, codeAt: unsigned) == nil, "unsigned code gives no name")
check(DeveloperName.name(team: team, codeAt: "/nonexistent/Nothing.app") == nil, "a missing app gives no name")
check(DeveloperName.name(team: "\(team)\" or anchor apple generic and \"", codeAt: app) == nil, "a malformed team is refused")
check(DeveloperName.name(team: team.lowercased(), codeAt: app) == nil, "a lower-case team is refused")
check(DeveloperName.name(team: "", codeAt: app) == nil, "an empty team is refused")
check(DeveloperName.cleaned("  Google\nLLC\u{0}  ") == "Google LLC", "a name is one line of printable text")
check(DeveloperName.cleaned(" \n ") == nil, "a blank name is no name")
let long = DeveloperName.cleaned(String(repeating: "x", count: 500)) ?? ""
check(long.count == DeveloperName.maxNameLength + 1 && long.hasSuffix("…"), "a long name is cut")

exit(failures == 0 ? 0 : 1)
SWIFT

SHARED=()
while IFS= read -r file; do SHARED+=("$file"); done < <(find "$ROOT/Sources/Shared" -name '*.swift' | sort)
xcrun swiftc -swift-version 5 -O -o "$TMP/harness" "${SHARED[@]}" "$TMP/main.swift" -lsqlite3
"$TMP/harness" "$DEVID_APP" "$TEAM" "$EXPECTED" "$SWAPPED" "$TMP/adhoc" "$TMP/unsigned"
# The rule details row: which paths it asks about, the cache, and that a name
# found for one team never shows on a rule of another (a lookup that finishes
# after the selection moved on).
cat > "$TMP/row.swift" <<'SWIFT'
import Foundation

final class Calls: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [String] = []
    func add(_ path: String) { lock.lock(); list.append(path); lock.unlock() }
    var all: [String] { lock.lock(); defer { lock.unlock() }; return list }
}

@main
struct RowCheck {
    static func main() async {
        let args = CommandLine.arguments
        let (app, team) = (args[1], args[2])
        var failures = 0
        func check(_ ok: Bool, _ what: String) {
            print((ok ? "ok   " : "FAIL ") + what)
            if !ok { failures += 1 }
        }

        let tool = "/Applications/Some.app/Contents/Helpers/tool"
        let paths = await MainActor.run { SignedByField.candidatePaths(bundleId: "invalid.freesnitch.none", processPath: tool) }
        check(paths == [tool, "/Applications/Some.app"], "the rule's own path is asked first, then the app around it (\(paths))")
        let appPaths = await MainActor.run { SignedByField.candidatePaths(bundleId: "invalid.freesnitch.none", processPath: app) }
        check(appPaths == [app], "an .app path is asked once")

        check(SignedByField.shownName((team: "EQHXZ8M8AV", name: "Google LLC"), for: "EQHXZ8M8AV") == "Google LLC",
              "a name shows on its own team's rule")
        check(SignedByField.shownName((team: "EQHXZ8M8AV", name: "Google LLC"), for: "apple") == nil,
              "a late name never shows on an Apple rule")
        check(SignedByField.shownName((team: "EQHXZ8M8AV", name: "Google LLC"), for: "Q6L2SF6YDW") == nil,
              "a late name never shows on another team's rule")
        check(SignedByField.shownName((team: "EQHXZ8M8AV", name: "Google LLC"), for: nil) == nil,
              "a late name never shows on a rule without a team")

        let calls = Calls()
        let cache = DeveloperNameCache { lookupTeam, path in
            calls.add(path)
            return path == "/b" && lookupTeam == "EQHXZ8M8AV" ? "Google LLC" : nil
        }
        let first = await cache.name(team: "EQHXZ8M8AV", candidates: ["/a", "/b", "/c"])
        check(first == "Google LLC" && calls.all == ["/a", "/b"], "paths are tried in order until one is the team's")
        let again = await cache.name(team: "EQHXZ8M8AV", candidates: ["/a"])
        check(again == "Google LLC" && calls.all.count == 2, "a found name is kept for the team")
        let miss = await cache.name(team: "Q6L2SF6YDW", candidates: ["/x"])
        let missAgain = await cache.name(team: "Q6L2SF6YDW", candidates: ["/x"])
        check(miss == nil && missAgain == nil && calls.all.count == 4, "a miss is not kept, so an app installed later is found")
        let many = (0..<50).map { "/p\($0)" }
        let before = calls.all.count
        _ = await cache.name(team: "ABCDE12345", candidates: many)
        check(calls.all.count - before == DeveloperNameCache.maxCandidates, "at most \(DeveloperNameCache.maxCandidates) paths per lookup")

        // The real lookup through the row's cache.
        let real = DeveloperNameCache()
        let named = await real.name(team: team, candidates: await MainActor.run {
            SignedByField.candidatePaths(bundleId: Bundle(path: app)?.bundleIdentifier ?? "", processPath: app)
        })
        check(named != nil, "the real app is named through the row (\(named ?? "nil"))")
        exit(failures == 0 ? 0 : 1)
    }
}
SWIFT
xcrun swiftc -swift-version 5 -parse-as-library -o "$TMP/row" "${SHARED[@]}" \
  "$ROOT/Sources/GUI/Views/SignedByField.swift" "$ROOT/Sources/GUI/Views/CopyableValue.swift" "$TMP/row.swift" -lsqlite3
"$TMP/row" "$DEVID_APP" "$TEAM"

echo "PASS: developer names come only from the signing team's own certificate"
