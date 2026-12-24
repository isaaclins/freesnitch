#!/usr/bin/env bash
# The name FreeFirewall fills in for a new blocklist is the list's own
# "Title:" line, and nothing else (#856).
#
# Compiles the shipping parser and reads headers copied from real lists, plus
# a small loopback server for the download: only the start of a list is read,
# and an error page never names one.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-blocklist-title.XXXXXX")"
server=""
trap '[ -n "$server" ] && kill "$server" 2>/dev/null; rm -rf "$TMP"' EXIT

cat > "$TMP/server.py" <<'PY'
import http.server, os, sys, time

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/moved":
            self.send_response(302); self.send_header("Location", "/titled"); self.end_headers(); return
        if self.path == "/missing":
            self.send_response(404); self.end_headers()
            self.wfile.write(b"# Title: Error page\n"); return
        self.send_response(200); self.end_headers()
        if self.path == "/untitled":
            self.wfile.write(b"# A hosts file\n0.0.0.0 a.example\n"); return
        if self.path == "/titled":
            self.wfile.write(b"! Title: Served\n||a.example^\n"); return
        if self.path == "/trickle":
            # Never silent for long, so only a total time limit ends it. It
            # stays under the 512 bytes macOS collects before it hands over
            # anything, so a limit checked as bytes arrive comes too late. The
            # result says who ended it, however fast this machine is.
            result = "finished"
            try:
                for _ in range(400): self.wfile.write(b"#"); time.sleep(0.1)
            except OSError: result = "hung up"
            with open(sys.argv[3] + ".tmp", "w") as f: f.write(result)
            os.rename(sys.argv[3] + ".tmp", sys.argv[3]); return
        # An endless list: the client has to hang up by itself.
        self.wfile.write(b"# Title: Endless\n")
        try:
            while True: self.wfile.write(b"# filler\n" * 1000)
        except OSError:
            open(sys.argv[2], "w").close()
    def log_message(self, *args): pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(sys.argv[1] + ".tmp", "w") as f: f.write(str(server.server_port))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
server.serve_forever()
PY

cat > "$TMP/check.swift" <<'SWIFT'
import Foundation

@main
struct Check {
    static func main() async {
        var failures = 0
        func expect(_ got: String?, _ want: String?, _ what: String) {
            if got != want {
                failures += 1
                print("FAIL \(what): got \(got ?? "nil"), want \(want ?? "nil")")
            }
        }
        func title(_ text: String, _ want: String?, _ what: String) {
            expect(BlocklistTitle.parse(text), want, what)
        }

        title("# Title: StevenBlack/hosts\n#\n# This hosts file is a merged collection\n", "StevenBlack/hosts", "hosts list")
        title("[Adblock Plus]\n! Version: 202612230708\n! Title: oisd big\n||a.example^\n", "oisd big", "Adblock list")
        title("!\r\n! Title: AdGuard DNS filter\r\n! Description: x\r\n", "AdGuard DNS filter", "Windows line endings")
        title("\u{FEFF}# -----\n#   P A C K  D E T A I L S\n# Title: GoodbyeAds\n", "GoodbyeAds", "byte order mark and a banner")
        title("\n### TITLE:   Two   spaces  \n", "Two spaces", "case and spacing")
        title("# Blocklist for use with hosts files to block ads\n127.0.0.1 a.example\n", nil, "a sentence is not a title")
        title("# Subtitle: no\n# The title: no\n", nil, "the label starts the comment")
        title("0.0.0.0 a.example\n# Title: Too late\n", nil, "a comment among the entries")
        title("# Title:\n# Title: Second\n", "Second", "an empty title is skipped")
        title("<!DOCTYPE html><title>Page</title>", nil, "a web page")
        title("", nil, "an empty list")
        title("# Title: safe\u{202E}txt\u{0007}\n", "safetxt", "hidden characters are dropped")
        title("# Title: " + String(repeating: "a", count: 500) + "\n",
              String(repeating: "a", count: BlocklistTitle.maximumLength), "a long title is cut")
        let heavy = BlocklistTitle.parse("# Title: " + String(repeating: "👨‍👩‍👧‍👦", count: 60) + "\n") ?? ""
        if heavy.isEmpty || heavy.utf8.count > 256 { failures += 1; print("FAIL a title fits the 256 stored bytes") }

        let base = CommandLine.arguments[1]
        func fetch(_ path: String) async -> String? {
            switch await BlocklistTitle.fetch(from: URL(string: base + path)!) {
            case .title(let title): return title
            case .untitled: return "(untitled)"
            case .unreadable: return "(unreadable)"
            }
        }
        expect(await fetch("/titled"), "Served", "download")
        expect(await fetch("/moved"), "Served", "a redirect")
        let secure = URL(string: "https://lists.example/a"), plain = URL(string: "http://lists.example/a")
        if BlocklistTitle.mayFollowRedirect(from: secure, to: plain) || !BlocklistTitle.mayFollowRedirect(from: secure, to: secure) {
            failures += 1; print("FAIL a redirect may not leave HTTPS")
        }
        expect(await fetch("/missing"), "(unreadable)", "an error page")
        expect(await fetch("/untitled"), "(untitled)", "a list without a title")
        let dead = await BlocklistTitle.fetch(from: URL(string: "http://127.0.0.1:1/")!)
        if dead != .unreadable { failures += 1; print("FAIL a server that isn't there is unreadable") }

        func paste(_ old: String, _ new: String, _ want: Bool) {
            if BlocklistTitle.isPaste(from: old, to: new) != want { failures += 1; print("FAIL paste \(old) -> \(new)") }
        }
        paste("", "https://a.example/list", true)
        paste("https://a.example/a-long-list.txt", "https://b.example/x", true)
        paste("https://a.example/one", "https://a.example/two", true)
        paste("https://a.exampl", "https://a.example", false)
        paste("https://a.example", "https://a.exampl", false)
        paste("https://a.example/list", "", false)
        paste("htps://a.example", "https://a.example", false)
        expect(await fetch("/endless"), "Endless", "an endless list")
        // Checked while this process lives: its exit would close the
        // connection too and hide a download that was never stopped.
        for _ in 0..<50 where !FileManager.default.fileExists(atPath: CommandLine.arguments[2]) {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        if !FileManager.default.fileExists(atPath: CommandLine.arguments[2]) {
            failures += 1; print("FAIL the rest of an endless list kept downloading")
        }

        let slow = await BlocklistTitle.fetch(from: URL(string: base + "/trickle")!, timeout: 3)
        // The server writes this when the client hangs up or when it has sent
        // everything. The count only ends a run whose request never got there.
        var ending: String?
        for _ in 0..<1200 where ending == nil {
            ending = try? String(contentsOfFile: CommandLine.arguments[3], encoding: .utf8)
            if ending == nil { try? await Task.sleep(nanoseconds: 100_000_000) }
        }
        if slow != .unreadable || ending != "hung up" {
            failures += 1; print("FAIL a list that trickles in is given up on")
        }

        if failures > 0 { exit(1) }
        print("blocklist title: PASS")
    }
}
SWIFT

xcrun swiftc -parse-as-library -o "$TMP/run" "$ROOT"/Sources/Shared/*.swift "$TMP/check.swift"
python3 "$TMP/server.py" "$TMP/port" "$TMP/hung-up" "$TMP/trickle-end" &
server=$!
for _ in $(seq 100); do [ -s "$TMP/port" ] && break; sleep 0.1; done
"$TMP/run" "http://127.0.0.1:$(cat "$TMP/port")" "$TMP/hung-up" "$TMP/trickle-end"
