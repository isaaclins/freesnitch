#!/usr/bin/env bash
# Harness for downloads that trickle in and never go quiet (issue #915).
#
# A request's own timeout starts over whenever data arrives, so it never ends
# these. Compiled from the real sources and run over real connections to a
# small server on 127.0.0.1, it checks that a blocklist, an IP feed and the
# network owner lookup are each given up on, and that the list and the feed
# keep the entries they already had.
#
# Nothing here measures time: the server notes whether the client hung up or
# whether it got to send everything.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freefirewall-download-limit.XXXXXX")"
server=""
trap '[ -n "$server" ] && kill "$server" 2>/dev/null; rm -rf "$TMP"' EXIT

cat > "$TMP/server.py" <<'PY'
import http.server, os, sys, time

folder = sys.argv[1]
GOOD = {"/list": b"kept.example\n", "/feed": b"203.0.113.0/24\n"}
served = set()

def note(name, text):
    path = os.path.join(folder, name)
    with open(path + ".tmp", "w") as f: f.write(text)
    os.rename(path + ".tmp", path)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        # The first answer is a good one, so there is something to keep.
        if self.path in GOOD and self.path not in served:
            served.add(self.path)
            self.wfile.write(GOOD[self.path]); return
        ending = "finished"
        try:
            # Past what macOS collects before it hands over anything.
            self.wfile.write(b"# filler\n" * 500)
            for _ in range(300): self.wfile.write(b"#"); time.sleep(0.1)
            self.wfile.write(b"\nlate.example\n198.51.100.0/24\n")
        except OSError: ending = "hung up"
        note(self.path[1:] + ".ending", ending)
    def log_message(self, *args): pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
note("port", str(server.server_port))
server.serve_forever()
PY

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct Verify {
    static var failures = 0

    static func expect(_ condition: Bool, _ message: String) {
        if !condition { failures += 1; print("FAIL \(message)") }
    }

    /// Who ended the trickling download. The count only ends a run whose
    /// request never reached the server.
    static func ending(_ name: String) async -> String {
        let file = CommandLine.arguments[1] + "/\(name).ending"
        for _ in 0..<1200 {
            if let text = try? String(contentsOfFile: file, encoding: .utf8) { return text }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return "never asked"
    }

    static func main() async throws {
        let folder = CommandLine.arguments[1]
        let base = "http://127.0.0.1:" + (try String(contentsOfFile: folder + "/port", encoding: .utf8))
        let store = try RuleStore(path: folder + "/rules.sqlite")
        let profile = Profile.defaultName
        // Nothing here may reach the real internet.
        for list in store.allBlocklists() where list.enabled {
            try store.setBlocklistEnabled(id: list.id, profileName: profile, enabled: false)
        }
        let list = try store.addCustomBlocklist(name: "Slow", url: base + "/list", profileName: profile,
                                                allowLocalhostHTTPForInjectedTest: true)
        let manager = BlocklistManager(store: store)
        manager.ipFeedFetcher = { [unowned manager] _ in
            await manager.downloadIPFeed(from: URL(string: base + "/feed")!)
        }
        for feed in manager.ipFeeds() where feed.enabled { manager.setIPFeedEnabled(idString: feed.id.uuidString, enabled: false) }
        let feedID = manager.ipFeeds()[0].id
        manager.setIPFeedEnabled(idString: feedID.uuidString, enabled: true)

        let first = await manager.refreshAll()
        expect(first.isComplete && manager.domains == ["kept.example"], "the first list download works")
        expect(manager.currentIPBlocklist().contains("203.0.113.7"), "the first feed download works")
        let savedAt = store.blocklist(id: list.id)?.lastUpdated

        manager.downloadTimeLimit = 5
        let second = await manager.refreshAll()
        let listEnding = await ending("list")
        expect(listEnding == "hung up", "a trickling list is given up on, got: \(listEnding)")
        expect(second.failedLists == ["Slow"], "it counts as a failed download, got \(second.failedLists)")
        expect(manager.domains == ["kept.example"], "it keeps its names, got \(manager.domains)")
        expect(store.blocklist(id: list.id)?.lastUpdated == savedAt, "it doesn't look freshly updated")

        let feedEnding = await ending("feed")
        expect(feedEnding == "hung up", "a trickling feed is given up on, got: \(feedEnding)")
        let feed = manager.ipFeeds().first { $0.id == feedID }
        expect(feed?.lastError != nil && feed?.keptLastDownload == true, "it counts as a failed download")
        expect(manager.currentIPBlocklist().contains("203.0.113.7") && !manager.currentIPBlocklist().contains("198.51.100.7"),
               "it keeps its addresses")

        let (record, _, failure) = await EndpointOwnerLookup.registration(at: URL(string: base + "/owner")!, timeLimit: 5)
        let ownerEnding = await ending("owner")
        expect(ownerEnding == "hung up", "a trickling owner lookup is given up on, got: \(ownerEnding)")
        expect(record == nil && failure != nil, "it says that it failed")

        if failures > 0 { exit(1) }
        print("download time limit harness: PASS")
    }
}
SWIFT

# The lookup shares its file with the SwiftUI view that shows it.
{ echo 'import Foundation'
  awk '/^enum EndpointOwnerLookup /{f=1} f{print} f&&/^}$/{exit}' "$ROOT/Sources/GUI/Views/EndpointDetails.swift"
} > "$TMP/lookup.swift"

# shellcheck disable=SC2046
xcrun swiftc -parse-as-library -o "$TMP/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | grep -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift "$TMP/lookup.swift" "$TMP/verify.swift"
python3 -I "$TMP/server.py" "$TMP" &
server=$!
for _ in $(seq 100); do [ -s "$TMP/port" ] && break; sleep 0.1; done
"$TMP/run" "$TMP"
