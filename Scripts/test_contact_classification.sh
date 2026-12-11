#!/usr/bin/env bash
# First-contact and changed-after-update verification, compiled from the real
# shared models and helper Insights store. The classifier is memory-only; the
# store is used only to prepare evidence before classification.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-contact.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# The verdict callback may enqueue evidence, but it must not classify by
# opening the store or reading the filesystem itself.
FILTER="$ROOT/Sources/NetExt/FilterDataProvider.swift"
VERDICT_BODY="$(awk '/override func handleNewFlow\(/,/^    }$/' "$FILTER")"
if grep -Eiq 'InsightsStore|sqlite3_|Data\(contentsOf:|FileManager|readBundleMetadata' <<<"$VERDICT_BODY"; then
    echo "contact classification: FAIL: verdict path contains disk/store access" >&2
    exit 1
fi
printf 'contact classification: PASS: verdict path has no direct disk/store access\n'

cat > "$TMP/verify.swift" <<'SWIFT'
import Foundation

@main
struct ContactHarness {
    static var failures = 0

    static func check(_ condition: Bool, _ message: String) {
        if condition {
            print("contact harness: PASS: \(message)")
        } else {
            failures += 1
            FileHandle.standardError.write(Data("contact harness: FAIL: \(message)\n".utf8))
        }
    }

    static func observation(app: String, bundle: String?, host: String, ip: String,
                            version: String? = nil, port: Int = 443, team: String? = nil,
                            decision: FlowDecision? = nil, at date: Date) -> FlowObservation {
        let connection = Connection(pid: 501, processName: app,
                                    processPath: "/Applications/\(app).app/Contents/MacOS/\(app)",
                                    processBundleId: bundle, processTeamId: team, remoteHost: host, remoteIP: ip,
                                    remotePort: port, direction: .outgoing)
        return FlowObservation(connection: connection, observedAt: date, processVersion: version, decision: decision)
    }

    static func main() {
        let now = Date()
        let app = "com.example.chat"
        let destination = "api.example.com"
        let otherDestination = "cdn.example.com"
        let root = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("freesnitch-contact-\(UUID().uuidString)")
        let support = root.appendingPathComponent("Application Support")
        try! FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        let store: InsightsStore
        do {
            store = try InsightsStore(path: support.appendingPathComponent("Insights/insights.sqlite").path,
                                      expectedUID: getuid())
        } catch {
            FileHandle.standardError.write(Data("contact harness: FAIL: store did not open: \(error)\n".utf8))
            exit(1)
        }

        // The contact set is prepared away from the verdict path.
        let known = observation(app: "Chat", bundle: app, host: destination, ip: "203.0.113.10", at: now.addingTimeInterval(-3600))
        let otherApp = observation(app: "Other", bundle: "com.example.other", host: destination, ip: "203.0.113.10", at: now.addingTimeInterval(-3500))
        // A lookup the app sent through its DNS server (#167).
        let lookup = observation(app: "Chat", bundle: app, host: "first.example.org", ip: "9.9.9.9",
                                 port: 53, at: now.addingTimeInterval(-3400))
        try! store.record([known, otherApp, lookup])
        let snapshot = try! store.contactSnapshot(now: now)
        let classifier = InsightsContactClassifier(snapshot: snapshot, now: now)

        let unseen = observation(app: "Chat", bundle: app, host: otherDestination, ip: "203.0.113.20", at: now)
        let seen = observation(app: "Chat", bundle: app, host: destination, ip: "203.0.113.10", at: now)
        let sameDestinationOtherApp = observation(app: "New", bundle: "com.example.new", host: destination, ip: "203.0.113.10", at: now)
        check(classifier.decision(for: unseen) == .firstContact, "unseen app + destination is first contact")
        let laterLookup = observation(app: "Chat", bundle: app, host: "other.example.org", ip: "9.9.9.9", port: 53, at: now)
        check(classifier.decision(for: laterLookup) == .knownContact,
              "a lookup through a DNS server the app already uses is a known contact, whatever name it asks for")
        let lookupElsewhere = observation(app: "Chat", bundle: app, host: "first.example.org", ip: "1.1.1.1", port: 53, at: now)
        check(classifier.decision(for: lookupElsewhere) == .firstContact,
              "a lookup through a DNS server the app never used is a first contact")
        check(!snapshot.contacts.contains { $0.destination == "first.example.org" },
              "a looked-up name is not stored as a contact of the app")
        check(classifier.decision(for: seen) == .knownContact, "seen app + destination is known contact")
        check(classifier.decision(for: sameDestinationOtherApp) == .firstContact,
              "a destination seen by another app is first contact for this app")
        check(classifier.decision(for: seen) == .knownContact,
              "known contact has an explicit silent allow verdict")

        // #451: a destination FreeFirewall only ever blocked for the app is not
        // a known contact, so a Deny (once, or by a rule deleted later) keeps
        // asking. One connection that got through, or one recorded before
        // decisions were kept, still makes the pair known.
        let mail = "com.example.mail"
        let mailAt = now.addingTimeInterval(-3000)
        try! store.record([
            observation(app: "Mail", bundle: mail, host: "denied.example.com", ip: "203.0.113.60",
                        decision: .blocked, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "denied.example.com", ip: "203.0.113.60",
                        decision: .blocked, at: mailAt.addingTimeInterval(1)),
            observation(app: "Mail", bundle: mail, host: "mixed.example.com", ip: "203.0.113.61",
                        decision: .blocked, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "mixed.example.com", ip: "203.0.113.61",
                        decision: .allowed, at: mailAt.addingTimeInterval(1)),
            // #640: let through because nobody answered the alert (or no
            // rules were loaded), never allowed.
            observation(app: "Mail", bundle: mail, host: "passed.example.com", ip: "203.0.113.62",
                        decision: .unfiltered, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "passed.example.com", ip: "203.0.113.62",
                        decision: .blocked, at: mailAt.addingTimeInterval(1)),
            observation(app: "Mail", bundle: mail, host: "unanswered.example.com", ip: "203.0.113.64",
                        decision: .unfiltered, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "answered.example.com", ip: "203.0.113.65",
                        decision: .unfiltered, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "answered.example.com", ip: "203.0.113.65",
                        decision: .allowed, at: mailAt.addingTimeInterval(1)),
            // A lookup let through unfiltered while only the boot rules
            // were loaded: its DNS server is known to the app.
            observation(app: "Mail", bundle: mail, host: "mail.example.org", ip: "192.0.2.53",
                        port: 53, decision: .unfiltered, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "legacy.example.com", ip: "203.0.113.63",
                        decision: nil, at: mailAt),
            observation(app: "Mail", bundle: mail, host: "legacy.example.com", ip: "203.0.113.63",
                        decision: .blocked, at: mailAt.addingTimeInterval(1)),
        ])
        func mailDecision(_ host: String, _ ip: String, port: Int = 443, at date: Date) -> InsightsContactDecision {
            let snapshot = try! store.contactSnapshot(now: date)
            return InsightsContactClassifier(snapshot: snapshot, now: date)
                .decision(for: observation(app: "Mail", bundle: mail, host: host, ip: ip, port: port, at: date))
        }
        // Lookups are kept as raw events only (never rolled up), so this
        // one is checked while those are kept.
        check(mailDecision("other.example.org", "192.0.2.53", port: 53, at: now) == .knownContact,
              "a lookup through a DNS server the app used before the rules loaded is known")
        // While the raw events are kept, and again once only the daily
        // rollups are left (past raw retention).
        for (label, date) in [("raw events", now),
                              ("daily rollups", now.addingTimeInterval(InsightsLimits.rawRetention + 24 * 60 * 60))] {
            check(mailDecision("denied.example.com", "203.0.113.60", at: date) == .firstContact,
                  "\(label): a destination the app was only ever blocked from is asked about again")
            check(mailDecision("mixed.example.com", "203.0.113.61", at: date) == .knownContact,
                  "\(label): a destination the app got through to once stays known, blocked ones besides")
            check(mailDecision("unanswered.example.com", "203.0.113.64", at: date) == .firstContact,
                  "\(label): a destination the app only reached through an alert nobody answered is asked about again")
            check(mailDecision("passed.example.com", "203.0.113.62", at: date) == .firstContact,
                  "\(label): unanswered and blocked connections together still don't make a known contact")
            check(mailDecision("answered.example.com", "203.0.113.65", at: date) == .knownContact,
                  "\(label): a destination allowed once stays known, an unanswered alert besides")
            check(mailDecision("other.example.org", "192.0.2.54", port: 53, at: date) == .firstContact,
                  "\(label): a lookup through a DNS server the app never used is still asked about")
            check(mailDecision("legacy.example.com", "203.0.113.63", at: date) == .knownContact,
                  "\(label): history recorded before decisions were kept still counts")
        }

        let stale = InsightsContactSnapshot(contacts: snapshot.contacts,
                                            preparedAt: now.addingTimeInterval(-InsightsLimits.maxContactSnapshotAge - 1))
        let malformed = InsightsContactSnapshot(contacts: [InsightsContact(appIdentity: app, destination: "not a destination")],
                                                preparedAt: now)
        check(!InsightsContactClassifier(snapshot: nil, now: now).isAvailable &&
              InsightsContactClassifier(snapshot: nil, now: now).decision(for: seen) == .askHistoryUnavailable,
              "unavailable history retains existing Alert ask semantics")
        check(InsightsContactClassifier(snapshot: stale, now: now).decision(for: seen) == .askHistoryUnavailable,
              "stale history retains existing Alert ask semantics")
        check(InsightsContactClassifier(snapshot: malformed, now: now).decision(for: seen) == .askHistoryUnavailable,
              "malformed history retains existing Alert ask semantics")

        // #372: a contact counts only for the team Insights saw sign the
        // bundle id. Another Developer ID can sign its own binary as
        // com.example.browser; it must be asked about, not let through.
        let browser = "com.example.browser"
        let realTeam = "AAAAAAAAAA"
        let otherTeam = "BBBBBBBBBB"
        // Recorded before teams were: no team on the row, none kept.
        let legacy = observation(app: "Browser", bundle: browser, host: "old.example.com", ip: "203.0.113.50",
                                 at: now.addingTimeInterval(-5000))
        try! store.record([legacy])
        var teamSnapshot = try! store.contactSnapshot(now: now)
        var teamClassifier = InsightsContactClassifier(snapshot: teamSnapshot, now: now)
        check(teamSnapshot.appTeams[browser] == nil, "a contact recorded without a team leaves no team behind")
        check(teamClassifier.decision(for: observation(app: "Browser", bundle: browser, host: "old.example.com",
                                                       ip: "203.0.113.50", team: realTeam, at: now)) == .knownContact,
              "a contact recorded before teams were known keeps counting for its app")

        let real = observation(app: "Browser", bundle: browser, host: "mail.example.com", ip: "203.0.113.51",
                               team: realTeam, at: now.addingTimeInterval(-4000))
        try! store.record([real])
        teamSnapshot = try! store.contactSnapshot(now: now)
        teamClassifier = InsightsContactClassifier(snapshot: teamSnapshot, now: now)
        check(teamSnapshot.appTeams[browser] == realTeam, "the first team seen signing a bundle id is kept")
        let realAgain = observation(app: "Browser", bundle: browser, host: "mail.example.com", ip: "203.0.113.51",
                                    team: realTeam, at: now)
        let impostor = observation(app: "Browser", bundle: browser, host: "mail.example.com", ip: "203.0.113.51",
                                   team: otherTeam, at: now)
        let impostorOld = observation(app: "Browser", bundle: browser, host: "old.example.com", ip: "203.0.113.50",
                                      team: otherTeam, at: now)
        let unsignedImpostor = observation(app: "Browser", bundle: browser, host: "mail.example.com",
                                           ip: "203.0.113.51", at: now)
        check(teamClassifier.decision(for: realAgain) == .knownContact,
              "the team that signed the app still gets its known contacts")
        check(teamClassifier.decision(for: impostor) == .firstContact,
              "another team's binary with the same bundle id is asked about")
        check(teamClassifier.decision(for: impostorOld) == .firstContact,
              "another team cannot use contacts recorded before the team was known either")
        check(teamClassifier.decision(for: unsignedImpostor) == .firstContact,
              "a process with the bundle id but no team does not match a recorded team")
        let impostorConnection = Connection(pid: 502, processName: "Browser",
                                            processPath: "/tmp/Browser", processBundleId: browser,
                                            processTeamId: otherTeam, remoteHost: "new.example.com",
                                            remoteIP: "203.0.113.52", remotePort: 443, direction: .outgoing)
        check(teamClassifier.knownDestinationCount(for: impostorConnection) == 0,
              "the alert does not credit another team with the app's history")

        // The impostor's own flows are recorded but never take the team over.
        try! store.record([observation(app: "Browser", bundle: browser, host: "evil.example.net", ip: "198.51.100.9",
                                       team: otherTeam, at: now.addingTimeInterval(-60))])
        teamSnapshot = try! store.contactSnapshot(now: now)
        teamClassifier = InsightsContactClassifier(snapshot: teamSnapshot, now: now)
        check(teamSnapshot.appTeams[browser] == realTeam, "a later team never replaces the first one")
        check(teamClassifier.decision(for: impostor) == .firstContact,
              "after the impostor is recorded it still does not count as the app")

        // A snapshot written before #372 decodes, with no teams.
        var oldJSON = try! JSONSerialization.jsonObject(with: JSONEncoder().encode(teamSnapshot)) as! [String: Any]
        oldJSON.removeValue(forKey: "appTeams")
        let decodedOld = try? JSONDecoder().decode(InsightsContactSnapshot.self,
                                                   from: JSONSerialization.data(withJSONObject: oldJSON))
        check(decodedOld?.appTeams.isEmpty == true, "a snapshot without teams still decodes")
        let badTeam = InsightsContactSnapshot(contacts: teamSnapshot.contacts,
                                              appTeams: [browser: String(repeating: "A", count: 65)], preparedAt: now)
        check(InsightsContactClassifier(snapshot: badTeam, now: now).decision(for: realAgain) == .askHistoryUnavailable,
              "a snapshot with a malformed team keeps the existing ask behaviour")

        // Version 1 is the baseline. Version 2 adds one destination and keeps
        // the old one. Unknown version metadata is never replaced by a guess.
        let v1Old = observation(app: "Chat", bundle: app, host: destination, ip: "203.0.113.10",
                                version: "1.0 (1)", at: now.addingTimeInterval(-7200))
        let v1Repeat = observation(app: "Chat", bundle: app, host: destination, ip: "203.0.113.10",
                                   version: "1.0 (1)", at: now.addingTimeInterval(-7000))
        let v2Old = observation(app: "Chat", bundle: app, host: destination, ip: "203.0.113.10",
                                version: "1.0 (2)", at: now.addingTimeInterval(-1800))
        let v2New = observation(app: "Chat", bundle: app, host: "new.example.com", ip: "203.0.113.30",
                                version: "1.0 (2)", at: now.addingTimeInterval(-1700))
        let unknownNew = observation(app: "Chat", bundle: app, host: "unknown.example.com", ip: "203.0.113.40",
                                     version: nil, at: now.addingTimeInterval(-1000))
        try! store.record([v1Old, v1Repeat, v2Old, v2New, unknownNew])
        let report = try! store.report(for: InsightsQuery(kind: .findings,
                                                          since: now.addingTimeInterval(-24 * 60 * 60),
                                                          limit: 50), now: now)
        let updateFinding = report.findings.first { $0.destination == "new.example.com" }
        check(updateFinding?.wording == "New since update", "version 2 new destination is a new-after-update finding")
        check(updateFinding?.oldVersion == "1.0 (1)" && updateFinding?.newVersion == "1.0 (2)",
              "finding includes both old and new app builds")
        check(updateFinding.map { abs($0.firstSeen.timeIntervalSince(v2New.observedAt)) < 0.001 && $0.connectionCount == 1 } ?? false,
              "finding includes first seen and connection count")
        check(!report.findings.contains { $0.destination == destination && $0.versionKnown },
              "a destination already present in version 1 is not flagged for version 2")
        let unknownFinding = report.findings.first { $0.destination == "unknown.example.com" }
        check(unknownFinding?.versionKnown == false && unknownFinding?.newVersion == nil &&
              unknownFinding?.versionLabel == "Version not known",
              "unknown app version is labelled unknown and never guessed")

        // Constructing a proposed rule is still only a proposal. Nothing in a
        // finding mutates the stored rules or creates an enforcement action.
        let proposal = updateFinding?.proposedRule()
        check(proposal != nil && proposal?.rule().action == .deny,
              "a finding may offer the existing human-accepted proposed-rule flow")
        check(proposal?.rule().groupName == "Insights",
              "a finding proposal is marked as an Insights proposal")
        check(report.findings.count > 0, "findings are first-class report rows")

        // A kept team lives as long as the app's history does, no longer.
        let day: TimeInterval = 24 * 60 * 60
        try! store.prune(now: now.addingTimeInterval(20 * day))
        check((try! store.contactSnapshot(now: now.addingTimeInterval(20 * day))).appTeams[browser] == realTeam,
              "the team is kept while the app's rollups are")
        try! store.prune(now: now.addingTimeInterval(400 * day))
        check((try! store.contactSnapshot(now: now.addingTimeInterval(400 * day))).appTeams.isEmpty,
              "the team goes once the app has no history left")

        try? FileManager.default.removeItem(at: root)
        if failures > 0 {
            FileHandle.standardError.write(Data("contact harness: \(failures) failure(s)\n".utf8))
            exit(1)
        }
        print("contact harness: PASS: all checks")
    }
}
SWIFT

mkdir -p "$TMP/build"
xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -parse-as-library \
  -o "$TMP/build/run" \
  $(ls "$ROOT"/Sources/Helper/*.swift | rg -v '/main.swift$') \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/verify.swift"

"$TMP/build/run"
printf 'contact classification: PASS\n'
