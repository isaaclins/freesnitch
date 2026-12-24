#!/usr/bin/env bash
# Regression harness for duplicate rules from Alert mode.
#
# A process that opens the same new connection several times in a row raised
# one question per address or port. Answering each with "remember" stored one
# identical rule per answer: on one Mac, 71 of 626 rules were exact copies,
# most of them created within five seconds of each other.
#
# Two things are asserted here, compiled from the real Sources/Shared and
# Sources/GUI/ViewModels/AlertQuestionQueue.swift:
#   - a remembered rule that would repeat a stored one is not stored again:
#     the stored rule's hit count goes up by one instead, and an expiry only
#     ever grows. Rules that differ in anything the matcher or the user can
#     tell apart (verdict, profile, port, scope, enabled...) are not merged.
#   - a remembered answer closes every other waiting question its rule
#     decides, with the same verdict and without remembering again, so one
#     answer is enough. Questions the rule does not decide stay open.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-rule-dedupe.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("rule dedupe: PASS: \(what)")
    } else {
        print("rule dedupe: FAIL: \(what)")
        failures += 1
    }
}

let now = Date(timeIntervalSince1970: 1_800_000_000)

func rule(host: String? = "pypi.org", ip: String? = nil, port: Int? = nil,
          action: RuleAction = .allow, scope: RuleScope = .domain,
          path: String? = "/usr/bin/python3", bundle: String? = nil, team: String? = nil,
          profile: String = "default", enabled: Bool = true, temporary: Bool = false,
          expiresAt: Date? = nil, hits: Int = 0) -> Rule {
    Rule(processBundleId: bundle, processTeamId: team, processPath: path, processName: "python3",
         remoteHost: host, remoteIP: ip, remotePort: port, action: action, scope: scope,
         profile: profile, enabled: enabled, temporary: temporary,
         createdAt: now.addingTimeInterval(-60), expiresAt: expiresAt, hitCount: hits)
}

// MARK: - A remembered rule that repeats a stored one

do {
    let stored = rule(hits: 4)
    let other = rule(host: "files.pythonhosted.org")
    let incoming = rule()
    let result = RuleDuplicates.absorbing(incoming, into: [other, stored], at: now)
    check(result != nil, "an identical remembered rule is absorbed by the stored one")
    check(result?.rules.count == 2, "absorbing stores no new rule")
    check(result?.keptID == stored.id, "absorbing names the stored rule that was kept")
    let kept = result?.rules.first { $0.id == stored.id }
    check(kept?.hitCount == 5, "the stored rule's hit count goes up by one")
    check(kept?.lastUsedAt == now, "the stored rule is marked used now")
    check(result?.rules.contains { $0.id == incoming.id } == false, "the incoming copy is not stored")
    check(result?.rules.first { $0.id == other.id } == other, "other rules are left exactly as they were")
}

do {
    let stored = rule(host: "PyPI.org.")
    check(RuleDuplicates.absorbing(rule(host: "pypi.org"), into: [stored], at: now) != nil,
          "host names compare like DNS: case and a final root dot do not matter")
}

do {
    let learned = rule(bundle: "org.python.python", team: "ABCDE12345")
    check(RuleDuplicates.absorbing(rule(bundle: "org.python.python"), into: [learned], at: now) != nil,
          "a stored rule that has since learned its team still absorbs a copy without one")
    check(RuleDuplicates.absorbing(rule(bundle: "org.python.python", team: "ZZZZZ99999"), into: [learned], at: now) == nil,
          "two different signing teams are not the same rule")
}

do {
    let base = rule()
    let different: [(Rule, String)] = [
        (rule(action: .deny), "the verdict"),
        (rule(host: "test.pypi.org"), "the host"),
        (rule(host: nil, ip: "151.101.0.223", scope: .ip), "host versus address"),
        (rule(port: 443), "the port"),
        (rule(host: nil, scope: .process), "the scope"),
        (rule(path: "/opt/homebrew/bin/python3"), "the process path"),
        (rule(profile: "work"), "the profile"),
        (rule(temporary: true), "temporary versus kept"),
    ]
    for (incoming, what) in different {
        check(RuleDuplicates.absorbing(incoming, into: [base], at: now) == nil,
              "a rule that differs in \(what) is not a copy")
    }
    var lower = rule()
    lower.priority = base.priority + 1
    check(RuleDuplicates.absorbing(lower, into: [base], at: now) == nil,
          "a rule with another priority is not a copy")
    var grouped = rule()
    grouped.groupName = "Python"
    check(RuleDuplicates.absorbing(grouped, into: [base], at: now) == nil,
          "a rule in another group is not a copy")
}

do {
    let disabled = rule(enabled: false)
    check(RuleDuplicates.absorbing(rule(), into: [disabled], at: now) == nil,
          "a disabled stored rule does not absorb an answer: the user turned it off on purpose")
}

do {
    let soon = now.addingTimeInterval(3600)
    let later = now.addingTimeInterval(86400)
    let shortLived = rule(expiresAt: soon)
    let kept1 = RuleDuplicates.absorbing(rule(expiresAt: later), into: [shortLived], at: now)?.rules.first
    check(kept1?.expiresAt == later, "a later expiry stretches the stored rule's expiry")
    let kept2 = RuleDuplicates.absorbing(rule(expiresAt: nil), into: [shortLived], at: now)?.rules.first
    check(kept2 != nil && kept2?.expiresAt == nil, "a remembered-forever answer makes an expiring copy permanent")
    let forever = rule(expiresAt: nil)
    let kept3 = RuleDuplicates.absorbing(rule(expiresAt: soon), into: [forever], at: now)?.rules.first
    check(kept3 != nil && kept3?.expiresAt == nil, "an expiring answer never shortens a permanent rule")
    let expired = rule(expiresAt: now.addingTimeInterval(-1))
    check(RuleDuplicates.absorbing(rule(), into: [expired], at: now) == nil,
          "a stored rule that has already expired does not absorb an answer")
}

do {
    check(RuleDuplicates.absorbing(rule(), into: [], at: now) == nil, "with no stored rules nothing is absorbed")
    let maxed = rule(hits: Int(Int32.max))
    let kept = RuleDuplicates.absorbing(rule(), into: [maxed], at: now)?.rules.first
    check(kept?.hitCount == Int(Int32.max), "the hit count saturates at the stored maximum instead of overflowing")
}

// MARK: - The helper stores a command line answer the same way

do {
    // `freesnitch alerts answer --remember` stores its rule in the helper,
    // stamped with the profile active as the change commits (#201).
    let stored = rule(profile: "work", hits: 2)
    var draft = RuleStore.PolicyDraft(mode: .alert, rules: [stored], activeProfileName: "work")
    let kept = draft.rememberInActiveProfile(rule(profile: "default"), at: now)
    check(draft.rules.count == 1, "a command line answer that repeats a stored rule stores no new rule")
    check(kept.id == stored.id && kept.hitCount == 3,
          "the command line answer reports the stored rule it counted, with one more hit")

    var other = RuleStore.PolicyDraft(mode: .alert, rules: [stored], activeProfileName: "home")
    let added = other.rememberInActiveProfile(rule(profile: "default"), at: now)
    check(other.rules.count == 2 && added.profile == "home" && added.id != stored.id,
          "the same answer in another active profile is a new rule there")

    // A retry of a save the firewall refused after it was written sends the
    // same rule, same id, again: it replaces that row instead of adding one.
    var retried = RuleStore.PolicyDraft(mode: .alert, rules: [], activeProfileName: "work")
    let first = retried.rememberInActiveProfile(rule(profile: "work"), at: now)
    let again = retried.rememberInActiveProfile(first, at: now)
    check(retried.rules.count == 1 && again.id == first.id && again.hitCount == first.hitCount,
          "a retried remembered answer replaces its own row and counts no extra hit")
}

// MARK: - Retrying an answer that was merged into a stored rule (#834)

do {
    // The helper's rememberRule: the first save is merged into a stored rule
    // and written, then the firewall refuses it, so the app shows the answer
    // as unsaved and its retry sends the same rule, same id, again.
    let stored = rule(profile: "work", hits: 2)
    let answer = rule(profile: "work")
    var draft = RuleStore.PolicyDraft(mode: .alert, rules: [stored], activeProfileName: "work")
    var merges = RememberedAnswerMerges()
    func remember(_ incoming: Rule) -> Rule {
        let kept = draft.rememberInActiveProfile(incoming, at: now,
                                                 mergedBefore: merges.rule(mergedFrom: incoming.id))
        merges.record(answer: incoming.id, storedAs: kept.id)
        return kept
    }
    let first = remember(answer)
    check(first.id == stored.id && first.hitCount == 3, "the first save of a merged answer counts one hit")
    let retry = remember(answer)
    let retryAgain = remember(answer)
    check(draft.rules.count == 1, "retrying a merged answer stores no rule")
    check(retry.id == stored.id && retryAgain.id == stored.id,
          "a retried merged answer reports the stored rule it was merged into")
    check(draft.rules.first?.hitCount == 3, "retrying a merged answer adds no hit beyond the first")

    // Another answer with a new id that repeats the same rule is a new use.
    _ = remember(rule(profile: "work"))
    check(draft.rules.first?.hitCount == 4, "a different answer that repeats the rule still counts its hit")

    // An answer stored as its own row needs no record; its retry still finds it.
    var fresh = RuleStore.PolicyDraft(mode: .alert, rules: [], activeProfileName: "work")
    var freshMerges = RememberedAnswerMerges()
    let own = fresh.rememberInActiveProfile(answer, at: now, mergedBefore: freshMerges.rule(mergedFrom: answer.id))
    freshMerges.record(answer: answer.id, storedAs: own.id)
    check(freshMerges.rule(mergedFrom: answer.id) == nil, "an answer stored as its own rule is not recorded as merged")
    let ownRetry = fresh.rememberInActiveProfile(answer, at: now, mergedBefore: freshMerges.rule(mergedFrom: answer.id))
    check(fresh.rules.count == 1 && ownRetry.id == own.id && ownRetry.hitCount == own.hitCount,
          "retrying an answer stored as its own rule adds no hit")

    // The rule it was merged into is gone (deleted meanwhile): the retry is
    // remembered afresh instead of being lost.
    var gone = RuleStore.PolicyDraft(mode: .alert, rules: [], activeProfileName: "work")
    let afresh = gone.rememberInActiveProfile(answer, at: now, mergedBefore: stored.id)
    check(gone.rules.count == 1 && afresh.id == answer.id,
          "a retry whose merged rule was deleted is stored as a new rule")

    // The rule it was merged into no longer says the same (turned off, or
    // the user is in another profile now): the retry is remembered afresh.
    var disabled = RuleStore.PolicyDraft(mode: .alert, rules: [rule(profile: "work", enabled: false)],
                                         activeProfileName: "work")
    let offID = disabled.rules[0].id
    let afterOff = disabled.rememberInActiveProfile(answer, at: now, mergedBefore: offID)
    check(disabled.rules.count == 2 && afterOff.id == answer.id,
          "a retry whose merged rule was turned off is stored as a new rule")
    var switched = RuleStore.PolicyDraft(mode: .alert, rules: [stored], activeProfileName: "home")
    let afterSwitch = switched.rememberInActiveProfile(answer, at: now, mergedBefore: stored.id)
    check(switched.rules.count == 2 && afterSwitch.id == answer.id && afterSwitch.profile == "home",
          "a retry after switching profile is stored in the active profile")

    var expired = RuleStore.PolicyDraft(mode: .alert,
                                        rules: [rule(profile: "work", expiresAt: now.addingTimeInterval(-1))],
                                        activeProfileName: "work")
    let afterExpiry = expired.rememberInActiveProfile(answer, at: now, mergedBefore: expired.rules[0].id)
    check(expired.rules.count == 2 && afterExpiry.id == answer.id,
          "a retry whose merged rule has expired is stored as a new rule")

    // The record is bounded.
    var bounded = RememberedAnswerMerges()
    let oldest = UUID()
    bounded.record(answer: oldest, storedAs: stored.id)
    for _ in 0..<RememberedAnswerMerges.capacity { bounded.record(answer: UUID(), storedAs: stored.id) }
    check(bounded.rule(mergedFrom: oldest) == nil, "the record forgets its oldest answers past its capacity")
}

// MARK: - One answer closes the waiting questions its rule decides

final class Replies {
    var answers: [(allow: Bool, remember: Bool)] = []
    var reply: (Bool, Bool) -> Void { { [self] in answers.append(($0, $1)) } }
}

func connection(_ app: String = "python3", host: String = "pypi.org",
                ip: String = "151.101.0.223", port: Int = 443) -> Connection {
    Connection(pid: 42, processName: app, processPath: "/usr/bin/\(app)",
               remoteHost: host, remoteIP: ip, remotePort: port)
}

do {
    var queue: [PendingConnectionAlert] = []
    let replies = Replies()
    var ids: [UUID] = []
    for c in [connection(), connection(ip: "151.101.64.223"), connection(port: 80),
              connection(host: "files.pythonhosted.org"), connection("node")] {
        if case .asked(let alert) = queue.admit(c, allowAsKnownContact: false, capacity: 12, reply: replies.reply).arrival {
            ids.append(alert.id)
        }
    }
    check(ids.count == 5, "two more addresses, another port, another host and another app each ask their own question")

    let answered = ids[0]
    _ = queue.closeAlert(id: answered, because: .answeredHere(allow: true, remember: true))?.answer()
    guard let remembered = connection().rememberedRule(scope: .thisHost, allow: true,
                                                       profile: "default", expiresAt: nil) else {
        check(false, "the answered connection makes a host rule")
        exit(1)
    }
    let decided = queue.idsDecided(by: remembered, alongside: [])
    check(Set(decided) == Set([ids[1], ids[2]]),
          "the host rule decides the same app's questions for the other address and port, and no others")

    for id in decided {
        let closed = queue.closeAlert(id: id, because: .decidedByRememberedRule(allow: true))
        check(closed?.logLines.count == 1 && closed?.logLines.first?.level == "info",
              "closing a question the rule decided writes one line")
        closed?.answer()
    }
    check(queue.map(\.id) == [ids[3], ids[4]], "only the questions the rule does not decide stay open")
    check(replies.answers.count == 3, "the answered question and the two it decided each got one answer")
    check(replies.answers.dropFirst().allSatisfy { $0.allow && !$0.remember },
          "questions the rule decided get its verdict and do not remember a second rule")
}

do {
    var queue: [PendingConnectionAlert] = []
    let replies = Replies()
    _ = queue.admit(connection(), allowAsKnownContact: false, capacity: 12, reply: replies.reply)
    var disabled = connection().rememberedRule(scope: .thisHost, allow: false, profile: "default", expiresAt: nil)!
    disabled.enabled = false
    check(queue.idsDecided(by: disabled, alongside: []).isEmpty, "a disabled rule decides no waiting question")
    let deny = connection().rememberedRule(scope: .thisHost, allow: false, profile: "default", expiresAt: nil)!
    let closed = queue.closeAlert(id: queue[0].id, because: .decidedByRememberedRule(allow: false))
    closed?.answer()
    check(deny.action == .deny && replies.answers.first.map { !$0.allow && !$0.remember } == true,
          "a remembered deny closes the questions it decides with deny")
}

do {
    // An Ask rule above the new rule keeps asking about what it covers: the
    // firewall would still ask, so that question must stay open (#824).
    var queue: [PendingConnectionAlert] = []
    let replies = Replies()
    var ids: [UUID] = []
    for c in [connection(), connection(ip: "151.101.64.223"), connection(port: 80)] {
        if case .asked(let alert) = queue.admit(c, allowAsKnownContact: false, capacity: 12, reply: replies.reply).arrival {
            ids.append(alert.id)
        }
    }
    _ = queue.closeAlert(id: ids[0], because: .answeredHere(allow: true, remember: true))?.answer()
    let remembered = connection().rememberedRule(scope: .thisHost, allow: true, profile: "default", expiresAt: nil)!
    var askOnPort80 = connection(port: 80).rememberedRule(scope: .thisAddressAndPort, allow: true,
                                                          profile: "default", expiresAt: nil)!
    askOnPort80.action = .ask
    askOnPort80.priority = remembered.priority + 10
    let decided = queue.idsDecided(by: remembered, alongside: [askOnPort80])
    check(Set(decided) == Set([ids[1]]),
          "a higher-priority Ask rule keeps its question open; the other address still closes")

    // A stored deny that comes first decides the other way: not closed as allowed.
    var denyFirst = remembered
    denyFirst.id = UUID()
    denyFirst.action = .deny
    denyFirst.priority = remembered.priority + 10
    check(queue.idsDecided(by: remembered, alongside: [denyFirst]).isEmpty,
          "a question an earlier rule decides the other way is not closed with this answer")

    var ask = remembered
    ask.action = .ask
    check(queue.idsDecided(by: ask, alongside: []).isEmpty, "an Ask rule closes no question")
}

if failures > 0 {
    print("rule dedupe: \(failures) failure(s)")
    exit(1)
}
SWIFT

mkdir -p "$TMP/build"
if ! xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -o "$TMP/build/dedupe" \
  "$ROOT"/Sources/Shared/*.swift \
  "$ROOT/Sources/GUI/ViewModels/AlertQuestionQueue.swift" \
  "$ROOT/Sources/GUI/Views/MonitorTree.swift" \
  "$TMP/main.swift" 2>"$TMP/build.log"; then
  cat "$TMP/build.log" >&2
  echo "rule dedupe: FAIL: the harness does not compile against the real sources" >&2
  exit 1
fi
"$TMP/build/dedupe"

# The alert window lets the helper decide about copies inside its own
# transaction, so a stale copy of a stored rule held by the app never
# overwrites a newer one; an older helper without that request gets addRule.
APPSTATE="$ROOT/Sources/GUI/ViewModels/AppState.swift"
CLIENT="$ROOT/Sources/GUI/App/HelperClient.swift"
HELPER="$ROOT/Sources/Helper/HelperService.swift"
fail=0
grep -q 'helper.rememberRule(answer.rule)' "$APPSTATE" \
  || { echo "rule dedupe: FAIL: the alert window stores a remembered answer through rememberRule" >&2; fail=1; }
if grep -q 'RuleDuplicates' "$APPSTATE"; then
  echo "rule dedupe: FAIL: the app must not merge against its own copy of the rules" >&2; fail=1
fi
grep -q 'pendingAlerts.idsDecided(by: rule, alongside: rules)' "$APPSTATE" \
  || { echo "rule dedupe: FAIL: questions are closed by the firewall's ordered decision over the stored rules" >&2; fail=1; }
grep -q 'self.rememberRuleConnection = status?.answersRememberRule == true ? asked : nil' "$CLIENT" \
  || { echo "rule dedupe: FAIL: the app asks only a helper whose status says it answers rememberRule" >&2; fail=1; }
grep -q 'addRule(rule, completion: completion)' "$CLIENT" \
  || { echo "rule dedupe: FAIL: an older helper gets addRule" >&2; fail=1; }
grep -q 'answersRememberRule: true' "$HELPER" \
  || { echo "rule dedupe: FAIL: the helper says it answers rememberRule" >&2; fail=1; }
grep -q 'storedID = updated.rememberInActiveProfile(' "$HELPER" \
  || { echo "rule dedupe: FAIL: the helper merges remembered answers inside mutatePolicy" >&2; fail=1; }
grep -q 'mergedBefore: rememberedAnswerMerges.rule(mergedFrom: rule.id)' "$HELPER" \
  || { echo "rule dedupe: FAIL: the helper passes a retried answer's earlier merge to the draft (#834)" >&2; fail=1; }
grep -q 'rememberedAnswerMerges.record(answer: rule.id, storedAs: storedID)' "$HELPER" \
  || { echo "rule dedupe: FAIL: the helper records which rule an answer was merged into (#834)" >&2; fail=1; }
[ "$fail" -eq 0 ] && echo "rule dedupe: PASS: the window's remembered answers are merged in the helper"
exit "$fail"
