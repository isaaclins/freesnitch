#!/usr/bin/env bash
# Each answer from macOS to a system extension request must be read as the
# answer to the request it belongs to (#395).
#
# The app kept one "kind of the request sent last". When the launch
# activation was still waiting for approval as the uninstall sent its
# deactivation, the late activation answer was read as the deactivation's:
# a cancelled activation failed the uninstall, and an approved one showed the
# wrong state. This runs the request tracker from the real source on that
# order of events, then checks that every request and every delegate answer
# in the real sources goes through it. Each wiring check is also run against
# a copy with the fix taken out, so a check that can no longer fail is caught.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-sysext-requests.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# 1. The tracker, compiled from the production source.
cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
    guard condition() else {
        FileHandle.standardError.write(Data(("system extension requests harness: FAIL: " + message + "\n").utf8))
        exit(1)
    }
}

final class Request {}

var requests = SystemExtensionRequests()
let stranger = Request()
expect(requests.kind(answering: stranger) == nil, "an answer before any request was sent was read as one")

// Launch: the activation goes out and waits for approval.
let activation = Request()
requests.submitted(activation, kind: .activation)
expect(requests.kind(answering: activation) == .activation, "the activation's own answer was not read as the activation's")

// The person uninstalls before approving: the deactivation goes out.
let deactivation = Request()
requests.submitted(deactivation, kind: .deactivation)
expect(requests.kind(answering: activation) == nil,
       "a late answer to the launch activation was read as the uninstall's answer")
expect(requests.kind(answering: deactivation) == .deactivation, "the deactivation's own answer was lost")
print("system extension requests harness: a late activation answer is ignored once the uninstall asked for removal")

// The deactivation completes and the app asks what is left.
let properties = Request()
requests.submitted(properties, kind: .properties)
expect(requests.kind(answering: deactivation) == nil, "a repeated deactivation answer was read as the properties check's")
expect(requests.kind(answering: activation) == nil, "the activation's answer came back as current")
expect(requests.kind(answering: properties) == .properties, "the properties check's answer was lost")
expect(requests.kind(answering: stranger) == nil, "an answer to a request never sent from here was read as one")
print("system extension requests harness: only the request sent last is answered")

// #684: the uninstall withdraws the launch activation before it removes the
// filter settings, so an approval landing before the deactivation goes out
// no longer counts.
var uninstall = SystemExtensionRequests()
let launch = Request()
uninstall.submitted(launch, kind: .activation)
expect(uninstall.withdraw() == .activation, "withdrawing did not say the launch activation was waiting")
expect(uninstall.kind(answering: launch) == nil,
       "an approval landing while the uninstall removes the filter settings was read as the activation's")
expect(uninstall.withdraw() == nil, "a second withdraw found a request still waiting")
let removal = Request()
uninstall.submitted(removal, kind: .deactivation)
expect(uninstall.kind(answering: removal) == .deactivation, "the deactivation after a withdraw was not answered")
expect(uninstall.kind(answering: launch) == nil, "the withdrawn activation came back as current")
print("system extension requests harness: the launch activation stops counting once the uninstall starts")
SWIFT
swiftc -O -o "$TMP/harness" "$ROOT/Sources/Shared/SystemExtensionRequests.swift" "$TMP/main.swift"
"$TMP/harness"

# 2. The wiring, read from the sources.
function_body() {
  awk -v start="$2" '
    index($0, start) > 0 && !seen { seen = 1; active = 1; depth = 0; opened = 0 }
    active {
      print
      opens = gsub(/\{/, "{"); closes = gsub(/\}/, "}")
      if (opens > 0) opened = 1
      depth += opens - closes
      if (opened && depth == 0) exit
    }
  ' "$1"
}

check_wiring() {
  local sem="$1/Sources/GUI/App/SystemExtensionManager.swift"
  local submit finished failed found approval forwarder ext
  submit="$(function_body "$sem" 'private func submit(')"
  # The answers as the manager handles them, and the per-request delegate
  # that passes them on.
  ext="$TMP/answers-$RANDOM.swift"
  awk '/^extension SystemExtensionManager \{/{f=1} f{print} f&&/^\}/{exit}' "$sem" > "$ext"
  forwarder="$(function_body "$sem" 'private final class SystemExtensionRequestAnswers:')"
  finished="$(function_body "$ext" 'didFinishWithResult result:')"
  failed="$(function_body "$ext" 'didFailWithError error:')"
  found="$(function_body "$ext" 'foundProperties properties:')"
  approval="$(function_body "$ext" 'func answerNeedsUserApproval(')"

  # One kind for every request is what let answers cross.
  ! grep -q 'requestKind' "$sem" || { echo "a single request kind is still kept for every request"; return 1; }
  # Every request is sent through the tracker.
  [[ "$(grep -c 'submitRequest(' "$sem")" -eq 1 ]] \
    || { echo "a system extension request is sent without being tracked"; return 1; }
  grep -Fq 'requests.submitted(answers, kind: kind)' <<<"$submit" \
    || { echo "a sent request does not replace the one before it"; return 1; }
  # Each request answers through its own delegate, so an answer carries its
  # request whatever object macOS hands back.
  grep -Fq 'request.delegate = answers' <<<"$submit" \
    || { echo "a request does not answer through its own delegate"; return 1; }
  ! grep -Fq 'delegate = self' "$sem" || { echo "a request answers through the shared manager"; return 1; }
  [[ "$(grep -c 'manager?.answer.*(from: self' <<<"$forwarder")" -eq 4 ]] \
    || { echo "a request's delegate does not pass every answer on with itself"; return 1; }
  local name
  for name in activationRequest deactivationRequest propertiesRequest; do
    grep -Eq "submit\(\.$name\(" "$sem" || { echo "the $name is not sent through the tracker"; return 1; }
  done
  # Every answer is matched to its own request.
  grep -Fq 'guard let kind = self.requests.kind(answering: request), kind != .properties else { return }' <<<"$finished" \
    || { echo "a finished request is not matched to the request it answers"; return 1; }
  grep -Fq 'guard let kind = self.requests.kind(answering: request) else { return }' <<<"$failed" \
    || { echo "a failed request is not matched to the request it answers"; return 1; }
  grep -Fq 'switch kind {' <<<"$failed" || { echo "a failure is read by the kind sent last, not its own"; return 1; }
  grep -Fq 'guard self.requests.kind(answering: request) == .properties else { return }' <<<"$found" \
    || { echo "found properties are not matched to the properties check"; return 1; }
  grep -Fq 'guard let kind = self.requests.kind(answering: request), kind != .properties else { return }' <<<"$approval" \
    || { echo "an approval prompt is not matched to the request it is for"; return 1; }
  # #684: the uninstall stops waiting on the launch activation before it
  # removes the filter settings, not only once the deactivation goes out.
  local uninstall before
  uninstall="$(function_body "$sem" 'func deactivateForUninstall(')"
  before="$(awk '/removeFilterConfiguration/{exit} {print}' <<<"$uninstall")"
  grep -Fq 'if requests.withdraw() == .activation' <<<"$before" \
    || { echo "an approval landing while the uninstall removes the filter settings still counts"; return 1; }
  return 0
}

check_wiring "$ROOT" || { echo "system extension requests: FAIL"; exit 1; }
echo "system extension requests: wiring present in the sources"

mutate_and_expect_failure() {
  local name="$1" from="$2" to="$3"
  local copy="$TMP/mut-$name"
  mkdir -p "$copy/Sources/GUI/App"
  cp "$ROOT/Sources/GUI/App/SystemExtensionManager.swift" "$copy/Sources/GUI/App/"
  python3 - "$copy/Sources/GUI/App/SystemExtensionManager.swift" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
if old not in text:
    sys.exit("mutation text not found: " + old)
open(path, "w").write(text.replace(old, new, 1))
PY
  if check_wiring "$copy" >/dev/null; then
    echo "system extension requests: FAIL: the checks pass with '$name' taken out"
    exit 1
  fi
  echo "system extension requests: '$name' taken out is caught"
}

mutate_and_expect_failure untracked-submit \
  '        requests.submitted(answers, kind: kind)' ''
mutate_and_expect_failure shared-delegate \
  '        request.delegate = answers' '        request.delegate = self'
mutate_and_expect_failure answer-without-request \
  '        manager?.answer(from: self, didFailWithError: error)' \
  '        manager?.answerFailed(error)'
mutate_and_expect_failure failure-not-matched \
  '            guard let kind = self.requests.kind(answering: request) else { return }' \
  '            let kind = SystemExtensionRequests.Kind.deactivation'
mutate_and_expect_failure finish-not-matched \
  '            guard let kind = self.requests.kind(answering: request), kind != .properties else { return }
            guard kind == .activation' \
  '            let kind = SystemExtensionRequests.Kind.activation
            guard kind == .activation'
mutate_and_expect_failure approval-not-matched \
  '            guard let kind = self.requests.kind(answering: request), kind != .properties else { return }
            guard kind != .deactivation' \
  '            let kind = SystemExtensionRequests.Kind.activation
            guard kind != .deactivation'
mutate_and_expect_failure properties-not-matched \
  '            guard self.requests.kind(answering: request) == .properties else { return }' ''
mutate_and_expect_failure direct-submit \
  '        submit(.propertiesRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main), kind: .properties)' \
  '        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)'
mutate_and_expect_failure uninstall-keeps-activation \
  '        if requests.withdraw() == .activation, status' \
  '        if status == .needsApproval, status'

echo "system extension requests: PASS"
