#!/usr/bin/env bash
# Alert answers that cover a domain and its subdomains, at a level the user
# picks: for api.cdn.example.com the dialog offers cdn.example.com and
# example.com as well as the host itself.
#
# The levels stop at the registrable domain from the Public Suffix List
# (Resources/public_suffix_list.dat), so one click can never cover a name many
# owners share: co.uk, github.io, cloudfront.net or an S3 endpoint is never
# offered. Compiled from the real Sources/Shared and run against the real list.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/freesnitch-domain-levels.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/main.swift" <<'SWIFT'
import Foundation

var failures = 0
func check(_ condition: Bool, _ what: String) {
    if condition {
        print("domain levels: PASS: \(what)")
    } else {
        print("domain levels: FAIL: \(what)")
        failures += 1
    }
}
func equal<T: Equatable>(_ actual: T, _ expected: T, _ what: String) {
    check(actual == expected, "\(what) (expected \(expected), got \(actual))")
}

let listPath = CommandLine.arguments[1]
guard let text = try? String(contentsOfFile: listPath, encoding: .utf8) else {
    print("domain levels: FAIL: cannot read \(listPath)")
    exit(1)
}
let list = PublicSuffixList(text: text)

// MARK: - Punycode, so the list's non-ASCII rules meet the ASCII names DNS reports

equal(Punycode.encode("рф"), "p1ai", "Cyrillic encodes like RFC 3492")
equal(Punycode.encode("中国"), "fiqs8s", "Chinese encodes like RFC 3492")
equal(Punycode.encode("bücher"), "bcher-kva", "mixed ASCII and non-ASCII encodes like RFC 3492")
equal(PublicSuffixList.asciiName("bücher.рф"), "xn--bcher-kva.xn--p1ai", "every non-ASCII label gets the xn-- prefix")

// MARK: - The registrable domain

equal(list.registrableDomain(of: "api.cdn.example.com"), "example.com", "an ordinary name stops at the second level")
equal(list.registrableDomain(of: "news.bbc.co.uk"), "bbc.co.uk", "a shared second level like co.uk is skipped")
equal(list.registrableDomain(of: "a.b.foo.github.io"), "foo.github.io", "a private suffix like github.io is skipped")
equal(list.registrableDomain(of: "d111111abcdef8.cloudfront.net"), "d111111abcdef8.cloudfront.net",
      "a CDN customer name is its own registrable domain")
equal(list.registrableDomain(of: "us-ore-00001.s3.dualstack.us-west-2.amazonaws.com"),
      "us-ore-00001.s3.dualstack.us-west-2.amazonaws.com", "an S3 endpoint is never widened to its region or to amazonaws.com")
equal(list.registrableDomain(of: "a.foo.bar.ck"), "foo.bar.ck", "a wildcard rule (*.ck) makes one more label part of the suffix")
equal(list.registrableDomain(of: "a.www.ck"), "www.ck", "an exception rule (!www.ck) wins over the wildcard")
equal(list.registrableDomain(of: "shop.xn--p1ai"), "shop.xn--p1ai", "a non-ASCII suffix matches its xn-- form")
equal(list.registrableDomain(of: "a.unlisted-tld-example"), "a.unlisted-tld-example", "an unlisted top level falls back to the default rule")
equal(list.registrableDomain(of: "API.Example.COM."), "example.com", "case and a final root dot do not matter")
equal(list.registrableDomain(of: "co.uk"), nil, "a public suffix has no registrable domain")
equal(list.registrableDomain(of: "github.io"), nil, "a private public suffix has no registrable domain")
equal(list.registrableDomain(of: "localhost"), nil, "a single label has no registrable domain")
equal(list.registrableDomain(of: "93.184.216.34"), nil, "an IPv4 address has none")
equal(list.registrableDomain(of: "2606:2800:220:1::248"), nil, "an IPv6 address has none")
equal(list.registrableDomain(of: ""), nil, "an empty name has none")
equal(list.registrableDomain(of: "a..example.com"), nil, "a name with an empty label has none")

// MARK: - The levels the dialog offers

equal(list.domainLevels(of: "api.cdn.example.com"), ["cdn.example.com", "example.com"],
      "every parent of the host down to the registrable domain, nearest first")
equal(list.domainLevels(of: "example.com"), ["example.com"],
      "a host that is its registrable domain is offered with its subdomains")
equal(list.domainLevels(of: "news.bbc.co.uk"), ["bbc.co.uk"], "co.uk itself is never offered")
equal(list.domainLevels(of: "a.b.foo.github.io"), ["b.foo.github.io", "foo.github.io"], "github.io itself is never offered")
equal(list.domainLevels(of: "co.uk"), [], "a public suffix offers no level")
equal(list.domainLevels(of: "93.184.216.34"), [], "an address offers no level")

func connection(host: String = "api.cdn.example.com", ip: String = "93.184.216.34", port: Int = 443) -> Connection {
    Connection(pid: 42, processName: "curl", processPath: "/usr/bin/curl",
               remoteHost: host, remoteIP: ip, remotePort: port)
}

equal(connection().rememberScopes(suffixes: list),
      [.anywhere, .thisHost, .domain("cdn.example.com"), .domain("example.com"), .thisAddressAndPort],
      "the dialog lists the levels between the host and the address and port")
equal(connection(host: "").rememberScopes(suffixes: list), connection(host: "").availableRememberScopes,
      "a connection without a host name offers the same choices as before")
equal(connection(host: "93.184.216.34").rememberScopes(suffixes: list), [.anywhere, .thisHost, .thisAddressAndPort],
      "an address in the name field offers no domain level")
equal(connection(port: 0).rememberScopes(suffixes: list),
      [.anywhere, .thisHost, .domain("cdn.example.com"), .domain("example.com")],
      "levels are offered without a port too")

// MARK: - The rule a level makes

let matcher = RuleMatcher()
if let rule = connection().rememberedRule(scope: .domain("cdn.example.com"), allow: true, profile: "default", expiresAt: nil) {
    equal(rule.remoteHost, "*.cdn.example.com", "the rule names the level and its subdomains")
    check(rule.remoteIP == nil && rule.remotePort == nil && rule.scope == .domain && rule.action == .allow,
          "the rule is a domain rule with no address or port")
    check(rule.processPath == "/usr/bin/curl", "the rule is for the app that asked")
    for host in ["api.cdn.example.com", "img.cdn.example.com", "cdn.example.com", "a.b.cdn.example.com"] {
        check(matcher.matches(rule: rule, connection: connection(host: host)), "the rule covers \(host)")
    }
    for host in ["example.com", "www.example.com", "evilcdn.example.com", "cdn.example.com.evil.net"] {
        check(!matcher.matches(rule: rule, connection: connection(host: host)), "the rule does not cover \(host)")
    }
    check((try? RuleTransportBoundary.validate(rule: rule)) != nil, "the helper's rule validation accepts it")
} else {
    check(false, "a domain level makes a rule")
}

if let rule = connection().rememberedRule(scope: .domain("example.com"), allow: false, profile: "default", expiresAt: nil) {
    equal(rule.remoteHost, "*.example.com", "the widest offered level names the registrable domain")
    check(rule.action == .deny, "a deny at a level is a deny rule")
} else {
    check(false, "the registrable domain makes a rule")
}

// A host DNS reported in Unicode: the levels keep its form, so the level the
// dialog offers makes a rule, and that rule covers the host as reported.
let unicodeLevels = list.domainLevels(of: "shop.bücher.de")
equal(unicodeLevels, ["bücher.de"], "a Unicode host's levels are written like the host")
if let level = unicodeLevels.first,
   let rule = connection(host: "shop.bücher.de").rememberedRule(scope: .domain(level), allow: true, profile: "default", expiresAt: nil) {
    equal(rule.remoteHost, "*.bücher.de", "a Unicode level makes a rule in the host's form")
    check(matcher.matches(rule: rule, connection: connection(host: "shop.bücher.de")), "the Unicode rule covers the host it was made for")
} else {
    check(false, "a Unicode host's offered level makes a rule")
}
equal(list.domainLevels(of: "shop.xn--bcher-kva.de"), ["xn--bcher-kva.de"], "an xn-- host's levels stay in xn-- form")

check(connection().rememberedRule(scope: .domain("other.com"), allow: true, profile: "default", expiresAt: nil) == nil,
      "a level that is not a parent of the host makes no rule")
check(connection().rememberedRule(scope: .domain("ple.com"), allow: true, profile: "default", expiresAt: nil) == nil,
      "a level must start at a label boundary")
check(connection().rememberedRule(scope: .domain("com"), allow: true, profile: "default", expiresAt: nil) == nil,
      "a single label is never a level")
check(connection(host: "").rememberedRule(scope: .domain("example.com"), allow: true, profile: "default", expiresAt: nil) == nil,
      "a connection without a host name makes no level rule")

if failures > 0 {
    print("domain levels: \(failures) failure(s)")
    exit(1)
}
SWIFT

mkdir -p "$TMP/build"
if ! xcrun swiftc -O \
  -sdk "$(xcrun --show-sdk-path)" \
  -target arm64-apple-macos13.0 \
  -o "$TMP/build/levels" \
  "$ROOT"/Sources/Shared/*.swift \
  "$TMP/main.swift" 2>"$TMP/build.log"; then
  cat "$TMP/build.log" >&2
  echo "domain levels: FAIL: the harness does not compile against the real sources" >&2
  exit 1
fi
"$TMP/build/levels" "$ROOT/Resources/public_suffix_list.dat"
