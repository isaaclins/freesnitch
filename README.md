<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="screenshot-light.png">
    <img src="screenshot.png" alt="FreeFirewall: open-source macOS application firewall" width="800">
  </picture>
</p>

<p align="center">
  <b>English</b> |
  <a href="docs/README.ar.md">العربية</a> |
  <a href="docs/README.es.md">Español</a> |
  <a href="docs/README.ja.md">日本語</a> |
  <a href="docs/README.zh-Hans.md">简体中文</a> |
  <a href="docs/README.zh-Hant.md">繁體中文</a>
</p>

<h1 align="center">FreeFirewall</h1>

<p align="center">
  <b>See what your Mac is talking to. Block what you don't trust.</b><br>
  Free, open-source application firewall for macOS. No subscription, no telemetry, no upsell.
</p>

<p align="center">
  <a href="https://github.com/isaaclins/freefirewall/releases/latest"><img src="https://img.shields.io/github/v/release/isaaclins/freefirewall?style=flat-square&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/macOS-13.0+-blue?style=flat-square" alt="macOS 13.0+">
  <img src="https://img.shields.io/badge/Swift-5.10-orange?style=flat-square" alt="Swift 5.10">
  <a href="https://github.com/isaaclins/freefirewall/releases/tag/v1.1.0"><img src="https://img.shields.io/badge/Firewall_build-Notarized-success?style=flat-square" alt="Notarized firewall build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/isaaclins/freefirewall?style=flat-square" alt="MIT License"></a>
  <a href="https://github.com/isaaclins/freefirewall/stargazers"><img src="https://img.shields.io/github/stars/isaaclins/freefirewall?style=flat-square" alt="Stars"></a>
</p>

<p align="center">
  <a href="https://github.com/isaaclins/freefirewall/releases/latest"><b>Download FreeFirewall</b></a> -
  <a href="#install">Install</a> -
  <a href="#why-this-exists">Why this exists</a> -
  <a href="#what-it-does">What it does</a> -
  <a href="#how-it-works">How it works</a> -
  <a href="#permissions">Permissions</a> -
  <a href="#screenshots">Screenshots</a> -
  <a href="#contributing">Contributing</a>
</p>

---

## Install

**[Download FreeFirewall](https://github.com/isaaclins/freefirewall/releases/latest)**: the `.dmg` file on the latest release page.

Or install it with [Homebrew](https://brew.sh):

```sh
brew install --cask isaaclins/tap/freefirewall
```

FreeFirewall keeps updating itself, so a plain `brew upgrade` skips it; `brew upgrade --greedy` moves the Homebrew copy along too.

- macOS 13 or later, one universal build for Apple Silicon and Intel.
- Signed with a Developer ID, notarized and stapled by Apple. It is the firewall build, with the Network System Extension.
- Later versions arrive through the built-in Sparkle updater.

1. Open the disk image and drag FreeFirewall to **Applications**. If you open it from the disk image or Downloads instead, FreeFirewall offers to move itself there.
2. Open FreeFirewall and allow its helper in **System Settings > General > Login Items & Extensions > Allow in the Background**.
3. When macOS asks, allow the FreeFirewall system extension in System Settings. That is the part that filters per process.

The release page shows the SHA-256 of every file and carries a `SHA256SUMS.txt`, if you want to check a download with `shasum -a 256 -c --ignore-missing SHA256SUMS.txt` in the folder you saved it to. Opening it is already checked by macOS, because the app is signed and notarized.

Coming from PureSnitch? FreeFirewall notices an old PureSnitch install when it opens and offers to remove it. The old and new content filters must not run together.

On first launch the app registers a privileged helper and opens the Network Monitor with a banner asking you to approve it in **System Settings > General > Login Items & Extensions > Allow in the Background**. Until that switch is on, macOS blocks the helper and the app cannot see traffic. The window updates on its own once you approve it, with no relaunch needed.

### Build from source

Two builds exist. The difference is about who can build them, not about which one is the real product. Every release built by `Scripts/release.sh` is the firewall build, so that is what the download above is. The monitor build exists so contributors can work on the app without holding this team's Developer ID provisioning profiles.

#### Firewall build, the one that ships

Generated from `project-netext.yml`. It embeds `io.isaaclins.freesnitch.netext.systemextension` and provides per-process filtering. It requires the Developer ID provisioning profiles for the app and extension in `Profiles/`, plus Developer ID signing.

```bash
xcodegen generate --spec project-netext.yml
xcodebuild -project FreeFirewall.xcodeproj -scheme FreeFirewall -configuration Release \
  -derivedDataPath build build
```

Install the signed firewall build in `/Applications`. On first launch, approve the system extension in System Settings.

#### Monitor build, for contributors without the profiles

Generated from `project.yml`. It includes the app, helper, monitoring, rules UI, DNS proxy, and `pfctl` integration, and omits the Network System Extension so it builds without provisioning profiles. Use it to work on everything except per-process filtering. It is not what users receive.

```bash
brew install xcodegen
git clone https://github.com/isaaclins/freefirewall.git
cd freefirewall
xcodegen generate --spec project.yml
xcodebuild -project FreeFirewall.xcodeproj -scheme FreeFirewall -configuration Release \
  -derivedDataPath build build
open build/Build/Products/Release/FreeFirewall.app
```

This build needs no system extension approval, because it has no extension to approve. It still has to run from `/Applications` and needs the helper approved, like the release. Opened from the build folder, its banner has a Move to Applications button; if a FreeFirewall is already installed, it never overwrites that copy.

## Uninstall

Open **FreeFirewall > Settings > Uninstall**, press **Uninstall…** and confirm. FreeFirewall then does everything by itself: it turns the filter off, asks macOS to remove its network extension and waits for the answer, empties its `pf` anchor, deletes its data and removes the `freefirewall` command link behind one password prompt, then removes the privileged helper, moves itself to the Trash and quits. The helper and the app are only removed once macOS says the extension has stopped. Tick **Also delete my rules and profiles** to remove `/Library/Application Support/FreeSnitch/freesnitch.sqlite` (with the `-wal`, `-shm` and `-journal` files SQLite keeps beside it) too; otherwise it stays, so a reinstall finds your rules again. The record of every connection FreeFirewall has seen is kept in that file too; **Delete History** in Insights removes it.

macOS often keeps a stopped extension listed until the next restart. Nothing of FreeFirewall runs or filters by then, so there is no need to restart for it; the app says so in one sentence when it happens.

Only FreeFirewall itself can remove its network extension: with System Integrity Protection on, `systemextensionsctl uninstall` refuses even for root, and since macOS 15.3 moving the app to the Trash no longer removes it either.

Installed with Homebrew? From 1.2.0 on, `brew uninstall --cask freefirewall` works on its own. It asks FreeFirewall to remove its network extension first (macOS may ask you to allow that), then stops the helper and empties the `pf` anchor. `--zap` also deletes your rules and settings.

From a source checkout, after removing the extension in the app, the script does the file and `pf` work with its guards in place:

```bash
sudo bash Scripts/uninstall_freefirewall.sh --yes
# also delete your rules, profiles, blocklists and the record of connections it has seen:
sudo bash Scripts/uninstall_freefirewall.sh --yes --remove-database
```

It refuses to remove the app while the extension is still active, or while the helper is still running from that bundle. It flushes only the shared `puresnitch` `pf` anchor and never disables `pf` globally, and it keeps the empty anchor file because `/etc/pf.conf` still references it. Legacy PureSnitch data is never touched.

## Why this exists

Little Snitch is the gold standard for application firewalls on macOS. It costs $59 per machine. LuLu is free and offers per-process kernel filtering, but its rules manager is spartan and there is no world map, traffic graph, or built-in blocklist library. FreeFirewall offers per-process filtering in its firewall flavour. The macOS built-in firewall blocks inbound. It does nothing for outbound traffic.

So most Mac users sit between three choices: pay $59, accept a barebones UI, or have no visibility into what their machine talks to at all.

FreeFirewall is the fourth choice:

- **A complete firewall UI.** Menubar status item, world map, rules manager, and connection alert popups.
- **Free under MIT.** Read the code, fork it, audit it. The matcher, DNS proxy, pf integration, and UI are all open.
- **No telemetry.** No analytics SDKs. No crash reporters phoning home. No "anonymous usage" pings. Network requests are limited to enabled blocklists, the address of a list you are adding (to read its title), the DoH resolver you choose (and the backup, if you set one), offline geolocation and network owner data sources, and Sparkle update checks. Looking up who owns an address in the Network Monitor asks your DNS server, rdap.org and the regional registry rdap.org points to (ARIN, RIPE, APNIC, LACNIC or AFRINIC) only when you click Look Up Owner.
- **Built like a Mac app, not a port.** Native SwiftUI for the windows, real `NSStatusItem` for the menubar, `SMAppService` for the privileged helper, and XPC over a Mach service for the GUI to daemon bridge.
- **Signed and notarized.** [Version 1.1.0](https://github.com/isaaclins/freefirewall/releases/tag/v1.1.0) is the firewall build, signed with a Developer ID and notarized by Apple.

What FreeFirewall is **honest** about: released builds ship the per-process firewall, and `Sources/NetExt/FilterDataProvider.swift` is a real `NEFilterDataProvider` that evaluates every new socket flow and returns an allow or drop verdict, or pauses the flow for a decision from the GUI. The monitor build omits that extension so contributors can build without this team's provisioning profiles; it is a development convenience, not the shipped product.

## What it does

### Network Monitor
A live world map of connections reported by the helper, with a per-process bandwidth sidebar and a summary pane that ranks the top processes, domains, and countries by traffic volume. Drag the dividers beside the map to give it more or less room. Search the process list and inspect the connections currently reported by the monitor.

### Rules Manager
The rules UI includes All Rules, Active, Deny, Temporary, Unapproved categories, profiles, and Rule Groups in the sidebar. Each rule shows process, allow or deny action, priority, and hit count. Search by process or remote host. Match glob hostnames, CIDR ranges, and port-specific rules, with time-bounded rules supported by expiry dates in the rule model and matcher. To block an app before it has ever connected, click **Block App…**, choose the app and click **Add**: that adds a deny rule for its outgoing connections, which stays until you remove it.

### Connection Alerts
Alert mode can show a decision window for a new connection, with Allow or Deny, a remember choice, and controls for scope and duration. A remembered answer becomes a rule for the app at the scope picked: any destination, the host, the address and port, or, for a host name, a domain and its subdomains, at any level from the host down to the name its owner registered: for `api.cdn.example.com` that is `cdn.example.com` or `example.com`. The levels stop at the [Public Suffix List](https://publicsuffix.org/), so a name many owners share, such as `co.uk`, `github.io` or `cloudfront.net`, is never offered. Duration decides when that rule expires: after 1 hour, after 24 hours, or never, which keeps it until you remove it. To stop the questions about one app, such as a browser, while Alert mode stays on for the rest, choose **Any destination, without asking** and click Allow: that is Silent Allow for that app, and the destinations you denied stay denied. (If the question came from an ask rule of yours, the answer has to rank as high as that rule, so there it also wins over older denies.) With remember off, the answer applies to that connection only and no rule is saved. A remembered answer also answers the app's other waiting questions that its rule covers, such as the same host on another address or port, and it never stores a copy of a rule that is already there: the stored rule counts one more hit instead. The app has three modes: Alert, Silent Allow, and Silent Deny. Switch modes from the menubar. Whatever the mode, the Mac's own DNS resolver (`mDNSResponder`, which looks up names for every app) is allowed unless a rule for it, or for the app a lookup is made for, says otherwise, so name lookups never stop while a question waits for an answer.

### DNS over HTTPS
Built-in DoH client with example upstreams for Cloudflare, Quad9, and Google, plus support for a custom DoH endpoint and an optional backup server that is asked only when the first one can't be reached. When Enforcement is enabled, the helper can run a local DNS proxy on `127.0.0.1:53` and filter queries sent to that proxy before forwarding allowed queries over DoH.

Two parts of the connection to the DoH server come from macOS, with nothing to turn on:

- **Post-quantum encryption** needs macOS 26 or later and a server that supports it, as Cloudflare, Quad9 and Google do. On macOS 13 to 15, the connection to the DoH server is still encrypted, without the post-quantum part.
- **HTTP/3** needs a server that offers it. macOS decides when to use it, and may stay on HTTP/2 even then.

DNS rebind protection, in **Settings > DNS** and off by default, refuses a public name that resolves to a private address such as `192.168.1.1`, so a web page cannot reach your router through its own name. Local names and names with an allow rule still resolve. Like blocklists, it covers only lookups that go through this proxy.

### Blocklist Library
Ships with 1Hosts Lite, OISD Small, StevenBlack, HaGeZi Multi Light, URLhaus, Anti-PopAds, Peter Lowe, and AdGuard DNS sources. Lists update by themselves once a day; choose anything from every hour to every 7 days under the lists in Profiles or in Settings > General. When Enforcement is enabled, the helper's local DNS proxy filters DNS names against enabled lists. Turn lists on per profile under Profiles, and double-click one to search its names. To let one listed name through, choose Allow Anyway on its entry: that adds an allow rule for that exact name (for a `*.example.org` entry, for `example.org` and its subdomains), and an enabled allow rule that names a host and no app lets the names it covers past every list. A listed name covers its subdomains too, while `*.example.org` blocks only the subdomains and not `example.org` itself. To add your own, paste its address: the name is filled in when the list has a `Title:` line. Blocklists do not stop connections to hardcoded IP addresses or names resolved by an app's own encrypted DNS, such as Chrome and Firefox DoH. A VPN that brings its own DNS skips them too (see the [FAQ](#faq)).

### Packet-Level Blocking
When Enforcement is enabled, a `puresnitch` anchor in `pfctl` provides IP, CIDR, and port blocking at the kernel. These rules apply regardless of which process initiated the connection.

### Profiles
A profile is a place and how strict you are there: a default strictness, a selection of deny blocklists, the networks that select it, and a few rules that only apply there. The helper seeds `default`, `home`, `public-wifi`, and `lockdown`.

Rules layer exactly twice: the `Always` set plus the active profile's own rules. New rules default to `Always`, and the rule editor's `Applies to` control is where that changes. Deny blocklists stack without limit, because anything any list blocks is blocked, unless an allow rule for that host says otherwise, and order cannot matter. Creating a profile copies nothing: it inherits every `Always` rule immediately.

A network is recognised by the MAC address of its default gateway. FreeFirewall never reads the Wi-Fi network name and never asks for Location Services. A network only ever selects a profile after you bind it with "use this here"; an unknown network changes nothing.

Switching profiles affects new connections only. Verdicts are made in `handleNewFlow`, so replacing the active rule set cannot retroactively drop an established session such as SSH. Every switch is announced with the active and paused rule counts and an Undo, and the active profile is always visible in the menu bar.

### Menubar Status Item
Live up and down throughput when enabled, a five-minute traffic graph, the busiest apps with Allow and Deny for each app and its busiest destinations, a denied-count badge, and a one-click mode picker.

### Command line
Most of what the app does also works from Terminal with the `freefirewall` command (status, mode, rules, blocklists, alerts, DNS settings), and every command can answer in JSON for scripts. To set it up, open **FreeFirewall > Settings > Command Line** (or **Help > Command-Line Tool…**) and press **Install Command…**. That adds `/usr/local/bin/freefirewall`, a link to the tool inside the app, after one password prompt. Then try:

```bash
freefirewall status
freefirewall rules list
freefirewall --help
```

Without installing anything, the full path works too: `/Applications/FreeFirewall.app/Contents/Helpers/freefirewall status`. Every command and option is in the [command-line guide](docs/CLI.md).

## How it works

```
                    ┌─────────────────────────────────────┐
                    │            FreeFirewall.app           │
                    │  ┌────────────────────────────────┐ │
                    │  │  SwiftUI GUI                   │ │
                    │  │  - Menubar status item         │ │
                    │  │  - Network Monitor window      │ │
                    │  │  - Rules Manager window        │ │
                    │  │  - Connection Alert popups     │ │
                    │  └──────────┬─────────────────────┘ │
                    │             │ XPC (Mach service)    │
                    │  ┌──────────▼─────────────────────┐ │
                    │  │  FreeSnitchHelper (root daemon)│ │
                    │  │  - pfctl anchor manager        │ │
                    │  │  - DNS proxy (UDP/TCP :53)     │ │
                    │  │  - DoH upstream (Cloudflare)   │ │
                    │  │  - Blocklist fetch + parse     │ │
                    │  │  - nettop + lsof stream parser │ │
                    │  │  - SQLite rule store           │ │
                    │  └────────────────────────────────┘ │
                    └────────────────┬────────────────────┘
                                     │
                ┌────────────────────┼────────────────────┐
                │            macOS networking            │
                │   pfctl  ·  DNS  ·  Network Extension  │
                └─────────────────────────────────────────┘
```

Four parts make up the monitoring and enforcement path:

1. **DNS interception.** When Enforcement is enabled, a local DNS proxy on `127.0.0.1:53` answers queries sent to it. Blocklisted domains return NXDOMAIN. Everything else forwards over DoH to the resolver of your choice. This is the only blocklist enforcement path: the Network Extension and `pfctl` do not receive blocklist entries, so hardcoded IP connections and names resolved by an app's own encrypted DNS, such as Chrome and Firefox DoH, are not covered.
2. **pfctl anchor.** When Enforcement is enabled, a `puresnitch` anchor in `/etc/pf.conf` carries block rules for IPs, CIDR ranges, and ports that apply to every app. A deny rule that names an app is never written there, because `pf` cannot tell apps apart; the Network Extension enforces it per process. An app's allow rule is, so an address feed never blocks what you allowed. Every rule is written for its own direction and names the other end of the connection. An outgoing rule becomes `to` that address and port, an incoming rule becomes `from` it, and a rule for both directions becomes both lines. A pass with no direction would also match the other direction, where `to` and `from` name your Mac's own side, and skip a block in `/etc/pf.conf`. That's why none is written. An incoming allow with only a port and no address stays with the Network Extension, because in `pf` it would let anyone using that source port reach every port on your Mac. Because `pf` would apply an app's allow to every app, it is written without `quick`, so a block after the anchor in `/etc/pf.conf` still wins. An incoming allow keeps the state that lets your Mac's replies to that peer past an address feed; an outgoing allow tags its packets, and the feed lets tagged packets by. `pf` still can't tell apps apart, so the feed lets any app reach the address and port you allowed for one app. Ask rules stay out, so the address feeds still apply to what the extension asks about. The rules are written in the matcher's priority order, so a higher-priority allow for every app comes before a lower-priority deny that covers it. An app's allow, or an allow with both a hostname and an address, is written without `quick`, because `pf` would apply it more widely than you asked. On its own, `pf` would then let a lower-priority deny for every app win over it, and also over an ask rule, an app's allow for anywhere, octet wildcards and hostname rules, which have no `pf` line. So a deny behind such a rule that may cover the same traffic is left out of the anchor while the Network Extension is filtering with that deny; the extension then applies it to new connections. A deny the extension doesn't hold stays in `pf`, the only layer that then blocks it. A temporary rule leaves the anchor when it expires.
3. **Process and connection observability.** `nettop -P -L 0 -x -J bytes_in,bytes_out` is parsed continuously for per-process bandwidth. `lsof -i -n -P -F pcnTP` snapshots active connections every two seconds (including each socket's protocol). Both feed the GUI's process list and world map. The menu bar speed and the traffic graph come from the network interfaces' byte counters, read once a second.
4. **Per-process filtering.** In the firewall flavour, the Network System Extension evaluates each new socket flow against the shared rule set and can allow, drop, or pause it for a GUI decision.

## Anatomy of a rule

```
Rule(
    processBundleId: "com.example.app"   // optional
    processPath:     "/Applications/Example.app/…"
    remoteHost:      "*.tracker.com"     // glob
    remoteIP:        "1.2.3.0/24"        // CIDR
    remotePort:      443
    direction:       outgoing | incoming | any
    action:          allow | deny | ask
    scope:           process | domain | ip | port | any
    priority:        100
    profile:         "always"     // or one profile name
    temporary:       false
    expiresAt:       Date?
)
```

The matcher walks enabled rules in descending `priority` order and applies the first match. With no match, it falls back to the active mode (`alert`, `silentAllow`, `silentDeny`).

Rules don't apply to loopback connections. A connection to a loopback address (`127.0.0.0/8` or `::1`) is always allowed before any rule is checked, so a denied app can still reach a service listening on this Mac. That keeps local helpers, development servers and FreeFirewall's own tools working; a deny stops what leaves the Mac.

## Permissions

FreeFirewall needs to install a small **privileged helper** at first launch in order to:

- read per-process connection state via `nettop` and `lsof`
- and, only if you turn on **Enforcement** in Settings, write `pfctl` rules to `/etc/pf.anchors/puresnitch` and bind `127.0.0.1:53` for the local DNS proxy

Enforcement is **off by default**. Out of the box FreeFirewall watches; it does not touch your firewall or your resolver until you ask it to.

The helper is installed via `SMAppService.daemon`, the modern replacement for `SMJobBless`. macOS will surface it in **System Settings > General > Login Items & Extensions** as a service you can enable, disable, or remove with a single switch. FreeFirewall never asks for your password during normal operation. The helper handles privileged calls on its own through XPC.

What FreeFirewall does **not** do:

- It does not collect telemetry, crash reports, or usage analytics.
- It does not require an account, license check, or any kind of identity.
- It sends network requests only to enabled blocklist sources, the address of a list you are adding (to read its title), the DoH resolver you pick, the offline geolocation and network owner data sources used for the Network Monitor, rdap.org and the regional registry it redirects to when you click Look Up Owner, and the configured Sparkle update feed.
- It does not modify your firewall or DNS settings until you turn on Enforcement in Settings.

## Screenshots

All screenshots are FreeFirewall running on sample data (`Scripts/screenshots.sh`), in light and dark mode.

| Network Monitor | Rules |
|---|---|
| ![Network Monitor: apps, their destinations (Arc expanded) and a live world map](docs/screenshot-monitor.png) | ![Rules: per-app allow, deny and ask rules, filtered by action, profile or group](docs/screenshot-rules.png) |
| **Insights** | **Profiles** |
| ![Insights: which apps reached which destinations over the last 7 days](docs/screenshot-insights.png) | ![Profiles: strictness and blocklists per network](docs/screenshot-profiles.png) |
| **Connection alert** | **Menu bar** |
| ![Connection alert: Weather wants to connect to weatherkit.apple.com](docs/screenshot-alert.png) | ![Menu bar: mode, profile, live traffic and recent activity](docs/screenshot-menubar.png) |

## Comparison

| | FreeFirewall | Little Snitch | LuLu | macOS Firewall |
|---|---|---|---|---|
| License | **MIT, open source** | Commercial, $59 | GPL, open source | Apple, closed |
| Price | **Free** | $59 / Mac | Free | Bundled |
| World map / traffic graph | ✅ | ✅ | ❌ | ❌ |
| Full rules manager | ✅ | ✅ | basic | ❌ |
| DNS proxy + DoH | ✅ | ✅ | ❌ | ❌ |
| Domain blocklists out of the box | ✅ (8 sources) | ✅ | ❌ | ❌ |
| pf-based IP/CIDR blocking | ✅ | ✅ | n/a | basic |
| Per-process kernel filtering | ✅ in firewall flavour | ✅ | ✅ | ❌ |
| Outbound blocking | ✅ | ✅ | ✅ | ❌ |
| Inbound blocking | ✅ | ✅ | ✅ | ✅ |
| Telemetry | none | none | none | n/a |
| Auditable source | yes | no | yes | no |

FreeFirewall's firewall flavour provides per-process kernel filtering alongside its rules UI. LuLu remains a free, open-source alternative with its own Network Extension implementation.

## Status

Per-process outbound filtering works today, through a signed Network System Extension that evaluates every new socket flow. Alongside it: DNS-level filtering with blocklists and DNS over HTTPS, `pfctl` enforcement, a rules manager, a live traffic monitor, a command line interface that mirrors the GUI, and Sparkle update support.

The current release is always the [latest release](https://github.com/isaaclins/freefirewall/releases/latest). Every release is listed on the [releases page](https://github.com/isaaclins/freefirewall/releases).

There is no fixed roadmap here, and pretending otherwise ages badly. Direction is decided in the open on the [issue tracker](https://github.com/isaaclins/freefirewall/issues), where proposed work carries the reasoning behind it and the constraints it has to respect.

## FAQ

**Is this a Little Snitch clone?** It is an independent open-source alternative with a deliberately similar user interface. The blocking engine, DNS proxy, and matcher are written from scratch. No Little Snitch source, assets, or proprietary plist formats are used. "Little Snitch" is a registered trademark of Objective Development Software GmbH. This project is not affiliated with or endorsed by Objective Development.

**Does FreeFirewall send my traffic anywhere?** FreeFirewall itself has no telemetry, analytics, or phone-home service. It contacts enabled blocklist sources, the address of a list you are adding (to read its title), the DoH upstream you choose, the offline geolocation and network owner data sources used for the Network Monitor, and the configured Sparkle update feed. IP-to-country and network owner lookups use downloaded local data rather than a per-connection lookup service. The registration record for one address is fetched from rdap.org and the regional registry it redirects to only when you click Look Up Owner.

**How does per-process filtering work?** The shipping build embeds a Network System Extension built from `Sources/NetExt/FilterDataProvider.swift`. It evaluates each new socket flow against the shared rules and can allow, drop, or pause it for a GUI decision. It needs user approval of the system extension on first launch. The contributor build, generated from `project.yml`, leaves that extension out so it can be built without provisioning profiles, and falls back to observation plus DNS and pfctl enforcement.

**Will this run on Intel Macs?** Yes. The release is a universal binary with `arm64` and `x86_64` slices, and macOS 13 is the minimum.

**Does it show an app's declared Internet Access Policy?** It can, and in practice it almost never will. FreeFirewall parses Little Snitch's `.lsiap` format and displays it when an app ships one, but adoption never happened: scanning a working Mac found the file in 0 of 64 installed apps. The parser is kept because the data would be genuinely useful if it existed, showing what an app says a connection is for before you deny it. Treat it as latent support rather than a feature you will see.

**How is it different from LuLu?** [LuLu](https://github.com/objective-see/LuLu) is an excellent free, open-source alternative with its own Network Extension implementation. FreeFirewall differs in its rules manager and alerts, world map, traffic graph, mode picker, DoH support, blocklist library, and written-from-scratch rule engine. Try both and use whichever fits.

**Does it work alongside Pi-hole, AdGuard Home, or NextDNS?** Point FreeFirewall's DoH upstream at your own DoH endpoint. FreeFirewall can then provide a per-device enforcement layer on top of your network-wide blocker.

**Do blocklists work with a VPN on?** It depends on the VPN. The domain blocklists only see lookups that go through FreeFirewall, so Enforcement has to be on, and so does **Use FreeFirewall for this Mac's DNS** in Settings > DNS (it is off by default), unless the Mac's DNS server is already set to `127.0.0.1`. Most VPN apps bring their own DNS, and then these lists don't apply while the VPN is connected. Settings > DNS shows whether that is happening, and the answer about Tailscale, WireGuard, and ProtonVPN below has the details.

**Do I get an alert for a name on a blocklist?** Not when the lookup goes through FreeFirewall: it is refused straight away, so the app gets no address and there is nothing to ask about. When it doesn't, the list never sees the name, and the connection can raise an alert like any other. That is the case while the Mac's DNS doesn't point at FreeFirewall, with a VPN's DNS, and in apps that use their own encrypted DNS. The IP address blocklists in Settings > General are separate: the packet filter enforces them, and in Alert mode you can still be asked about an address on one.

**What about Tailscale, WireGuard, or ProtonVPN?** They work next to FreeFirewall, and Settings shows which VPN is connected and what it means for you.
- Per-app rules still apply inside the tunnel. The Network Extension sees each app's own connection before macOS sends it into the tunnel, so a rule for an app holds whether the connection leaves by Wi-Fi or by the VPN. The VPN app's own traffic is a connection of that app like any other: if the VPN stops connecting while FreeFirewall is on, check that neither the VPN app nor its network extension is denied in Rules.
- A VPN that brings its own DNS (Tailscale's MagicDNS, most VPN apps) takes priority over the Mac's DNS setting, so lookups go to the VPN's resolver and FreeFirewall's DNS blocking and DoH upstream don't apply while it is connected. Settings > DNS says so and names the VPN. In Tailscale, turning off Use Tailscale DNS Settings gives DNS back. Tailscale is the exception when this Mac's own DNS server is already 127.0.0.1: MagicDNS answers tailnet names itself and passes every other lookup on to the DNS server the Mac had, so FreeFirewall should still filter those and only tailnet names bypass it. An exit node or a tailnet whose admin console overrides local DNS sends them elsewhere instead, so Settings > DNS says FreeFirewall is probably in use only while lookups actually arrive, and Insights shows which names do. A VPN that only answers for some domains (split DNS) takes just those names.
- The address blocklists never block the shared range `100.64.0.0/10` (carrier NAT and Tailscale's addresses), private ranges such as `10.0.0.0/8`, or `198.18.0.0/15` that proxy VPNs hand out in their "fake IP" mode, so a feed that lists them can't cut off a tunnel.
- FreeFirewall doesn't configure VPN interfaces and doesn't change the Mac's DNS settings.

## Project structure

```
freefirewall/
├── Sources/
│   ├── GUI/          # SwiftUI app, updater, system extension manager
│   ├── Helper/       # Privileged daemon (pfctl, DNS proxy, nettop)
│   ├── NetExt/       # Network System Extension and per-process provider
│   └── Shared/       # Rule model, SQLite store, XPC protocol, matcher
├── Resources/
│   ├── Assets.xcassets/
│   └── Branding/
├── Scripts/
│   ├── audit_firewall_safety.sh
│   ├── make_icon.sh
│   ├── release.sh
│   ├── render_icon.swift
│   ├── screenshots.sh      # README and website screenshots from demo data
│   ├── test_uninstall_safety.sh
│   ├── uninstall_freefirewall.sh
│   └── uninstall_puresnitch.sh
├── docs/                   # Website, architecture, translations, screenshots
├── .github/                # Issue templates and CI workflows
├── .gitignore
├── project.yml             # Contributor build, no system extension
├── project-netext.yml      # Shipping build, with the system extension
├── CONTRIBUTING.md
├── README.md
├── LICENSE                 # MIT
├── screenshot.png          # Repository hero screenshot (dark)
└── screenshot-light.png    # Same, light mode
```

## Security

- The privileged helper is installed via `SMAppService.daemon`, the modern replacement for `SMJobBless`. Trust boundary is the system Login Items & Extensions list.
- The XPC interface is typed; the helper validates every request shape and refuses anything outside the declared protocol.
- pfctl rules are scoped to the single `puresnitch` anchor. Enabling Enforcement may add that anchor reference to `/etc/pf.conf`, but it does not replace unrelated rules.
- The DNS proxy listens on port 53 only when Enforcement is enabled.
- Rule removal, including removal of selected rules, is exposed in the Rules Manager. There is no blocklist reset operation in the current UI.

If you find a security issue, please report it privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Contributing

Pull requests welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

Especially welcome:
- Blocklist and filtering coverage, especially cases that bypass DNS-level blocking
- Translations beyond English
- Additional blocklist providers
- XCTest coverage for the rule matcher and DNS proxy
- Documentation and testing for the signed firewall build and first-launch system extension approval

## Acknowledgments

- [Moamen Basel](https://github.com/momenbasel) is the original author of [PureSnitch](https://github.com/momenbasel/puresnitch).
- This repository is an independently maintained continuation of that original MIT-licensed work.
- Moamen Basel does not maintain or endorse this repository, and it is not affiliated with him.
- [@objective-see](https://github.com/objective-see) for [LuLu](https://github.com/objective-see/LuLu), the reference free firewall for macOS
- [Objective Development](https://www.obdev.at/) for shaping what an outbound firewall UI should feel like with Little Snitch
- [1Hosts](https://github.com/badmojr/1Hosts), [OISD](https://oisd.nl/), [StevenBlack](https://github.com/StevenBlack/hosts) and [HaGeZi](https://github.com/hagezi/dns-blocklists) for the blocklist work everyone in this space stands on top of
- Cloudflare, Quad9 and Google for free public DoH resolvers
- The [Public Suffix List](https://publicsuffix.org/) by Mozilla and its contributors, which decides where the domain levels an alert offers stop

## License

MIT. See [LICENSE](LICENSE). Use it, fork it, or ship it under your own name if you want. The only requirement is that the license notice stays.

`Resources/public_suffix_list.dat` is Mozilla's Public Suffix List, shipped unchanged under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/), as its header says. `Scripts/update_public_suffix_list.sh` refreshes it.
