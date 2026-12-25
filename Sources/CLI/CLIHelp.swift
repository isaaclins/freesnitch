import Foundation

enum CLIHelp {
    static func text(for topic: [String]) -> String {
        switch topic {
        case []: return root
        case ["status"]: return status
        case ["doctor"]: return doctor
        case ["mode"]: return mode
        case ["monitor"], ["monitor", "connections"], ["monitor", "traffic"], ["monitor", "processes"], ["monitor", "summary"], ["monitor", "blocked"], ["monitor", "denied"]: return monitor
        case ["connections"], ["traffic"], ["processes"], ["blocked"], ["denied"]: return monitor
        case ["settings"]: return settings
        case ["settings", "helper"], ["helper"]: return helper
        case ["settings", "speeds"], ["settings", "show-speeds"]: return speeds
        case ["settings", "launch-at-login"]: return launchAtLogin
        case ["settings", "alerts-all-spaces"]: return alertsAllSpaces
        case ["settings", "enforcement"]: return enforcement
        case ["settings", "mode"]: return mode
        case ["settings", "doh"], ["settings", "doh", "backup"]: return doh
        case ["settings", "dns"]: return dns
        case ["settings", "blocklists"]: return blocklists
        case ["settings", "blocklist"]: return blocklist
        case ["alerts"], ["alert"]: return alerts
        case ["alerts", "list"], ["alert", "list"]: return alertsList
        case ["alerts", "answer"], ["alert", "answer"]: return alertsAnswer
        case ["rules"]: return rules
        case ["rules", "list"]: return rulesList
        case ["rules", "show"], ["rules", "get"]: return rulesShow
        case ["rules", "add"]: return rulesAdd
        case ["rules", "enable"], ["rules", "disable"], ["rules", "rm"], ["rules", "remove"]: return rulesMutate
        case ["rules", "import"]: return rulesImport
        case ["rules", "export"]: return rulesExport
        case ["blocklists"]: return blocklists
        case ["blocklist"]: return blocklist
        case ["ip-feeds"], ["ip-feed"]: return ipFeeds
        case ["doh"], ["doh", "backup"]: return doh
        case ["enforcement"]: return enforcement
        case ["pf"]: return pf
        case ["flush"]: return flush
        default:
            return root
        }
    }

    private static let root = """
    FreeFirewall command line interface

    Usage:
      freefirewall <command> [options]

    Read and diagnose:
      status                         Show helper, enforcement, approval, filter, and XPC state.
      doctor                         Explain failures and the exact recovery action for each.
      monitor connections             Show the connections in the Network Monitor.
      monitor traffic                 Show the latest traffic samples.
      monitor processes               Show per-process traffic usage.
      monitor summary                Show top processes, domains, and countries.
      monitor blocked                 Show recently blocked connections.
      monitor denied                  Show recently denied connections.
      connections, traffic, processes, blocked, denied
                                     Short aliases for the monitor views.

    Settings and mode:
      mode <alert|silent-allow|silent-deny>
                                     Set the menu-bar mode.
      settings helper <status|recheck|open-login-items>
                                     Inspect or safely recheck the helper lifecycle.
      settings speeds <on|off>       Set the menu-bar speed readout preference.
      settings launch-at-login <on|off>
                                     Set whether FreeFirewall launches at login.
      settings alerts-all-spaces <on|off>
                                     Set whether alerts appear on every Space.
      settings enforcement <on|off>  Set firewall enforcement. `off` needs --yes.
      settings mode <mode>           Alias for mode.
      settings doh <url>             Set the DNS over HTTPS upstream.
      settings doh backup [url|off]  Show, set or remove the backup server.
      settings dns status             Show local DNS proxy status.
      settings blocklists             List blocklists; add refresh to update all.
      settings blocklist <id> <on|off>
                                     Change the active profile's selection;
                                     other profiles keep theirs.

    Rules:
      rules list [filters]            List rules by the Rules Manager categories.
      rules show <id>                 Show every field of one rule.
      rules add [options]             Create a rule through the helper.
      rules enable <id>...            Enable one or more rules.
      rules disable <id>...           Disable one or more rules.
      rules rm <id>...                Remove one or more rules.
      rules import <file|->           Merge rules from a JSON export or stdin.
      rules export [--output PATH]    Export a portable JSON rule file.

    Pending connection alerts:
      alerts list                     Show the connection alerts waiting for an answer.
      alerts answer <id> --allow|--deny [--scope S] [--remember D|--temporary]
                                     Answer one pending alert exactly once.

    Other controls:
      blocklists [refresh]            List or refresh all blocklists.
      blocklist <id> <on|off>         Turn on or off for the active profile;
                                     other profiles keep theirs.
      ip-feeds                        List the IP and CIDR feeds.
      ip-feed <id|name> <on|off>      Toggle one IP or CIDR feed.
      doh <url>                       Alias for settings doh.
      enforcement <on|off>            Toggle enforcement. `off` needs --yes.
      pf <install|uninstall>          `uninstall` needs --yes.
      flush                           Recovery flush. Requires --yes.

    Common options:
      --json                          Emit the stable freesnitch.cli.v1 envelope.
      --yes                           Confirm a destructive recovery operation.
      --help                          Show this help or help for one command.

    Examples:
      freefirewall status --json | jq .data
      freefirewall doctor
      freefirewall rules list --category deny --search telemetry
      freefirewall rules add --process-path /Applications/Firefox.app/ --host example.com --action allow
      freefirewall rules disable 01234567-89AB-CDEF-0123-456789ABCDEF
      freefirewall rules export --output /tmp/freefirewall-rules.json
      freefirewall enforcement off --yes
      freefirewall alerts list --json

    Connection alerts are raised by the network extension against the running
    FreeFirewall app, which owns the callback the extension waits on. `alerts`
    lists and answers what that app has registered with the helper, so it
    reports an empty list, with the reason, when the app is not running.
    """

    private static let alerts = """
    Usage: freefirewall alerts <list|answer> [options] [--json]

    A connection alert is one paused flow waiting for a human. The network
    extension pauses the flow and asks the running FreeFirewall app over its own
    channel; the app registers that question with the helper, which is what
    these commands read and answer. The app must be running: without it no
    alert can exist, and `alerts list` says so instead of implying a failure.

    Safety, unchanged by these commands:
      - an alert stays answerable for at most \(Int(PendingAlertLimits.maxLifetime)) seconds, always less than
        the flow's own ask timeout, so answering from a script can never hold
        traffic longer than it is already held
      - an unanswered alert still resumes with the existing fail-open default
      - an alert is answered exactly once; the loser of a race is told so

    See also:
      freefirewall alerts list --help
      freefirewall alerts answer --help
    """

    private static let alertsList = """
    Usage: freefirewall alerts list [--json]

    Lists the connection alerts waiting for an answer: stable ID, process,
    destination name, address, port, how many seconds are left before the
    alert expires, and the domain levels an answer can cover with
    `alerts answer --scope domain:<name>`.

    An empty list always carries a reason: either no alert is waiting, or the
    FreeFirewall app is not running and therefore no alert can exist. Neither is
    an error, so the exit code stays 0.
    """

    private static let alertsAnswer = """
    Usage: freefirewall alerts answer <ID> --allow|--deny [options] [--json]

    Options:
      --allow                      Let this flow through.
      --deny                       Block this flow.
      --scope process|domain|ip|port|domain:<name>
                                   What a remembered decision applies to.
                                   Default: domain when a host name is known,
                                   otherwise ip. domain:<name> covers that
                                   name and every name under it, for a name
                                   `alerts list` shows as one of the alert's
                                   domain levels (for api.cdn.example.com:
                                   domain:cdn.example.com or
                                   domain:example.com, never co.uk or
                                   github.io). Requires --remember or
                                   --temporary.
      --remember <duration>        Store a rule for this decision. Use forever,
                                   or a number with s, m, h, or d, from
                                   \(Int(PendingAlertLimits.minRememberDuration))s up to \(Int(PendingAlertLimits.maxRememberDuration / 86400))d.
      --temporary                  Shorthand for --remember \(PendingAlertDuration.describe(PendingAlertLimits.temporaryRememberDuration)).

    Without --remember or --temporary only this flow is answered and no rule is
    stored, which is the alert panel with "Remember this decision" unchecked.

    Exit codes are specific, so a script can tell these apart:
      alert_already_answered   Someone, or the app itself, answered it first.
      alert_expired            The alert timed out; the flow already resumed.
      alert_owner_disconnected The app that showed it quit before an answer;
                               the flow resumes when its ask timeout runs out.
      alert_not_found          No alert with that ID is or was pending.
      alert_rule_not_stored    The flow was answered, the rule was not stored.

    Examples:
      freefirewall alerts answer 01234567-89AB-CDEF-0123-456789ABCDEF --deny
      freefirewall alerts answer 01234567-89AB-CDEF-0123-456789ABCDEF --allow --remember forever
      freefirewall alerts answer 01234567-89AB-CDEF-0123-456789ABCDEF --deny --scope ip --temporary
      freefirewall alerts answer 01234567-89AB-CDEF-0123-456789ABCDEF --allow --scope domain:example.com --remember forever
    """

    private static let status = """
    Usage: freefirewall status [--json]

    Shows the helper version and reachability, current mode, enforcement state,
    macOS system extension approval, GUI-published filter configuration, and
    direct extension XPC state. The bare CLI cannot inspect the live app-group
    XPC service, so extension running and rule snapshot are reported as unknown
    rather than inferred from a failed query. Rule mutation commands separately
    report whether snapshot delivery was verified.
    """

    private static let doctor = """
    Usage: freefirewall doctor [--json]

    Runs independent checks for helper reachability and version, system
    extension approval, filter configuration, direct extension XPC state, and
    pf anchor syntax. The bare CLI cannot inspect the live app-group XPC
    service, so running and rule snapshot findings are UNKNOWN, not PROBLEM.
    Rule mutation commands can still report whether snapshot delivery was
    verified. Every provable problem includes what is wrong and what to do next.
    """

    private static let mode = """
    Usage: freefirewall mode <alert|silent-allow|silent-deny> [--json]

    Changes the same mode selected by the menu bar and Settings picker. The
    canonical names are alert, silent-allow, and silent-deny. The CLI also
    accepts silentAllow and silentDeny for compatibility with the Swift model.
    """

    private static let monitor = """
    Usage: freefirewall monitor <connections|traffic|processes|summary|blocked|denied> [--limit N] [--json]

    These are text and JSON views of the Network Monitor. The helper currently
    exposes one live traffic sample, so traffic returns at most one sample and
    reports the requested limit honestly.
    """

    private static let settings = """
    Usage: freefirewall settings <action> [value] [--json]

    Actions mirror every Settings control: helper status/recheck/login-items,
    speeds, launch-at-login, alerts-all-spaces, enforcement, mode, doh, dns
    status, blocklists, and blocklist toggles. Run `freefirewall settings ACTION
    --help` for the action-specific examples.
    """

    private static let helper = """
    Usage: freefirewall settings helper <status|recheck|open-login-items> [--json]

    status reports helper XPC reachability. The CLI cannot reliably inspect the
    app-owned SMAppService registration, so registration is reported as
    unknown-from-cli. recheck activates the containing signed FreeFirewall.app
    when registration appears absent, then polls XPC for a bounded interval.
    It never calls SMAppService.register() and does not claim success if the
    helper remains unavailable. Use the GUI's Register Helper action and approve
    FreeFirewall in System Settings when prompted.
    """

    private static let speeds = """
    Usage: freefirewall settings speeds <on|off> [--json]

    Sets the menu-bar speed readout preference. The setting is shared with a
    running GUI through the FreeFirewall preferences notification.

    Examples:
      freefirewall settings speeds on
      freefirewall settings speeds off --json
    """

    private static let launchAtLogin = """
    Usage: freefirewall settings launch-at-login <on|off> [--json]

    Registers or unregisters the FreeFirewall GUI as a login item without a
    prompt. The status form is useful for scripts: omit on/off.
    """

    private static let alertsAllSpaces = """
    Usage: freefirewall settings alerts-all-spaces <on|off> [--json]

    Sets the same alert-window preference used by the GUI.
    """

    private static let enforcement = """
    Usage: freefirewall enforcement <on|off> [--yes] [--json]
          freefirewall settings enforcement <on|off> [--yes] [--json]

    Changes the helper's pf anchor and DNS proxy state. Turning enforcement
    off is a recovery path and requires --yes because the CLI has no dialog.
    The helper logs every request as an audit event.

    Examples:
      freefirewall enforcement on
      freefirewall enforcement off --yes
    """

    private static let dns = """
    Usage: freefirewall settings dns status [--json]

    Reports the local DNS proxy state and port. The proxy lives in the
    privileged helper and is only active while enforcement is enabled.
    """

    private static let blocklists = """
    Usage: freefirewall blocklists [refresh] [--json]
          freefirewall settings blocklists [refresh] [--json]

    Lists every configured blocklist with ID, URL, enabled state, last update,
    and entry count. `refresh` downloads all enabled lists and IP feeds; the
    helper also downloads them again by itself, once a day unless you chose
    another interval in the app.

    Blocklists filter DNS names only, and only while enforcement is on, because
    the helper's DNS proxy is what enforces them. They do not stop connections
    made to hardcoded IP addresses or names resolved by an app's own encrypted
    DNS, such as Chrome and Firefox DoH. Per-process, IP, CIDR, and port rules
    still apply in those cases.
    """

    private static let blocklist = """
    Usage: freefirewall blocklist <id> <on|off> [--json]

    Enables or disables a blocklist in the active profile's selection; other
    profiles keep their own selections. Find IDs with
    `freefirewall blocklists`.
    """

    private static let ipFeeds = """
    Usage: freefirewall ip-feeds [--json]
          freefirewall ip-feed <id|name> <on|off> [--json]

    Lists the IP and CIDR feeds with ID, enabled state, entry count and last
    update, and says how many addresses they block right now. `ip-feed` turns
    one feed on or off; the helper downloads the enabled feeds again before it
    answers. Every feed ships off.

    IP feeds are enforced in the pf firewall, for every app, and only while
    enforcement is on. A feed that cannot be downloaded blocks nothing.
    Loopback, DHCP, private and shared ranges, and your DNS servers are never
    blocked, whatever a feed lists.
    """

    private static let doh = """
    Usage: freefirewall doh <url> [--json]
           freefirewall doh backup [url|off] [--json]

    Sets the helper's DNS over HTTPS upstream URL. `backup` shows, sets or
    removes an optional second server, which is asked only when the first one
    can't be reached.

    Examples:
      freefirewall doh https://cloudflare-dns.com/dns-query
      freefirewall doh backup https://dns.quad9.net/dns-query
      freefirewall doh backup off
    """

    private static let rules = """
    Usage: freefirewall rules <list|show|add|enable|disable|rm|import|export> [options]

    This command mirrors the Rules Manager. It supports the sidebar categories,
    group and blocklist filters, search, full details, multi-select enable,
    disable and remove, plus working import and export.
    """

    private static let rulesList = """
    Usage: freefirewall rules list [--profile NAME] [--category CATEGORY]
           [--group NAME] [--blocklist ID_OR_NAME] [--search TEXT] [--limit N] [--json]

    Categories are all, active, deny, recent-changes, recently-used, temporary,
    and unapproved. `active` matches the GUI's enabled allow rules. A blocklist
    filter returns the blocklist information view because blocklist domains are
    not Rule records in the GUI.

    Examples:
      freefirewall rules list --category active
      freefirewall rules list --group "Third Party Apps" --search Safari
      freefirewall rules list --category recently-used --json
    """

    private static let rulesShow = """
    Usage: freefirewall rules show <RULE_ID> [--json]

    Prints every field of one rule, including timestamps, profile, group,
    enabled and temporary state, expiration, hit count, and notes.
    """

    private static let rulesAdd = """
    Usage: freefirewall rules add [options] [--json]

    Options:
      --process-bundle-id ID       Match an application bundle ID.
      --process-path PATH          Match the process at PATH, or anything inside
                                   it when PATH is a folder or app bundle
                                   (/Applications/App.app/ covers its helpers).
      --process-name NAME          Display name only. Needs --process-path or
                                   --process-bundle-id, which do the matching.
      --host HOST                  Match a domain, including *.example.com.
      --ip ADDRESS_OR_CIDR         Match an IP or IPv4 CIDR.
      --port PORT                  Match a remote port from 1 through 65535.
      --direction outgoing|incoming|any
      --action allow|deny|ask      Default: ask.
      --scope process|domain|ip|port|any
      --priority N                 Default: 100.
      --profile NAME               Default: default.
      --group NAME                 Rule Manager group name.
      --notes TEXT                 Human note.
      --temporary                  Mark the rule temporary.
      --expires-at ISO8601         Optional expiration timestamp.
      --disabled                   Create the rule disabled.
      --id UUID                    Preserve a known ID when importing manually.

    Example:
      freefirewall rules add --process-path /Applications/Firefox.app/ --host api.example.com --action allow
    """

    private static let rulesMutate = """
    Usage: freefirewall rules <enable|disable|rm> RULE_ID [RULE_ID ...] [--json]

    Enable, disable, or remove one or more rules. These operations are sent to
    the helper and then synchronized to the running network extension when it
    is available.
    """

    private static let rulesImport = """
    Usage: freefirewall rules import <FILE|-> [--json]

    Imports a JSON export or a raw Rule array. Import is an upsert/merge, which
    matches the helper protocol and never silently deletes rules. Use - for
    standard input.
    """

    private static let rulesExport = """
    Usage: freefirewall rules export [--output PATH] [--json]

    Writes a versioned JSON document containing all rules. Without --output the
    document is written to standard output. With --json, the command response
    is the normal CLI envelope and the file is still written when requested.
    """

    private static let pf = """
    Usage: freefirewall pf <install|uninstall> [--yes] [--json]

    Installs or removes the existing FreeFirewall pf anchor through the helper.
    pf uninstall is a recovery path and requires --yes. The CLI never writes
    pf rules itself.
    """

    private static let flush = """
    Usage: freefirewall flush --yes [--json]

    Recovery path that asks the helper to flush the existing FreeFirewall pf
    anchor. It never changes rule matching or fail-open behavior.
    """
}
