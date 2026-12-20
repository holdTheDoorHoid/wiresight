# Feature comparison: GlassWire, Portmaster and Wiresight

A feature-by-feature check of Wiresight against GlassWire (free and paid
tiers) and Safing Portmaster (Free, Plus and Pro). Sources read in December
2026: glasswire.com features, pricing, premium-features, user guide, FAQ and
Android pages; safing.io features, pricing and SPN pages; the Portmaster
GitHub README and intel-data lists; docs.safing.io settings, privacy filter,
secure DNS, network rating and API pages; and wiki.safing.io.

Status key:

- **Have**: Wiresight already does this, or more.
- **Built**: added in this round.
- **Partial**: some of it, with what is missing noted.
- **Not planned**: left out on purpose, with the reason.

## GlassWire

### Graph and usage

| Feature (tier) | Wiresight | Notes |
| --- | --- | --- |
| Live graph of incoming and outgoing traffic (Free) | Have | Overview and Traffic pages. |
| Click the graph to see the apps and hosts at that moment (Free) | Built | Click to pin a moment; top programs and hosts for that minute. |
| Graph views: All, Apps, Traffic type, Publishers (Free) | Built | Usage breakdowns by program, host, country, service (port) and publisher. |
| Time ranges 5 min to a month, zoom sliders (Free) | Partial | Live graph up to 7 days; Traffic page steps through days, weeks and months. No drag-zoom sliders. |
| Graph styles (Free) | Built | Traffic page chart as lines, candlesticks, columns, stacked columns, top programs, hour-by-day grid or mirrored area; click a period to filter the table. Live graph as line, mirrored area or columns. Defaults in Settings › Display. |
| Alert markers on the graph timeline (Free) | Built | |
| Idle periods shaded on the graph (Free) | Built | |
| Pause the graph (Free) | Have | |
| Snapshot of the graph (Free) | Built | Saves a PNG of the graph card to Pictures. No social-media sharing (local only). |
| Network time machine: when a program first went online, which hosts (Free) | Have | Usage history and first-seen times; connection history adds every connection. |
| History: 24 hours free, unlimited paid | Have | 0 to 90 days for usage; connection history has its own retention. |
| Usage by apps, hosts, traffic type, countries (Free) | Built | |
| Usage: local, internet or both filter (Free) | Built | |
| Usage: day, week or month picker (Free) | Built | |
| Export usage as CSV (Premium) | Have | |
| Interactive world map (Premium) | Built | Connections › Map: countries shaded by traffic, a dot per city, zoom and drag, now or the last day or week; click a country for its hosts and programs, or to block it. Outlines from Natural Earth (public domain), built in. Placing addresses needs the address databases. |
| Bytes or bits per second (Free) | Built | |
| Host lookup ("search online") (Free) | Have | Built in: address databases and RDAP, without sending to a third-party site. |
| Country flags on hosts (Free) | Partial | Country codes; Windows' fonts do not draw flag emoji. |

### Firewall

| Feature (tier) | Wiresight | Notes |
| --- | --- | --- |
| Click to block (Premium) | Have | Normal mode plus right-click Block anywhere. |
| Ask to connect (Premium) | Built | A card asks Allow, Block, Local network only or Later when a program without a rule connects; unanswered, the program stays blocked without a rule. |
| Lockdown / Block all (Premium) | Have | Both, with safe Windows exceptions. |
| Firewall profiles: home, work, public (Premium) | Built | Rule sets per profile, switched by hand or automatically by network. |
| Separate inbound and outbound control per app (Premium) | Have | Rule direction: out, in or both. |
| Bulk select and apply (Free) | Built | Rule list: allow, block, set duration, delete. Blocked list: allow, block programs, remove. |
| Automatic cleanup of rules for uninstalled or inactive apps (Free) | Built | Deleted programs on by default; unused for N days off by default. |
| Turn firewall control off and back on, keeping rules (Free) | Built | Pause firewall: every Wiresight filter out of Windows until resumed. |
| VirusTotal on the firewall list (Free) | Have | |
| Suspicious hosts list (Free) | Have | Five threat lists, opt-in, plus a local custom list and a CrowdSec blocklist integration. |
| Intrusion response (not in GlassWire) | Built | CrowdSec: link to a local CrowdSec engine as a bouncer, built-in leaky-bucket auto-block of floods, port scans and repeated logins, and CTI reputation lookups. |

### Alerts and security monitors

| Feature (tier) | Wiresight | Notes |
| --- | --- | --- |
| First network activity (Free) | Have | |
| Suspicious hosts (Free) | Have | Threat list match. |
| Network scanner, new device (Premium) | Have | Also open ports, maker and device type; the maker list can update itself on a schedule. |
| Device list change, device on or offline (Premium) | Built | Offline and back-online alerts, and a presence log per device: online strip for 24 h or 7 days, sessions and time online, kept across restarts. |
| ARP spoofing (Premium) | Have | Router hardware address change. |
| WiFi evil twin (Premium) | Built | Same network name with weaker security, or your network losing its password. |
| System file monitor (Premium) | Built | hosts, networks, services, protocol and lmhosts files. |
| Application info monitor (Premium) | Built | A known program's file, signer or version changes. |
| Proxy settings monitor (Premium) | Built | Per-user and WinHTTP proxy, and auto-config URL. |
| DNS server settings monitor (Premium) | Built | |
| Internet access monitor (Premium) | Have | Outage alerts with home, provider or DNS cause. |
| RDP connection detection (Premium) | Built | Alert rule; the warning sign already existed. |
| While you were away summary (Premium) | Built | |
| Security setting monitor (Free) | Built | Settings and rules files changed by another program. |
| Bandwidth average monitor (Free) | Have | Rate and volume rules per program or whole PC. |
| VirusTotal results (Free) | Have | |
| Alert history, unread count, mark all as read (Free) | Have | |
| Desktop alerts (Free) | Have | Own corner pop-ups or Windows notifications, with the program's own icon. |
| Send alerts to the Windows Event Log (Free) | Built | |
| Snooze alerts for 24 hours (Free) | Built | 1 hour, 8 hours or 24 hours. |
| Remote GlassWire connections alert | Not planned | No remote access to watch; see below. |

### Other

| Feature (tier) | Wiresight | Notes |
| --- | --- | --- |
| Data plan: warn before a data limit (Free) | Built | Limit per day, week or month, start day, warnings at chosen percentages. |
| CPU, memory, disk per program (Free) | Have | |
| GPU per program, per-core CPU, memory commit, disk queue (Free) | Built | |
| Incognito, whole app or per program (Free) | Built | Stops recording history; live view still works. |
| Mini viewer, always-on-top graph (Premium) | Built | |
| Skins and themes, graph colours (Premium) | Partial | One indigo theme; six graph colour sets including your own in and out colours. No light theme yet. |
| Run at startup, tray icon (Free) | Built | Tray menu: open, snooze, incognito, mini viewer, quit. Closing can hide to the tray. |
| Program icons beside program names (Free) | Built | Read from each program's own file; generic icon when it has none, gears for service hosts. Can be turned off in Settings › Display. |
| Use system time format (Free) | Have | Times follow Windows' clock. |
| Clear history (Free) | Have | |
| Admin password for settings (Free) | Not planned | A password inside the app is easy to bypass; firewall changes already need Windows administrator rights. |
| Remote server monitoring (Free 1, Premium unlimited) | Not planned | It needs a listening port and a password; Wiresight never listens on the network. A read-only design could come later. |
| Languages | Not planned | English only for now. |
| Android app | Not planned | Windows only. |

## Portmaster

| Feature (tier) | Wiresight | Notes |
| --- | --- | --- |
| Network monitor, every connection with its app (Free) | Have | |
| Network history, searchable, kept 30 days (Plus) | Built | Connection history: every connection with program, address, name, port, traffic and firewall verdict; searchable by date and text. |
| Bandwidth per app and connection (Plus) | Have | |
| Weekly reports (Plus) | Built | Reports page for any week, saved as HTML. |
| Default action per app: allow, block or prompt (Free) | Built | Per-program settings, and Ask to connect. |
| Force block internet, LAN, localhost, incoming per app (Free) | Built | Per-program switches that become rules. |
| Force block P2P (connections without a DNS name) (Free) | Partial | Shown as a warning sign; not enforced, because Windows does not tell a firewall which name a connection used. |
| Rules by address, network, scope, port, protocol (Free) | Have | |
| Rules by domain, with wildcards (Free) | Built | Names are matched through this PC's DNS cache, read every minute; only addresses the cache has seen are covered. |
| Rules by country, continent and AS number (Free) | Built | Expanded to address ranges from the address databases. |
| Rules by filter list (Free) | Have | Threat lists, per list. |
| Filter lists: ads, trackers, telemetry, malware, phishing (Free) | Partial | Address lists can block; name lists mark and alert. Blocking by name needs a DNS resolver in Wiresight; see below. |
| Custom filter list file (Free) | Built | Local file of addresses, networks, names, countries and AS numbers. |
| Domain heuristics (random-looking names) (Free) | Built | Warning sign. |
| Secure DNS (DNS over TLS) for the whole system (Free) | Partial | The Internet page tests DNS servers, including whether they answer over TLS and HTTPS; Wiresight does not run a resolver. Windows 11 has encrypted DNS built in. |
| DNS resolver test, like dnscheck.tools | Built | Internet > DNS check: egress resolvers with owner, place and confirmed reverse name, DNSSEC table per algorithm, IPv6, client subnet, EDNS size, encrypted onwards; plus per-adapter DNS settings, TCP fallback, redirected typos, rebinding protection, port and ID randomness, DNS over TLS/HTTPS and who-am-I second opinions. Uses dnscheck.tools' public test server on request. |
| Resolver and provider speed ranking, like DNSPerf | Built | Every public resolver DNSPerf ranks that works without an account is in the DNS benchmark; Internet > DNS providers ranks 37 authoritative DNS providers from this PC by speed, reliability or both. |
| CNAME and rebinding checks, block secure-DNS bypass | Not planned | Needs Wiresight to be the system's DNS resolver. The DNS check does report whether your resolver has rebinding protection. |
| Prompt timeout (Free) | Built | |
| Desktop notifications (Free) | Have | |
| Export and import of settings and rules (Free) | Built | JSON file; import previews, and replacing needs confirming. |
| Network rating by environment (Free) | Built | As firewall profiles switched by network. |
| Local API, API keys, Prometheus metrics | Not planned | Wiresight opens no ports; the command line has `--json`. |
| SPN, split tunnelling (Pro) | Not planned | A paid anonymising network, not a monitor or firewall. |
| Linux | Not planned | Windows only. |

## ISP-Checker

[ISP-Checker](https://github.com/fmdlc/ISP-Checker) (Telegraf, InfluxDB and
Grafana) monitors an internet connection. Compared on what it measures and
shows:

| Feature | Status | Notes |
|---|---|---|
| ICMP average response per target | Have | Dashboard tab: one line per target, with legend and hover values. |
| ICMP packet loss, 95th percentile per 5-minute window | Built | Windows of 5 minutes (6 hours) to 4 hours (30 days), with green / amber / red bands. |
| ICMP standard deviation (jitter) | Built | Kept per target and run; older results fall back to the average change between pings. |
| DNS query resolution time | Have | Every ping run asks this PC's DNS server; the DNS tab benchmarks many servers. |
| HTTP response time for chosen URLs | Built | Split into name lookup, connect, TLS, wait and download; off by default. |
| Speedtest download, upload and ping | Have | Plus delay under load (bufferbloat grade). |
| Graphical MTR / traceroute | Have | Route tab. |
| Speedtest TX/RX stacked bars | Built | |
| Ping gauge with colour bands, bandwidth stat tiles coloured by threshold | Built | Levels from Settings; speed tiles use the plan when set. |
| Selectable time range | Built | 6 hours, 24 hours, 7 days, 30 days. |
| InfluxDB storage, Grafana, Docker or Kubernetes | Not planned | Results stay in a local file shown by Wiresight itself. |

## Open questions

- **Blocking by name (ads, trackers)**: needs a local DNS resolver, which is
  a large and security-sensitive piece. Worth its own design.
