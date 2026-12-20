# Wiresight

A free, local-only network and process monitor for Windows, written in Rust.

It shows which programs on your computer are using the network, who made
them, and whether any of them deserve a closer look. Think of it as a mix of
GlassWire, Process Explorer and TCPView, with no account, no telemetry and no
cloud service behind it.

> **Status: early.** The monitor, per-program traffic, usage history, alerts,
> network discovery and internet tests work. The firewall is new and has had
> little testing on real machines. See [Known limits](#known-limits).

## What it does today

- **Overview** – cards you choose in Settings or with *Customize*: headline
  numbers, a traffic chart (1 to 60 minutes), which programs use the
  connection now, the biggest users over time, what needs attention, most
  connected programs, top remote hosts, ports open to the network, and
  network adapters.
The window has six tabs: Overview, Usage, Alerts & Reports, Firewall,
Network and Internet, plus Settings. Settings › Display offers five colour
themes: Dark, Light, Classic, Slate and High contrast.

On Usage, *Customize* hides the headline figures, the chart or the extra
section, picks the program list's columns (firewall status with a menu to
allow or block, in and out connections, pattern, trend, now, downloaded,
uploaded, total), and draws the trend column as a line or as candles.

- **Usage** – one chart and one list of programs. Click a program to open it
  and see who it talks to now: address or host name, country, network, port
  and traffic, with buttons for the program's details or its rows in *All
  connections*. *All connections* and *All processes* on the same page hold
  the full tables described below. The list shows per-program download and
  upload, now and over 5 minutes to 7 days, with a pattern for each program: *sustained* (a steady hog),
  *intermittent*, *spiky* (short bursts) or *quiet*. Also average and peak
  rate, share of all traffic, a trend chart, every remote address this PC
  talks to with its traffic, and per-adapter totals.
  Usage can be broken down by program, host, country, service or publisher,
  for internet or local traffic, a day, week or month at a time. A usage
  chart above the table can be drawn as lines, candlesticks (slowest,
  typical and fastest moments per period), columns, stacked columns, the
  five busiest programs, an hour-by-day grid, or a mirrored area; click a
  period to list only its programs. Pick the default in Settings › Display,
  along with Line, Mirrored area or Columns for the live graph.
- **Graph** – click a moment to see the busiest programs and hosts then;
  alerts show as dots on the time line, idle stretches are shaded, and
  *Save picture* saves it to Pictures. Choose graph colours, and bytes or
  bits per second.
- **Reports** – under Alerts & Reports: a week or a month at a glance: data per day, top programs,
  hosts and countries, programs online for the first time, alerts, firewall
  blocks, internet outages and new devices. *Save as HTML* writes a single
  self-contained page.
- **Data plan** – an allowance per day, week or month, with warnings at the
  percentages you choose.
- **All processes** – under Usage: every running process, with columns you pick: publisher,
  CPU, memory, private bytes, threads, handles, disk read and write,
  download and upload rate, totals, connections, open ports, sockets, user,
  session, running time, hosted services, path and VirusTotal result. Click
  any heading to sort; right-click a row to copy or check it; *Copy as CSV*
  exports what is shown. GPU use and GPU memory per program are columns too.
- **System** – a tab under Usage › All processes with each processor core, memory
  commit and the memory breakdown, disk activity and queues, and every
  graphics engine.
- **Process detail** – program file, Authenticode signature (embedded or
  Windows catalog), parent process, user, disk activity, traffic now and over
  time, hosted Windows services, SHA-256 fingerprint, and every socket the
  process holds.
- **All connections** – under Usage: every TCP and UDP socket, with columns you pick: program,
  PID, protocol, state, local and remote address and port, host name, reach
  (this PC, local network or internet), traffic rate and totals, age, hosted
  services, publisher and path. New connections are highlighted.
  The *History* tab keeps every connection for 30 days (adjustable) and can
  be searched by date, program, host, address, port or country.
  The *Map* tab shows where connections go: countries shaded by traffic, a
  dot per city, now or over the last day or week. Click a country for its
  hosts and programs, or to make a rule blocking it. Country outlines are
  Natural Earth's (public domain) and built in; placing addresses needs the
  optional address databases.
- **Tray and mini viewer** – a notification-area icon with Open, Snooze,
  Incognito, Mini viewer and Quit; closing the window can keep Wiresight
  running there, and it can start when you sign in to Windows (`--background`
  starts it hidden). *Always run as administrator* asks Windows for those
  rights whenever Wiresight opens; at sign-in it then starts with them
  without asking, through a scheduled task named Wiresight that it sets up
  the first time it runs as administrator. Keep Wiresight under Program Files
  when using this, so nothing running as you can swap the program that gets
  those rights. The mini viewer is a small traffic graph that stays on
  top. *Incognito* stops recording history for everything or chosen programs.
- **Program icons** – each program's own icon beside its name in every list,
  table and pop-up, read from the program file itself (nothing is bundled or
  downloaded). Programs without one get Windows' generic program icon, and the
  service host its gears. Turn them off in Settings › Display.
- **Pause** freezes the lists so they hold still while you read them.
- **Alerts** – a list of what happened and when, driven by alert rules you
  set in Settings. A rule watches for one thing and decides what to do:
  list it, show a message, send a Windows notification, play a sound, flash
  the taskbar, write a log file, or block the program with the firewall.
  Rules can fire on a warning sign, a program or the whole PC going over a
  rate or a data amount, a program going online for the first time, a new
  open port, many connections or addresses at once, a firewall block, a new
  device or spoofing signs on the network, an internet outage, slow speed or
  packet loss, and connections to countries you choose. Quiet hours, trusted
  programs and muted warning signs keep it calm. The built-in warning signs,
  grouped by program, are:
  - a signature that does not verify
  - a Windows system name running from outside the Windows folder
  - an unsigned program talking to the network
  - a program running from a temporary or download folder
  - a script host (PowerShell, wscript, mshta and similar) on the internet
  - a program listening on every network interface
  - an inbound remote desktop session
  - a running program whose file is gone from disk
  - many random-looking host names (DNS tunnelling or generated domains)
  - VirusTotal detections
- **Security monitors** – read-only watchers that raise alert rules when
  something malware likes to change does change: the proxy settings, an
  adapter's DNS servers, a known program's file (an update is a notice; a
  lost or different signature is an alert), the hosts file and the other
  files in `drivers\etc` (with the changed lines), a WiFi network imitating
  yours, a Remote Desktop connection, and Wiresight's own settings file.
  Devices on the Network page can be watched for going offline or coming
  back. After you have been away (10 minutes by default, or while the PC is
  locked) one pop-up sums up what happened. Pop-ups, notifications and
  sounds can be snoozed for 1, 8 or 24 hours, and alerts can be written to
  the Windows event log.
- **Firewall** – block or allow programs, addresses, networks and ports, from
  the Firewall page or by right-clicking a program or connection. Four
  modes: *Normal* (everything allowed unless a rule blocks it), *Ask to
  connect* (a program without a rule is held back and a small card asks
  Allow, Block, Local network only or Later; unanswered, it stays blocked),
  *Lockdown* (programs must be allowed first; new ones are listed for you
  to allow, with safe exceptions so Windows keeps working) and *Block all*
  (one click disconnects, one click undoes it). *Pause firewall* takes
  every Wiresight filter out of Windows and keeps the rules until you
  resume. Rules can last for good, for an hour,
  until Windows restarts or until Wiresight closes, and each one reads as a
  sentence. More specific rules win, and the page shows the order and can
  test which rule would decide a connection. Blocked attempts are logged
  with "Allow this". *Remove all Wiresight rules*, or
  `wiresight --firewall-off`, undoes everything. Also:
  - *Learning mode*: for a time you choose, each program that goes online
    gets an Allow rule, then lockdown can switch on. Learned rules are
    marked and listed for review.
  - *Profiles*: suggested rules for about 20 known programs (checked by
    signer, not just file name) and Windows features such as network
    discovery, Remote Desktop and the built-in VPN.
  - *Local network only*: allow a program to reach your own network but not
    the internet, from its right-click menu or with the address
    `local network` in any rule.
  - *Firewall profiles by network* (Home, Work, Public or your own): each
    has its own mode, rules can belong to some profiles only, and a
    profile can switch on by itself when you join a network you linked to
    it (recognised by its name and router).
  - *Program settings*: per program, a default (follow the mode, allow,
    block or ask) and switches to block the internet, the local network,
    this PC itself or incoming connections.
  - Rules for a country, a continent, a network owner (AS number) or a
    host name (`example.com`, `*.example.com`). Countries and owners are
    turned into addresses with the address-lookup databases; host names
    are matched through the Windows DNS cache, so only addresses the cache
    has seen are covered.
  - Bulk actions: tick rules, or lines of the blocked list, to allow,
    block, change how long they last or delete them at once.
  - Automatic cleanup of rules for programs that were deleted (on) or not
    seen for a number of days (off).
  - Export and import of rules, profiles, mode and settings as a JSON file;
    an import shows what would change first.
  - An optional block on about 300 ports known from old malware.
  - Tamper checks: Wiresight's rules file is put back if another program
    changes it, and changes to the Windows hosts file are reported (it is
    only read, never changed).
  - *Threat lists* (off until you turn one on): Spamhaus DROP, abuse.ch
    Feodo Tracker, CINS Army, blocklist.de and StevenBlack's hosts list.
    Connections to listed addresses or names are marked in a *Threat list*
    column under Usage › All connections, can raise an alert, and (for address
    lists) can be blocked by the firewall. *Your own list* works the same
    way from a text file on this PC: addresses, networks, host names,
    countries and AS numbers, with `#` comments; nothing is downloaded.
  - *CrowdSec* (Settings › Firewall › CrowdSec, every part off by default):
    a link to the CrowdSec Security Engine on this PC, so Wiresight blocks
    what it bans (a "bouncer" polling its local API with a key from
    `cscli bouncers add wiresight`, loopback only unless you confirm another
    host); a built-in auto-block that uses leaky buckets over your own
    incoming connections to catch floods, port scans and repeated logins to
    Remote Desktop, SMB, SSH and similar, with an allowlist, alert-only by
    default or blocking for 15 minutes to 7 days, and a *Decisions* tab
    with an Unblock button; CrowdSec CTI reputation lookups in an address's
    details with your own key, counted against the monthly allowance (120
    on the free Community key) and cached; and a CrowdSec console blocklist
    integration used as a threat list.
- **Network** – the devices on your local network: address, name (from
  mDNS, UPnP, NetBIOS and reverse DNS), maker, hardware address, a guess at
  the kind of device, and when it was first and last seen. A presence log
  per device (kept across restarts with the device history) shows when it
  was online over the last day or week, its recent sessions and its total
  time online. Port scans of
  your own devices with service names and banners, an audit of the ports
  this PC leaves open with a plain-language risk note for each, and a list
  of changes such as a new device, a newly opened port, or the router's
  hardware address changing (a sign of spoofing), filterable by device and
  optionally with devices coming and going. Scans only reach private
  addresses on networks this PC is attached to.
  - *Faster, smarter scans*: many pings and connection attempts in flight
    from a few threads, under a packets-per-second cap; the router and
    known devices first; Windows' neighbour table used to skip dead
    addresses; a slower second look for sleepy phones and gadgets; optional
    quick rescans between full sweeps; and a new scan when the PC joins a
    different network.
  - *Listening*: between scans Wiresight listens (sending nothing) for mDNS,
    SSDP, NetBIOS and LLMNR announcements, so new devices show up within
    seconds. IPv6 neighbours are linked to their device, with temporary
    addresses grouped and a hint when a device has a public IPv6 address.
  - *Names and identity*: names from mDNS, the router's DNS, LLMNR, NetBIOS
    and UPnP in an order you choose; Apple model codes, Google Cast,
    printer, HomeKit, AirPlay and Spotify details from what devices
    announce; UPnP model, firmware and (masked) serial numbers. Phones with
    a private (randomised) hardware address are recognised when they come
    back with a new one, and devices can be merged or split by hand.
  - *Asking devices*: page titles, server headers, favicon fingerprints and
    TLS certificates (with expired, weak-key and SHA-1 warnings); read-only
    information pages of Chromecast, Roku, Sonos, Hue, Shelly, WLED, Elgato
    and IPP printers; Windows and NAS computer names, domain and version
    from SMB and Remote Desktop without logging in (stopping before any
    password exchange), whether SMBv1 is on, SSH versions, and an operating
    system guess with its reasons. SNMP is off by default because its
    community string works like a shared password; when on, only the
    strings you enter are sent.
  - *Watching*: ports the router has opened to the internet through UPnP
    (read only, with risky ones flagged and alerts for new ones); a ping
    monitor for the router and watched devices with response-time and
    uptime charts and down/up alerts; a "Network risks" check (Telnet,
    SMBv1, open databases, Remote Desktop, plain-HTTP settings pages,
    expired certificates and more) with a plain "what to do" for each,
    which you can dismiss per device; and a Wake-on-LAN button.
  Every one of these has its own switches in Settings › Network scan.
- **Internet** – scheduled tests of your connection: delay, jitter and loss
  to your router, your provider and public servers; the route out; which DNS
  server answers fastest and most reliably (and whether yours invents
  answers); and download and upload speed with a bufferbloat grade. The
  history shows averages, how often you get your plan's speed, a weekday ×
  hour heatmap of slow times, and outages split into home network, provider
  or DNS problems. Optional web response checks time chosen pages, split
  into name lookup, connect, TLS, waiting and download. A Dashboard tab
  (styled after ISP-Checker's Grafana board) shows gauges for delay,
  jitter (standard deviation) and loss, threshold-coloured speed tiles, a
  delay line per target, loss as the 95th percentile per window with
  green, amber and red bands, stacked speed-test bars, web response
  breakdowns and min / average / max / 95% summaries for 6 hours to 30
  days; the amber and red levels are set in Settings and also drive the
  delay and loss alerts. Off until you turn it on, with interval, active hours,
  data budget and "wait while the PC is busy" settings. The DNS benchmark
  compares every public resolver DNSPerf ranks that works without an account.
  On request, a **DNS check** (using dnscheck.tools' public test server) shows
  who really looks names up for you and where, DNSSEC validation per
  algorithm, IPv6, client-subnet leaks, EDNS size, TCP fallback, redirected
  typos, rebinding protection, random ports and IDs, and DNS over TLS and
  HTTPS; and a **DNS providers** test ranks 37 authoritative DNS providers by
  how fast and reliably their nameservers answer this PC.
- **Address information** – country, city, network owner and AS number for
  remote addresses, from free DB-IP databases kept on this PC, and
  registration details (organisation, abuse contact, address block, dates)
  from the regional registries through RDAP, the successor to whois.
  Reserved and special ranges are explained without any lookup.
- **VirusTotal** – check any running program against VirusTotal with your own
  API key, by hand or automatically. Automatic checks are off by default and
  can cover every program, programs with sockets, programs talking to other
  devices, or only programs on the internet; can skip programs signed by
  Microsoft or by anyone; respect a per-minute rate and a daily cap; reuse
  saved answers for a number of days; and have their own warning and alert
  thresholds. Only the file's SHA-256 is sent, never the file.

Per-program and per-connection traffic comes from Windows' kernel network
event trace, which needs administrator rights. Without them everything else
works and the app offers to restart as administrator.

## Privacy

- No account, telemetry, crash reporting or update check.
- Signature checks use this computer's certificate store and are set never to
  go online.
- Nothing leaves the PC until you ask for it. Each of these is off by
  default and says in Settings what it sends and to whom:
  - VirusTotal: file hashes (SHA-256), with your own API key.
  - Address information: the DB-IP Lite databases are downloaded from
    `download.db-ip.com` when you press Download, then used offline; an
    optional check every 1 to 90 days fetches a newer monthly release.
    Registration lookups send an address to one of the five regional
    registries (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC), after reading which
    one from `data.iana.org`.
  - Internet tests: pings and DNS queries to the servers listed in Settings,
    and speed tests to `speed.cloudflare.com` or a server you choose, within
    a monthly data budget. Web response checks (off by default) send one
    GET to each address you list. The DNS check (test names under
    dnscheck.tools) and the DNS providers test (queries to each provider's
    nameservers) run only when you press their button.
  - Network: active scans reach only private addresses on your own
    networks. The optional maker list comes from `standards-oui.ieee.org`,
    and can be kept up to date every 1 to 365 days once downloaded.
  - Threat lists: each list you turn on is downloaded from its publisher
    and nowhere else (`www.spamhaus.org`, `feodotracker.abuse.ch`,
    `cinsscore.com`, `lists.blocklist.de`, `raw.githubusercontent.com`),
    no more often than the publisher allows. Your connections are checked
    against the saved copy on this PC and never sent anywhere.
  - CrowdSec: the engine link sends its key only to the engine's local API
    on this PC (`127.0.0.1:8080` by default); reputation lookups send one
    address and your CTI key to `cti.api.crowdsec.net` when you press the
    button (automatic lookups of incoming addresses are a separate opt-in);
    the blocklist integration sends its username and password to the
    console's integration address. The built-in auto-block sends nothing.
- Host names come from this PC's own DNS cache and send nothing. Reverse DNS
  lookups, which do send a query per address, are an opt-in setting.
- API keys (VirusTotal, CrowdSec) and the CrowdSec blocklist login are kept
  in the Windows Credential Manager, not in a file.
- Settings, firewall rules, alert history, device history, internet test
  results, usage history and saved VirusTotal answers are files in
  `%LOCALAPPDATA%\Wiresight`. History is kept for 7 days by default
  (0 to 90, or not saved at all).

## Build and run

Needs Windows 10 or later and a stable Rust toolchain (1.90 or newer) with the
MSVC target.

```powershell
cargo run --release -p wiresight-app
```

The same binary has a text mode, useful for scripts and bug reports:

```powershell
cargo run -p wiresight-app -- --snapshot
```

`--json` prints the full snapshot as JSON. `--screenshots <folder>` opens the
window, saves a picture of every view, and exits.

Run the tests with `cargo test --workspace`.

## How it is put together

| Crate | Role | `unsafe` |
| --- | --- | --- |
| `wiresight-core` | Data model, detection rules, VirusTotal report parsing. No I/O. | forbidden |
| `wiresight-win` | Every Windows API call: process table, image paths, Authenticode, Credential Manager, network event trace (ETW), services, DNS cache, elevation, Windows Filtering Platform, ping, adapters and neighbour table, notifications. | allowed, each block documented |
| `wiresight-collect` | Background sampling, traffic attribution, usage history, host names, file hashing, the VirusTotal client, alert rules, firewall rules, network discovery, address information and internet tests. | forbidden |
| `wiresight-app` | The desktop interface (egui) and the command-line output. | forbidden |

All `unsafe` code lives in `wiresight-win`. The other crates use
`#![forbid(unsafe_code)]`, so that rule is enforced by the compiler.

The app deliberately ships no kernel driver. A driver is the largest attack
surface a tool like this can add, and Windows exposes enough from user mode
for monitoring.

## Known limits

- **Per-program traffic needs administrator rights**, and counts from when the
  app started. Only one copy of the app can trace at a time.
- **The firewall changes Windows only when the app runs as administrator.**
  Rules made without it are saved and applied later. Rules that last "for
  good" are kept by Windows after the app closes, so uninstalling should
  start with `wiresight --firewall-off`. Wiresight's Allow rules cannot
  override blocks set in Windows Defender Firewall. A rule on `svchost.exe`
  covers every service it hosts. Learning mode watches open connections
  every few seconds, so a program that connects and disconnects in between
  can be missed; it then asks in lockdown as usual.
- Threat lists are made by others and can be wrong. Blocking is capped at
  40,000 address ranges, and host-name lists can only mark and alert.
- The firewall, network scans and internet tests have been tested with unit
  tests and on one PC, not yet widely on real networks.
- Traffic through a VPN is counted twice in the machine-wide rate: once on the
  tunnel adapter and once on the physical one.
- Without administrator rights, the owning user is unknown for processes that
  belong to other accounts.
- Host names come from the Windows DNS cache, so programs that resolve names
  themselves (browsers using secure DNS, for example) show addresses only,
  unless reverse lookups are turned on.

## Roadmap

1. Background service (Rust, least privilege) so traffic is measured without
   running the window as administrator, and "first time on the network"
   alerts.
2. Firewall rules per Windows service and per Store app.
3. Host names from DNS activity as it happens.
4. Process tree view.

## Related projects

Portmaster, simplewall, Fort Firewall, TinyWall, Sniffnet and System Informer
cover parts of the same ground and are worth a look.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

### Data from other projects

- The application profiles, Windows exceptions and malware port list in
  `crates/wiresight-collect/src/firewall/profiles.rs` are adapted from
  [TinyWall](https://github.com/pylorak/TinyWall) by Károly Pados,
  licensed GPL-3.0. Wiresight's code is its own; only this data was
  adapted, and it is marked in the source.
- Threat lists are not included in Wiresight. When you turn one on, it is
  downloaded from its publisher under the publisher's terms, which the
  Firewall page shows with a link: the Spamhaus DROP list (© The Spamhaus
  Project, free to use with credit), abuse.ch Feodo Tracker (CC0), the CINS
  Army list by Sentinel IPS, blocklist.de, and StevenBlack/hosts (MIT, with
  data from several sources under their own terms, some for non-commercial
  use only).

Wiresight is an independent project. It is not affiliated with or
endorsed by GlassWire or its owners, and contains none of their code.
