# Security

Wiresight is a security tool, so it should not make the machine it runs on
less safe. This page says what it is built to guarantee and how to report a
problem.

## Reporting a vulnerability

Please report privately, not in a public issue. Use GitHub's "Report a
vulnerability" button on the repository's Security tab. Include the version or
commit, what you did, and what happened.

## Design rules

- **No kernel driver.** Everything runs in user mode.
- **Administrator rights are optional.** As an ordinary user the app reads the
  process table, socket tables, services and file signatures. Only
  per-program traffic needs elevation: it starts a kernel network event
  trace (ETW), which records sizes, addresses and process IDs, never packet
  contents. The app never elevates by itself; "Restart as administrator"
  asks Windows, which shows its own prompt.
- **`unsafe` is confined to one crate.** `wiresight-win` holds every Windows API
  call. Each `unsafe` block carries a comment saying why it is sound; the
  lint `clippy::undocumented_unsafe_blocks` is set to deny. Every other crate
  is `#![forbid(unsafe_code)]`.
- **Kernel-supplied buffers are parsed with bounds checks.** The process
  table parser never trusts an offset or length it reads.
- **Local only.** There is no telemetry, update check or crash upload.
- **Signature checks never go online.** Revocation checking is off and URL
  retrieval is limited to the local cache, so verifying a file cannot be used
  to make the app contact a server.
- **Outbound requests are opt-in.** The VirusTotal lookup sends a SHA-256
  hash to `www.virustotal.com` over HTTPS, using the Windows TLS stack and
  certificate store, with redirects disabled and the reply size capped. It
  runs when the user presses the button, or automatically only if the user
  turns automatic checks on, and never without the user's own API key.
  Automatic checks are rate-limited, capped per day, and stop when the key
  is refused. Files are never uploaded.
- **Every other outbound request is opt-in and documented in Settings.**
  Address databases come from DB-IP over HTTPS, are checked before they
  replace the old file, and are read with a bounds-checked reader of our
  own that never trusts an offset. Registration (RDAP) lookups go over
  HTTPS only to the five regional registries, follow redirects only between
  them, and cap the reply size. Speed tests use HTTPS only. Every reply,
  file and packet from the network (DNS, mDNS, SSDP, NetBIOS, banners) is
  treated as hostile: lengths are checked, sizes and times are capped, and
  parsing never panics.
- **Scans stay on your own network.** Active probes are refused for any
  address that is not private, link-local or loopback on a network this PC
  is attached to, and are rate-limited.
- **The firewall changes only its own rules.** It uses the Windows Filtering
  Platform from user mode with its own provider and sublayer, makes every
  change inside a transaction, and removes only filters tagged with its own
  provider. Lockdown keeps built-in exceptions so Windows networking keeps
  working. "Remove all Wiresight rules" and `wiresight --firewall-off`
  undo everything; changes made by other programs are detected and undone.
  The rules file is checked every minute and written back if another
  program changed it (this can be turned off). The Windows hosts file is
  read once a minute and changes are reported; Wiresight never writes it.
- **Threat lists are opt-in and treated as hostile.** Each list is fetched
  only after the user turns it on, only from its publisher's fixed HTTPS
  address (Spamhaus, abuse.ch, CINS, blocklist.de, GitHub for
  StevenBlack/hosts), with redirects disabled, a size cap per list, a
  five-minute time limit and no more often than the publisher allows; an
  access refusal pauses updates instead of retrying. Lines are length
  capped, entry counts are capped, HTML and other non-list replies are
  refused, a reply is rejected if most lines are not addresses, networks
  wider than /8 (IPv4) or /16 (IPv6) are refused, and private, loopback,
  link-local, multicast and reserved space is removed from every list so a
  hostile list cannot cut off the local network. Lists are saved
  atomically and replace the old copy only once they parse. Blocking turns
  at most 40,000 merged ranges into filters in Wiresight's sublayer, and
  user exceptions are subtracted first. Host-name lists only mark and
  alert. *Your own list* is a local file, off by default, read with the
  same caps (16 MB, 200,000 entries) and never fetched from anywhere.
- **Firewall imports are checked before use.** An import file must carry
  Wiresight's format tag and a known version, is at most 8 MB, and every
  rule is checked as if typed in; temporary rules are dropped. The result
  is previewed against the current rules, replacing needs a confirmation,
  imported settings are used only when ticked, and the preview warns if
  they would turn on threat-list downloads. Export never overwrites a file
  that is not a Wiresight export.
- **Profiles and rule cleanup stay local.** The current network is
  recognised from the adapter's network name and the router's hardware
  address, both read from Windows; nothing is sent. Automatic cleanup only
  removes "for good" program rules, never rules for Windows' own programs
  or for programs on a drive that is not connected, and keeps a log of the
  last 100 removals.
- **Host names send nothing by default.** They are read from the Windows DNS
  cache through WMI on the local machine. Reverse DNS lookups are a separate
  opt-in setting and are spaced out.
- **Local files are written atomically** (to a temporary file, then renamed)
  in `%LOCALAPPDATA%\Wiresight`, and are read with defaults on any error, so
  a damaged file cannot stop the app from starting. Exported CSV quotes
  fields and defuses spreadsheet formulas.
- **Security monitors only read.** The proxy, DNS server, program file,
  system file (`drivers\etc`), WiFi, Remote Desktop and settings file
  monitors read the registry, files, adapter lists and the WLAN service;
  they change nothing, contact nothing and need no administrator rights.
  The hosts file is never edited. What they learn is kept in
  `monitors.json` and `programs.json` (path, size, time, SHA-256, signer,
  version) in the same folder.
- **The Windows event log is opt-in.** A rule's "Write it to the Windows
  event log" response, or the global switch, writes to the Application log
  under the source "Wiresight" through `RegisterEventSourceW`. Wiresight
  does not register a message file in the registry (that needs
  administrator rights), so Event Viewer prefaces each entry with "The
  description for Event ID … cannot be found"; the alert text follows it.
- **Secrets stay out of files.** The API key is stored in the Windows
  Credential Manager and is never logged or written to disk by the app.
- **Helper programs are started by full path.** "Open file location" runs
  `%SystemRoot%\explorer.exe`, never a name looked up on the search path.

## Known weaknesses

- Findings are heuristics. A clean list does not mean a clean machine, and a
  flagged program is not necessarily malicious.
- A process running as administrator can hide from, or lie to, any user-mode
  monitor. This tool does not defend against that.
- A valid signature says who signed a file, not that the file is safe.
- The security monitors compare against what they saw first. A change made
  before Wiresight first ran, or while it was not running and undone before
  it started again, is not reported. The random-name check uses only names
  in the DNS cache.
- Firewall rules that last "for good" stay in force after the app closes,
  by design. Any program running as administrator can remove them.
- Tamper checks run only while Wiresight runs, and a program running as
  administrator can defeat them. Learning mode allows whatever goes online
  while it runs, including malware already on the PC.
- **CrowdSec parts are opt-in and their replies hostile.** The engine
  link only talks to a loopback address unless the user ticks a
  confirmation for another host (with a warning when that is plain
  HTTP), never uses a proxy for this PC, follows no redirects, reads at
  most 32 MB per reply, keeps at most 200,000 decisions and applies at most
  20,000 ranges, and only ban decisions for IP and range scopes (country
  and other scopes are ignored). Engine decisions go through the threat-list
  path, so private space and exceptions are still subtracted. CTI lookups
  go only to `https://cti.api.crowdsec.net/v2/smoke/<ip>` for public
  addresses, with redirects off, a 512 KB reply cap, every field optional
  and length capped, at most 10 requests a minute, and a monthly count kept
  on this PC that stops at the limit. The blocklist integration must be an
  HTTPS address without a login in it; the login is sent as HTTP basic
  authentication only to that address, and the list is read with the
  threat-list caps. Keys and the login live in the Credential Manager.
  Auto-block decisions are made on this PC only; local network addresses
  are never acted on by default, blocks are timed rules (15 minutes to 7
  days, at most 300 standing at once) and alert-only is the default.
- *Pause firewall* and its state are kept in the rules file; while paused,
  nothing is blocked by Wiresight, including threat lists, until resumed.
- Ask to connect only asks while Wiresight runs; while it is closed, new
  programs simply stay blocked. Host-name rules cover only addresses the
  Windows DNS cache has seen, so a program that resolves names itself can
  reach a host-name-blocked site at an address the cache never held.
- Auto-block sees incoming connections only as often as Wiresight samples
  them (and blocked attempts only when the firewall log is on), so very
  short connections between samples are missed; it is a tripwire, not an
  intrusion prevention system. An attacker able to spoof source addresses
  could get a harmless address blocked for a while, which is why alert-only
  is the default and the local network is excluded.
- Threat lists are only as good as their publishers. A wrong or compromised
  list can block or flag harmless addresses (never private ones).
- Release binaries are not code-signed yet, so Windows SmartScreen will warn
  about them, and the app flags itself as unsigned.
