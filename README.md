# Wiresight

A free, local-only network and process monitor for Windows, written in Rust.

It shows which programs on your computer are using the network, who made
them, and whether any of them deserve a closer look. Think of it as a mix of
GlassWire, Process Explorer and TCPView, with no account, no telemetry and no
cloud service behind it.

> **Status: early.** The monitor, per-program traffic and usage history work.
> A firewall is planned and not built yet. See [Roadmap](#roadmap).

## What it does today

- **Overview** – cards you choose in Settings or with *Customize*: headline
  numbers, a traffic chart (1 to 60 minutes), which programs use the
  connection now, the biggest users over time, what needs attention, most
  connected programs, top remote hosts, ports open to the network, and
  network adapters.
- **Traffic** – per-program download and upload, now and over 5 minutes to 7
  days, with a pattern for each program: *sustained* (a steady hog),
  *intermittent*, *spiky* (short bursts) or *quiet*. Also average and peak
  rate, share of all traffic, a trend chart, every remote address this PC
  talks to with its traffic, and per-adapter totals.
- **Processes** – every running process, with columns you pick: publisher,
  CPU, memory, private bytes, threads, handles, disk read and write,
  download and upload rate, totals, connections, open ports, sockets, user,
  session, running time, hosted services, path and VirusTotal result. Click
  any heading to sort; right-click a row to copy or check it; *Copy as CSV*
  exports what is shown.
- **Process detail** – program file, Authenticode signature (embedded or
  Windows catalog), parent process, user, disk activity, traffic now and over
  time, hosted Windows services, SHA-256 fingerprint, and every socket the
  process holds.
- **Connections** – every TCP and UDP socket, with columns you pick: program,
  PID, protocol, state, local and remote address and port, host name, reach
  (this PC, local network or internet), traffic rate and totals, age, hosted
  services, publisher and path. New connections are highlighted.
- **Pause** freezes the lists so they hold still while you read them.
- **Alerts** – plain-language findings, grouped by program:
  - a signature that does not verify
  - a Windows system name running from outside the Windows folder
  - an unsigned program talking to the network
  - a program running from a temporary or download folder
  - a script host (PowerShell, wscript, mshta and similar) on the internet
  - a program listening on every network interface
  - an inbound remote desktop session
  - a running program whose file is gone from disk
  - VirusTotal detections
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
- VirusTotal hash lookups are the only requests the app makes on its own
  behalf: when you press the button, or automatically if you turn that on.
  Nothing is sent until you add an API key.
- Host names come from this PC's own DNS cache and send nothing. Reverse DNS
  lookups, which do send a query per address, are an opt-in setting.
- The API key is kept in the Windows Credential Manager, not in a file.
- Settings, usage history and saved VirusTotal answers are JSON files in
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
| `wiresight-win` | Every Windows API call: process table, image paths, Authenticode, Credential Manager, network event trace (ETW), services, DNS cache, elevation. | allowed, each block documented |
| `wiresight-collect` | Background sampling, traffic attribution, usage history, host names, file hashing, the VirusTotal client and queue. | forbidden |
| `wiresight-app` | The desktop interface (egui) and the command-line output. | forbidden |

All `unsafe` code lives in `wiresight-win`. The other crates use
`#![forbid(unsafe_code)]`, so that rule is enforced by the compiler.

The app deliberately ships no kernel driver. A driver is the largest attack
surface a tool like this can add, and Windows exposes enough from user mode
for monitoring.

## Known limits

- **Per-program traffic needs administrator rights**, and counts from when the
  app started. Only one copy of the app can trace at a time.
- **No blocking.** This build only observes.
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
2. Firewall built on the Windows Filtering Platform from user mode, with its
   own provider and sublayer and alerts when rules are tampered with.
3. Host names from DNS activity as it happens, and optional local blocklists.
4. Process tree view and a list of devices on the local network.

## Related projects

Portmaster, simplewall, Fort Firewall, TinyWall, Sniffnet and System Informer
cover parts of the same ground and are worth a look.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

Wiresight is an independent project. It is not affiliated with or
endorsed by GlassWire or its owners, and contains none of their code.
