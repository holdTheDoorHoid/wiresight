# Wiresight

A free, local-only network and process monitor for Windows, written in Rust.

It shows which programs on your computer are using the network, who made
them, and whether any of them deserve a closer look. Think of it as a mix of
GlassWire, Process Explorer and TCPView, with no account, no telemetry and no
cloud service behind it.

> **Status: early.** The monitor and the desktop interface work. Per-program
> traffic totals, history and a firewall are planned and not built yet. See
> [Roadmap](#roadmap).

## What it does today

- **Overview** – live download and upload rate, how many programs are online,
  how many ports are open to the network, and anything that needs attention.
- **Processes** – every running process with its publisher, CPU, memory and
  socket count. Sortable and searchable. Works without administrator rights,
  including for system services.
- **Process detail** – program file, Authenticode signature (embedded or
  Windows catalog), parent process, user, disk activity, SHA-256 fingerprint,
  and every socket the process holds.
- **Connections** – every TCP and UDP socket with its owning program, state,
  addresses, and whether the other end is this PC, the local network or the
  internet.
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
  API key. Only the file's SHA-256 is sent, never the file, and only when you
  press the button.

## Privacy

- No account, telemetry, crash reporting or update check.
- Signature checks use this computer's certificate store and are set never to
  go online.
- The only outbound request the app can make is a VirusTotal hash lookup that
  you start yourself. It is off until you add an API key.
- The API key is kept in the Windows Credential Manager, not in a file.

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
| `wiresight-win` | Every Windows API call: process table, image paths, Authenticode, Credential Manager. | allowed, each block documented |
| `wiresight-collect` | Background sampling, file hashing, the VirusTotal client. | forbidden |
| `wiresight-app` | The desktop interface (egui) and the command-line output. | forbidden |

All `unsafe` code lives in `wiresight-win`. The other crates use
`#![forbid(unsafe_code)]`, so that rule is enforced by the compiler.

The app deliberately ships no kernel driver. A driver is the largest attack
surface a tool like this can add, and Windows exposes enough from user mode
for monitoring.

## Known limits

- **No per-program traffic totals yet.** The chart shows the machine-wide
  rate. Attributing bytes to programs needs an elevated background service.
- **No history.** Nothing is stored between runs.
- **No blocking.** This build only observes.
- Traffic through a VPN is counted twice in the machine-wide rate: once on the
  tunnel adapter and once on the physical one.
- Without administrator rights, the owning user is unknown for processes that
  belong to other accounts.
- Hostnames are not shown yet; connections are listed by IP address.

## Roadmap

1. Background service (Rust, least privilege) that uses ETW to attribute
   traffic to programs and keeps a bounded local history.
2. Per-program traffic graphs, totals and "first time on the network" alerts.
3. Firewall built on the Windows Filtering Platform from user mode, with its
   own provider and sublayer and alerts when rules are tampered with.
4. Hostname labelling from DNS activity, and optional local blocklists.
5. Process tree view and a list of devices on the local network.

## Related projects

Portmaster, simplewall, Fort Firewall, TinyWall, Sniffnet and System Informer
cover parts of the same ground and are worth a look.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

Wiresight is an independent project. It is not affiliated with or
endorsed by GlassWire or its owners, and contains none of their code.
