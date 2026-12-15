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
- **No administrator rights needed** for the current build. It reads the
  process table, socket tables and file signatures as an ordinary user.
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
- **One outbound request, opt-in.** The VirusTotal lookup sends a SHA-256
  hash to `www.virustotal.com` over HTTPS, using the Windows TLS stack and
  certificate store, with redirects disabled and the reply size capped. It
  runs only when the user presses the button and has saved their own API key.
  Files are never uploaded.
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
- Release binaries are not code-signed yet, so Windows SmartScreen will warn
  about them, and the app flags itself as unsigned.
