# ShellDeck

Version française : [README.fr.md](README.fr.md)

**Multi-protocol administration console for Windows / Linux fleets and network devices.**
SSH, RDP, SFTP / SMB / FTPS / NFS, WinRM, Telnet, serial, bulk actions, monitoring and an
encrypted password vault, in a single desktop application for Windows and Linux.

**Rust** backend, **Tauri 2 + Svelte 5 + xterm.js** interface, RDP client based on **IronRDP**.

> [!WARNING]
> **Beta software: not recommended for production use.**
>
> ShellDeck is under active development. Features may change, be incomplete or contain errors,
> and the data format may change from one version to the next.
> The application acts on real machines (remote commands, reboots, updates, key deployment,
> file transfers): a mistake can have serious consequences.
>
> - Try it on a test or lab environment first.
> - Keep a backup of your data (Settings > Backup and restore).
> - Always review a script before running it on several machines; use simulation (`-WhatIf`)
>   and wave deployment.
>
> The software is provided "as is", **without any warranty**, to the extent permitted by the GPL
> (sections 15 and 16). You use it at your own risk.

---

## Contents

- [Features](#features)
- [Installation](#installation)
- [Getting started](#getting-started)
- [Building from source](#building-from-source)
- [Project structure](#project-structure)
- [Architecture](#architecture)
- [Data and security](#data-and-security)
- [Tests and quality](#tests-and-quality)
- [Command-line interface (CLI)](#command-line-interface-cli)
- [Contributing](#contributing)
- [License](#license)

---

## Features

### Connections

| Protocol | Details |
|---|---|
| **SSH** | Key or password, chained jump hosts, pinned host keys (blocking alert on change), keep-alive, local `-L` and SOCKS5 `-D` forwarding, legacy algorithms only when explicitly enabled. |
| **Remote desktop (RDP)** | Built-in client (IronRDP) in a tab: NLA, certificate trusted on first connection then verified, resolution follows the tab, Ctrl+Alt+Del, full screen, **two-way copy and paste** and **drag-and-drop files**. Works through a jump host. The system client (mstsc, FreeRDP, Remmina) remains available as an option. |
| **WinRM** | PowerShell execution, monitoring and actions on Windows machines without SSH. |
| **Telnet, raw TCP, serial** | Telnet negotiation (NAWS, TTYPE, ECHO), detected COM / `/dev/ttyUSB*` ports, CR / LF / CRLF line endings, local echo. |
| **Local shell** | PowerShell, cmd, WSL, Git Bash, bash… in a tab (ConPTY on Windows). |

### Terminal

- Tabs, split panes, tabs that can be detached into a separate window.
- Terminal **mosaic** with **synchronized typing** (broadcast to several machines).
- Search, themes, safe paste (confirmation for multi-line text), pasting a password from the
  vault.
- Optional session recording (asciicast v2, output only, never keystrokes).

### Files

- Dual-pane explorer (local computer / remote machine), recursive transfers with progress,
  drag and drop.
- **SFTP** (over SSH), **SMB** (Windows shares `C$`, `D$`…, `DOMAIN\user` account),
  **FTPS** (explicit or implicit TLS, pinned certificate) and **NFS v3** (no Windows component).

### Bulk administration

- Selection by hosts, folders (including subfolders) or tags.
- Parallel **commands**: PowerShell 7, Windows PowerShell 5.1, cmd, raw shell; variables
  prompted at launch; `-WhatIf` simulation; wave deployment (canary, then the rest); stop after
  N authentication failures.
- **Playbooks**: several steps over the same connection, with, for each step, what to do on
  **success** and on **failure** (next step, stop, or jump to another step).
- Personal script **templates**, shareable as a **signed** file (SSH signature).
- **Windows Update**, **Wake-on-LAN**, **multi-target transfer**, **SSH key deployment / audit /
  revocation**, **backup and comparison of network device configurations**, **launching an
  application in the user's session** (Windows and Linux).
- Run history, per-host results, export.

### Monitoring and network

- **Live monitoring** of a machine: processes, services, resources, actions (kill a process,
  start / stop a service), automatic reconnection after a dropout (VPN).
- **Status**: periodic checks (ICMP, TCP, HTTP/HTTPS, TLS certificate expiry, DNS, SSH banner),
  anti-flapping, maintenance windows, 24 h / 7 d / 30 d availability, notifications.
- **Network**: real-time ICMP / ARP / TCP sweep, reverse DNS, NetBIOS, MAC address and vendor
  (OUI), device type detection, port and banner scan, detection of unknown devices and MAC
  address changes.
- **Fleet**: inventory enriched by collection (system, hardware) from Windows and Linux
  machines.

### Inventory and integrations

- Folder tree, tags, favorites, search, command palette (Ctrl+K).
- Import from CSV (UTF-8 / Windows-1252), `~/.ssh/config`, `known_hosts`, and session files
  from other clients (PuTTY registry, `MobaXterm.ini`, mRemoteNG `confCons.xml`). Passwords
  from these sources are never imported.
- **Active Directory**: import of computers (ADSI, no RSAT) and reading of the **LAPS** password
  (Windows LAPS and legacy LAPS).

### Security

- Encrypted **vault** (Argon2id + XChaCha20-Poly1305), automatic lock of the vault and the
  interface, master password asked again before a secret is displayed.
- **Chained audit log** (tamper-evident against simple modification), exportable and signable.
- **Two-factor authentication**: TOTP app, recovery codes, FIDO2 key, Windows Hello.
  Optional: required to unlock the vault; immediate lock when the key is removed.
- **Production protection enforced by the backend**: no bulk action on a production host
  without reinforced confirmation.
- Vault passwords masked in all outputs.

### AI agent (MCP)

- **AI agent** tab: connects an AI agent (Hermes, Claude Code, Codex…) to inventory hosts
  through the `shelldeck-mcp` program, **without giving it the credentials**.
- Production always out of reach, allowlisted scope, read-only by default, approval of each
  command with two-factor authentication, cut-off button, full audit.
- Client configuration: [packaging/AGENT.md](packaging/AGENT.md). Limitations:
  [SECURITY.md](SECURITY.md#ai-agent-bridge-mcp).
- Fully encrypted backup / restore.
- See [SECURITY.md](SECURITY.md) for details of the protections.

### Convenience

- Interface in **French and English**.
- **Built-in help** (F1): one page per screen, with search.
- Several independent **home tabs** (Ctrl+T), **full screen** (F11).
- **Signed automatic updates** (HTTPS server of your choice, no third-party service).

---

## Installation

Packages are published in the repository's [Releases](../../releases).

### Windows 10 / 11 (x64 or ARM64)

1. Download `ShellDeck-<version>-win-<arch>.zip` and extract it.
2. Either:
   - **Installer**: run `ShellDeck_<version>_<arch>-setup.exe` (per-user installation, no
     administrator rights). Automatic updates work with this version.
   - **Portable**: run `ShellDeck-portable\ShellDeck.exe`. The `shelldeck.portable` file next
     to it keeps the data in that folder.
3. The **WebView2** rendering engine is required; it is present by default on Windows 10
   (up to date) and Windows 11.

> The executables are not signed with a code signing certificate: Windows SmartScreen may show
> a warning on first launch ("More info" > "Run anyway"). Check the hashes in
> `SHA256SUMS.txt`.

### Ubuntu 22.04 / 24.04 (x86_64)

```bash
# .deb package
sudo apt install ./ShellDeck_<version>_amd64.deb

# or portable AppImage
chmod +x ShellDeck_<version>_amd64.AppImage && ./ShellDeck_<version>_amd64.AppImage
# (22.04: sudo apt install libfuse2 — 24.04: sudo apt install libfuse2t64)
```

### Fedora 40+ (x86_64)

```bash
# .rpm package
sudo dnf install ./ShellDeck-<version>-1.x86_64.rpm

# or the same portable AppImage as above (needs fuse-libs)
```

Useful extras on Linux:

- serial ports: `sudo usermod -aG dialout $USER`, then log out and back in;
- SMB shares: GVfs (`gvfs-backends`, included in Ubuntu Desktop);
- system RDP client (optional): `freerdp3-x11` or `remmina`.

---

## Getting started

1. **Create the vault** (Vault screen): a master password protects all secrets. It cannot be
   recovered if lost.
2. **Add hosts**: "+" button in the sidebar, CSV import, import from other tools or from
   Active Directory, or from a network sweep (Network screen).
3. **Connect**: double-click a host (terminal), or right-click for remote desktop, files,
   monitoring, etc.
4. **Act in bulk**: select hosts, then open the "Bulk actions" screen.

Press **F1** on any screen to open its help.

---

## Building from source

### Prerequisites

| Tool | Version |
|---|---|
| [Rust](https://rustup.rs) | recent stable (2021 edition) |
| [Node.js](https://nodejs.org) | 20 or later |
| Windows | Visual Studio Build Tools (C++), WebView2; for ARM64: `aarch64-pc-windows-msvc` target and LLVM |
| Ubuntu | `build-essential pkg-config libssl-dev libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libudev-dev` |

### Development

```bash
npm ci

# The RDP client is a separate program shipped next to the application ("sidecar"):
# it must be built once before launching the application.
cargo build --release --manifest-path rdp-helper/Cargo.toml
# then copy it under the name Tauri expects:
#   src-tauri/binaries/shelldeck-rdp-<triple>[.exe]
#   (triple: output of "rustc -vV", "host:" line, e.g. x86_64-pc-windows-msvc)

npm run tauri dev          # full application, hot reload of the interface
npm run dev:mock           # interface only, in a browser (http://localhost:1421),
                           # with mock data, no Rust backend
```

### Distribution packages

```powershell
# Windows: installer, portable version, CLI, hashes and update manifest
.\scripts\pack-release.ps1 -Arch x64      # or -Arch arm64
```

```bash
# Linux (built on Ubuntu): .deb + .rpm (Fedora) + AppImage + CLI + MCP relay
bash packaging/build-ubuntu.sh
```

Automatic updates are signed with a **minisign** key (Tauri format). Generate your own with
`npx tauri signer generate`, put the private key in `~/.shelldeck-signing/updater.key` (never
publish it) and replace `plugins.updater.pubkey` in `src-tauri/tauri.conf.json` with your public
key. Without a key, packages are built without an update signature.

---

## Project structure

```
.
├── Cargo.toml                 Rust workspace (core, application, CLI)
├── package.json               Interface (Svelte, Vite, Tauri CLI, Playwright)
├── crates/
│   ├── shelldeck-core/        Portable business core: no dependency on the interface
│   │   ├── data/oui.tsv       Network card vendor database (IEEE OUI)
│   │   └── src/
│   │       ├── model.rs, inventory.rs     Hosts, folders, options; JSON persistence
│   │       ├── vault.rs, unlock.rs        Encrypted vault; DPAPI unlock for the CLI
│   │       ├── known_hosts.rs             Pinned host keys and certificates
│   │       ├── ssh/                       SSH client (russh): jump hosts, auth, shell, exec,
│   │       │                              forwarding, machine type detection
│   │       ├── winrm.rs, remote.rs        WinRM; transport-independent execution
│   │       ├── sftp.rs, remotefs/         Files: SFTP, SMB, FTPS, NFS (common trait)
│   │       ├── session.rs, rawterm.rs     Interactive sessions; Telnet, raw TCP, serial
│   │       ├── localshell.rs              Local shells (ConPTY / PTY)
│   │       ├── mass.rs, history.rs        Bulk actions, playbooks, history
│   │       ├── templates.rs               Signed script templates
│   │       ├── wu.rs, wol.rs              Windows Update; Wake-on-LAN
│   │       ├── keydeploy.rs, configs.rs   SSH keys; network configuration backup
│   │       ├── livestats.rs               Live monitoring, launch in user session
│   │       ├── monitor.rs                 Periodic checks (Status page)
│   │       ├── netscan/, drift.rs         Network sweep; unknown devices and drift
│   │       ├── facts.rs                   Enriched inventory (Fleet page)
│   │       ├── ad.rs, laps.rs             Active Directory; LAPS passwords
│   │       ├── importers.rs, csv_import.rs  Import from other tools and CSV
│   │       ├── audit.rs, recording.rs     Chained audit log; session recording
│   │       └── backup.rs                  Encrypted backup / restore
│   ├── shelldeck-cli/         Command line (scheduled actions, no interface)
│   └── shelldeck-mcp/         MCP server (stdio) connecting an AI agent to ShellDeck
├── src-tauri/                 Tauri application: IPC commands on top of the core
│   ├── src/lib.rs             Application state and main commands
│   ├── src/rdp.rs             Control of the RDP client (separate process)
│   ├── src/live.rs            Live monitoring
│   ├── src/tunnels.rs         Forwarding, external clients (mstsc, FreeRDP…)
│   ├── src/grants.rs          Access tokens for files chosen by the user
│   ├── src/updater.rs         Signed updates
│   └── tauri.conf.json        Configuration (window, CSP, packages, updates)
├── rdp-helper/                RDP client (IronRDP), separate program; end-to-end tests
│   └── testserver/            Test RDP server for these tests
├── src/                       Svelte 5 interface
│   ├── App.svelte             Main window (tabs, sidebar, pages)
│   ├── lib/                   Pages and components (terminal, host editor, bulk
│   │                          actions, file explorer, RDP, monitoring…)
│   ├── lib/i18n/              English translations (French is the source language)
│   ├── lib/help/              Built-in help (F1), in French and English
│   └── dev/mock.ts            Mock backend for `npm run dev:mock` and UI tests
├── tests/ui/                  UI tests (Playwright)
├── scripts/                   Checks (no raw HTML, translations) and Windows packaging
└── packaging/                 Ubuntu packaging, notices shipped with packages, CLI.md
```

---

## Architecture

```
┌──────────────────────────── Interface (Svelte 5, webview) ────────────────────────┐
│ pages, xterm.js terminal, file explorer, RDP (canvas)                             │
└──────────────┬────────────────────────────────────────────────────────────────────┘
               │ Tauri IPC (typed commands, event channels)
┌──────────────▼──────────────── src-tauri ──────────────┐   ┌──── rdp-helper ─────┐
│ application state, file access rights,                 │◄──►│ IronRDP, clipboard,│
│ unlocked vault, sessions, monitoring, updates           │   │ files              │
└──────────────┬─────────────────────────────────────────┘   └─────────────────────┘
               │ direct Rust calls                            (stdin / stdout JSON)
┌──────────────▼──────────── shelldeck-core ─────────────┐   ┌──── shelldeck-cli ──┐
│ model, vault, SSH, WinRM, files, bulk, network…        │◄──│ same data,          │
│ (portable, testable without the interface)              │   │ no interface        │
└────────────────────────────────────────────────────────┘   └─────────────────────┘
```

Principles:

- **The core does not depend on the interface**: all the logic lives in `shelldeck-core`,
  tested on its own and reused by the CLI.
- **The interface has no extended privileges**: it never passes a file path or an arbitrary
  system command; dialogs are opened on the Rust side and return a token limited to the chosen
  file. No raw HTML rendering (`{@html}`, `innerHTML`), checked on every `npm run check`.
- **The RDP client is isolated** in a separate process, with its own dependencies.
- **Remote output is untrusted data**: truncated, decoded carefully, never interpreted as HTML.

---

## Data and security

| System | Data folder |
|---|---|
| Windows | `%APPDATA%\local.shelldeck.app\` |
| Linux | `~/.local/share/local.shelldeck.app/` |
| Portable version | executable's folder |

It contains the inventory (`inventory.json`), the encrypted vault (`vault.json`), host keys
(`known_hosts.json`), history and the audit log. The folder is restricted to the user (Windows
ACL without inheritance, 0700 / 0600 permissions on Linux).

The protections in detail, pre-release checks and known residual risks are described in
[SECURITY.md](SECURITY.md). **To report a vulnerability, do not open a public issue**: follow the
procedure in that file.

---

## Tests and quality

```bash
cargo test --workspace                                   # core, application and CLI tests
cargo clippy --workspace --all-targets -- -D warnings    # static analysis
cargo test --manifest-path rdp-helper/Cargo.toml         # RDP client (including end-to-end tests)
npm run check                                            # Svelte/TypeScript types + no raw HTML
npm run check:i18n                                       # no string without an English translation
npm run test:ui                                          # UI tests (Playwright, Edge)
npm run audit:all                                        # known vulnerabilities (npm audit + cargo audit)
```

UI tests use the mock backend (`npm run dev:mock`): they do not contact any real machine.

---

## Command-line interface (CLI)

`shelldeck-cli` runs bulk actions, configuration backups or inventory collection **without
opening the application**, for example from Task Scheduler or cron. It uses the same data as the
application.

```bash
shelldeck-cli hosts --select "folder:Serveurs"
shelldeck-cli run --select "folder:Bat A,tag:compta" --script-file nettoyage.ps1
shelldeck-cli config-backup --select "folder:Switchs"
```

Full documentation: [packaging/CLI.md](packaging/CLI.md).

---

## Contributing

Bug reports and suggestions are welcome via *issues* and *pull requests*.

- Describe the version, the system and the steps to reproduce; remove any sensitive data
  (addresses, machine names, accounts) from attached logs.
- The application log (crashes, stuck commands) is `shelldeck.log` in
  `%LOCALAPPDATA%\local.shelldeck.app\logs\` (portable: `data\logs\` next to the executable;
  Linux: `~/.local/state/shelldeck/logs/`).
- Before a *pull request*: `cargo clippy`, `cargo test`, `npm run check`, `npm run check:i18n`
  and `npm run test:ui` must pass.
- French is the source language of the interface; every new string must have its English
  translation in `src/lib/i18n/`.
- By contributing, you agree that your contribution is published under the same license as the
  project.

---

## License

Copyright © 2026 the ShellDeck contributors.

ShellDeck is free software: you can redistribute it and/or modify it under the terms of the
**GNU General Public License version 3**, or (at your option) any later version, as published by
the Free Software Foundation. See the [LICENSE](LICENSE) file.

In short (the license text prevails):

- ✅ you may use, study, modify and redistribute ShellDeck, including for commercial purposes;
- 🔁 if you distribute ShellDeck, a modified version or software that includes it, you must do
  so **under the same GPL-3.0 license**, **providing the complete corresponding source code** and
  keeping the copyright and license notices;
- ⚠️ the software is provided **without any warranty**.

The third-party libraries used (Tauri, Svelte, xterm.js, IronRDP, russh…) remain under their own
licenses (MIT, Apache-2.0…), which are compatible with GPL-3.0.
