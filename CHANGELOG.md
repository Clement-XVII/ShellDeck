# Changelog

All versions are **beta** releases.

## 0.6.0

### AI agent (MCP)
- New **AI agent** tab: an AI agent (Hermes, Claude Code, Codex…) can list hosts, run commands,
  read inventories and configuration backups and run signed templates, **without ever knowing
  the credentials**.
- `shelldeck-mcp` program shipped next to the application; configuration snippets ready to copy
  from the tab; guide: `packaging/AGENT.md`.
- Safeguards: production invisible, allowlisted scope, read-only by default, approval of each
  command bound to two-factor authentication, limited lease, "Cut" button, decoy hosts,
  backdoor detection, inventory integrity, audit.

### Two-factor authentication
- Settings > Two-factor authentication: TOTP app, recovery codes, FIDO2 key, Windows Hello.
- Optional: second factor to unlock the vault; immediate lock when the security key is removed.

### Security
- Automatic lock driven by the backend: it works even if the interface is frozen and cancels
  running actions. Option: close sessions on lock.
- "Production" status enforced by the backend (reinforced confirmation mandatory).
- Vault passwords masked in all outputs, the log and the audit log, including when encoded
  (base64, hexadecimal…).

### Fixes
- Playbooks: "on failure → continue" now correctly runs the next step.
- Interface: squashed icons, host form alignment, playbook bar, file explorer remote path.
- Application froze on the first click (internal deadlock when reading the AI agent status).

### Diagnostics
- Log file with crash capture (Rust panics, native Windows exceptions) and a watchdog that
  reports slow or stuck commands: `%LOCALAPPDATA%\local.shelldeck.app\logs\shelldeck.log`
  (portable: `data\logs\`; Linux: `~/.local/state/shelldeck/logs/`).

## 0.5.0

### Files: SMB, FTPS and NFS
- "SMB" button next to "SFTP" in the host form: the machine's shares (C$, D$…), useful when SFTP
  is not available. On Linux, SMB goes through GVfs (gio).
- Right-click a host > FTPS or NFS. Settings in the host form > "File access" (FTPS port,
  implicit TLS, NFS export, UID/GID).
- FTPS certificate trusted on first connection then verified ("Host keys" screen).

### Tabs and full screen
- Several home tabs: Ctrl+T or "+"; each one keeps its own page.
- F11: the whole application in full screen.

### Remote desktop
- Settings > Remote desktop: built-in client or system client (mstsc, FreeRDP or Remmina).
  The RDP buttons follow this choice; the right-click menu always offers both.
- Two-way text copy and paste.
- Files dropped onto the remote desktop, then pasted (Ctrl+V) in the remote file explorer.

### Playbooks
- For each step: what to do if it succeeds and if it fails (next, stop, go to step N).
- The path taken is shown in each host's output.

### Monitoring and launch
- Automatic reconnection after a dropout (VPN), detection of frozen links, clearer WinRM
  messages.
- Lighter process list on slow links.
- Launching an application in the graphical session of a Linux machine.

## 0.4.0

### Built-in remote desktop
- Right-click a host > "Remote desktop": the desktop is shown in a ShellDeck tab, without going
  through the Windows client (also works through a jump host).
- Network Level Authentication (NLA) with the host form's user (DOMAIN\user) and the vault
  password.
- Server certificate accepted on first connection then verified on the following ones ("Host
  keys" screen).
- The resolution follows the tab size. Toolbar: Ctrl+Alt+Del, type the clipboard text,
  full screen, disconnect.
- "Remote desktop (mstsc)" remains available on Windows.

### LAPS password
- Right-click a Windows host > "LAPS password": read from Active Directory with your Windows
  account (Windows LAPS and legacy LAPS). Hidden by default, one-click copy, window closed after
  60 s, access recorded in the audit log.

### Automatic updates (Windows, installed version)
- Settings > Updates: HTTPS address of the latest.json file, check at startup.
- The installer is signed: the signature is verified before installation.
- The portable version is not updated automatically.

### Vault
- Showing a vault password requires re-entering the master password (valid for 2 minutes).

### Interface
- Interface fully translated into English (Settings > Language).
- Built-in help: F1 or the "?" button at the top of the window, with one page per screen and a
  search.
- Host form: the Keep-alive field has a normal size again.

### Windows output
- Settings > Windows output encoding: OEM code page of your choice (437, 850, 852, 866, 932…)
  or automatic detection. CLI: --oem-codepage option.

## 0.3.1

### WinRM (new host protocol)
- Host form > Protocol "WinRM": PowerShell Remoting through the Windows WinRM client.
  Empty user = your current Windows account (Kerberos/NTLM), otherwise credentials from the
  vault. Negotiate (recommended), Kerberos, Basic (HTTPS) or CredSSP authentication; HTTPS
  (port 5986) as an option.
- Connect: remote PowerShell console (Enter-PSSession).
- Bulk actions: commands, scripts, simulation, playbooks, inventory collection, Windows Update,
  file upload, launch in the user session. SSH keys and CLI scripts stay on SSH.
- Monitoring and task manager over WinRM.
- Active Directory import: WinRM offered by default. Network scan: WinRM offered if 5985/5986
  is open.

### Monitoring (fixes)
- The password is prompted for if it is not in the vault, and an unknown host key can be
  accepted, as for a terminal (before: immediate failure).
- Faster first measurement (Windows): slow readings arrive with the second measurement.
- No more possible hang on the Windows Update history (COM API replaced by the list of hotfixes)
  or on disk health (maximum timeout).
- While waiting: "First measurement in progress…" instead of "Monitoring stopped."
- Errors returned by the machine are shown ("Machine messages"); if the script stops without a
  measurement, the reason is given.

### Cisco SG and network devices in bulk actions
- The keyboard-interactive method (used by Cisco SG) is accepted in bulk mode for Cisco,
  Stormshield or Network hosts and for CLI scripts. Before, these hosts failed with
  "authentication refused" while the individual connection worked.
  Account lockout protection remains active (authentications in series until the first
  success, stop after N failures).
- A "raw" command from the Command tab sent to a network device goes through the console
  (waiting for the prompt, console login, paging), like a CLI script.
- For other hosts, the failure message says when keyboard-interactive was not tried (the host's
  "Bulk actions: allow "keyboard-interactive"" option).

## 0.3.0

### Important fixes
- Account lockout: as long as no host has authenticated, the connections of a bulk action are
  made one at a time. A wrong AD password gives at most N attempts (N = "stop after N
  failures", 3 by default), instead of as many attempts as simultaneous connections.
- Simulation (-WhatIf): "raw command" steps of a playbook are no longer run in simulation, a
  raw command in simulation is refused, and the reinforced confirmation for production is still
  requested.
- False success: a command that ended without an exit code (network dropout…) is counted as a
  failure.
- Windows Update: an incomplete or failed installation is reported as a failure (with the
  updates involved); a scheduled task that does not start or stops without finishing is
  detected within 30 s, no more 4-hour wait.

### Active Directory
- Hosts → "Active Directory": reading of the domain's computers (from this computer over LDAP,
  with the current account or a vault credential, or over SSH on a domain controller), OU tree,
  filters (disabled, inactive accounts), import into folders by OU, then availability check.

### Live monitoring and task manager (right-click → "Monitoring and processes", or host form)
- CPU, memory, network (graphs), disks and their health, disk activity, temperature if
  available, boot time, logged-on user and last user, pending reboot, last update.
- Sortable and filterable processes ("Applications" view), killing a process.
- Stopped automatic services (Windows) / failed services (Linux) with one-click start.
- Launching an application in the user's session.
- Windows and Linux; a single SSH connection per view; actions recorded in the audit log.

### Detected applications (User session)
- Store apps with their real name, installed programs (machine and user registry), system
  tools (Notepad, mstsc, Services, Event Viewer…), in addition to shortcuts and winget.

### Hosts
- Hosts page as a real tree: nested subfolders, collapsing a folder hides its subfolders.
- Manual order: drag a host onto another to place it before, or onto a folder to put it at the
  end (Hosts page and sidebar).

## 0.2.1

### Status
- Toggle full screen (second click or Esc to exit); the "New check" window stays visible in full
  screen.

### Bulk actions
- Button bar on several lines; ⚙ wheel to hide tabs and create your own buttons (shortcuts to a
  template, direct launch possible).
- "Open a script…": run a script from this computer (.ps1, .bat, .cmd, .sh) on all machines.
  New "Batch script (cmd.exe)" interpreter.
- "User session" tab: launch an application in the logged-on user's session (ephemeral
  scheduled task). List of the machine's applications: Start menu (all users and user), Store,
  winget.
- Readable output: correct accented characters (UTF-8 reassembled across packets, OEM/CP850
  output of cmd.exe decoded), PowerShell 7 ANSI colors and progress bars cleaned up.

### Hosts
- Host form header: favorite star, power button (Wake-on-LAN), HTTPS, RDP, SFTP, Connect.
- Customizable web address and RDP target (DNS name, port: support.example.com,
  https://192.168.1.1:983).
- Role icons: server, backup, database, NAS, printer, camera, router, firewall, switch, Wi-Fi…
- Show / edit a vault password (host form and Vault page; display logged).
- Double-click to connect fixed; the house icon and "Hosts" go back to the list.
- Help texts moved into tooltips.

### Mosaic
- Compact headers (name + ⋮ menu) when space is short.
- "+ Screen" to add a machine to an open mosaic.
- Machines chosen through collapsible folders; local shells in a drop-down list.
- Beyond 16 machines: confirmation requested, then additional mosaics in other windows.

### Network
- "Ports to check" during the sweep (e.g. 22,3389,8000-8010): ports found shown in green, filter
  in the Ports column.

### Miscellaneous
- Configurable "paste a password" shortcut (Settings → Terminal).
- Host keys: delete several entries at once.

## 0.2.0

This version applies the two documents provided:
SHELLDECK-CORRECTIONS-SECURITE.md (S0 to S14) and SHELLDECK-IDEES-FONCTIONNALITES.md (F1 to F18).
The technical details, task by task, are in AVANCEMENT-0.2.0.md. The audits and residual risks
are in SECURITY.md.

### READ BEFORE UPDATING
- Data from 0.1.x (inventory, vault, host keys) is carried over as is: the vault format has not
  changed.
- Full backups are now FULLY encrypted (format v2). An old v1 backup can still be imported, but
  it is flagged as "unauthenticated" and sensitive changes (addresses, users, jump hosts)
  require confirmation.
- Legacy SSH algorithms (Cisco, Stormshield…) are no longer used automatically. For an old
  device: host form → Advanced settings → "Allow old algorithms". The error message says so, with
  the algorithms offered by the device.
- The data folder is restricted to your Windows account (NTFS permissions). This matters in
  portable mode, on a shared location.

### SECURITY (summary)
- SSH: "none" method handled (some Cisco SG). It is refused by default in bulk actions. Only the
  methods advertised by the server are tried, and bulk actions stop after N consecutive
  authentication failures.
- Encrypted and authenticated backups. Windows Update working files are verified (owner,
  permissions, SHA-256 hash) before being run.
- SFTP: dangerous file names (.., links, absolute paths) are refused on download.
- Action log: secrets masked, output limited to 8 KB, rotation over 5 files.
- Pasting a password into an unencrypted session (Telnet, raw TCP): confirmation mandatory.
- Port forwarding restricted to loopback by default. SOCKS5: timeout and number of connections
  capped.
- The interface no longer receives free-form file paths (tokens issued by the native file
  picker). Strict Content Security Policy (CSP).

### NEW FEATURES
1. Built-in local shell (PowerShell, cmd, WSL, Git Bash) in a tab and in a mosaic, and "Open
   with system OpenSSH" (FIDO keys, certificates, difficult devices).
2. Status page: ICMP / TCP / HTTP(S) / TLS certificate / DNS / SSH monitoring, Windows
   notifications, maintenance, 30-day history, CSV / HTML export.
3. Panes in the mosaic: continuous ping, tailing a remote log file, verification.
4. Network devices: CLI scripts (Cisco, Stormshield, generic, with enable and --More--),
   automatic "console" login (username and password at the prompt).
5. Device configuration backup, with versioned history and comparison between versions
   (secrets masked).
6. Wake-on-LAN: wake a machine or a group, then run an action once the machines are awake.
7. SSH keys: bulk deployment, audit and revocation (Windows and Linux).
8. Bulk actions in waves (percentages, stop if too many failures, pause, time window).
9. Fleet page: hardware and software inventory collection, and custom fields per host.
10. Network scan: comparison with the inventory (unknown machines, changed MAC address,
    missing machines, unexpected ports).
11. Tunnels: dedicated page, opening a web interface or a Remote Desktop session through an SSH
    jump host.
12. Import from ~/.ssh/config, known\_hosts, PuTTY, MobaXterm and mRemoteNG.
13. Bulk action templates: typed variables with preview, -WhatIf simulation, playbooks
    (sequence of steps with conditions), signed export with a vault key (signature verified on
    import).
14. Audit page:
    - tamper-evident audit log (SHA-256 hash chain, verification, signed export);
    - session recording, DISABLED by default (Settings), indicated by a "● REC" badge and
      replayable in the application.
15. Production hosts: reinforced confirmation (type the host name) before a dangerous command,
    and PROD badge on the tab.
16. shelldeck-cli.exe: bulk actions and configuration backups without the interface, for Task
    Scheduler. The vault can be unlocked at the prompt or through DPAPI (never in clear text).
    Instructions: CLI.md.
17. Terminal convenience:
    - keyword highlighting with regular expressions (ERROR, WARN…; editable rules);
    - line timestamps (button in the terminal bar);
    - search across all open sessions (Ctrl+Shift+K);
    - command snippets in Ctrl+K, global or tied to a machine type or a host;
    - tabs reopened at startup, without automatic reconnection (Enter to connect);
    - capture of a terminal's output to a file (useful on a serial console);
    - English interface (Settings → Language).

### KNOWN LIMITATIONS
- English: navigation, the main settings, the terminal, the palette and the audit page are
  translated. Detailed help texts and some screens remain in French for now.
- Signed automatic updates: not enabled. They require a signing key and an update server
  specific to your organization. The mechanism (Tauri updater) is ready to be plugged in when
  the time comes.
- The status dots in the host list and the Status page each perform their own checks.
- Validated on Linux test servers: key deployment, fleet collection, CLI, SFTP. Still to be
  validated on real Windows machines: Windows Update launcher, key deployment and collection on
  Windows, Windows SFTP drives.

FIX FOUND DURING TESTING
The data folder protection (new in this version) could make the files unreadable on the second
launch: the application would no longer start ("Access denied"). This was fixed before release,
with a regression test. The fixed version also automatically repairs a folder that was already
affected.

## 0.1.3

1. Cisco switches over SSH (fixed)
   Two causes found and reproduced on a "Cisco-like" test server:
   - Key exchange: Cisco devices only offer diffie-hellman-group14-sha1 / group1-sha1, refused
     by default. ShellDeck now AUTOMATICALLY retries with the legacy algorithms: no SSH options
     needed any more for most devices.
   - "keyboard-interactive" authentication (Cisco with AAA / TACACS / RADIUS) was not handled:
     it is now (the password answers the prompt).
   If negotiation still fails, the message lists the algorithms offered by the device.

2. Detach a terminal into its own window (Proxmox console style)
   - ⧉ icon on a terminal tab: the whole tab (with its mosaic) moves to a separate window.
   - ⧉ icon in a pane's bar: only that shell moves to a window.
   - F11 (or "Full screen"): full screen, shell only. F11 to go back.
   - "Reattach": the terminal returns to the main window.
   The session is never cut (recent history is redisplayed). Closing the window closes the
   session.

3. "On open" renamed "What to run on connection?" with an explanation for each choice:
   - the server's usual shell (recommended, 99% of cases);
   - a specific command instead of the shell (pwsh.exe, sudo -i, tmux attach, htop…);
   - a specialized SSH service (netconf…): technical use, ignore it if you are not sure.

4. Drag and drop in the sidebar (fixed: it did not work on Windows)
   - Drag a folder onto another (e.g. "Bat A" and "Bat B" into "Siège"), or into empty space to
     move it back to the root. Drag a machine from one folder to another. Esc cancels.
   - Drag and drop between the local / remote SFTP panes works again too.

5. SFTP: "Drives" list of the remote server (C:, D:… on Windows; /, home folder, /mnt and
   /media on Linux).

6. Host form
   - "Advanced settings" and "Port forwarding" are collapsed by default (a badge shows whether
     they are customized).
   - "Passwords to offer first": drop-down list with search (no more 20 checkboxes).

7. Vault: folders
   - "New folder" in the vault (e.g. one folder per server), "Folder" list on each entry to file
     it, rename / delete a folder (the entries are kept).
   - On a host, you can tick a whole folder (all its passwords are offered first in the
     terminal) and/or individual passwords.
   - The terminal's 🔑 menu groups the other passwords by folder.

8. Network monitor
   - Explanation of the OUI database: it gives the vendor from the MAC address ("Vendor"
     column). It is already included; the MAC is only visible on the same local network.
   - Continuous sweep: "Continuous, every N s" checkbox. Machines that appear ("new") or
     disappear ("missing", greyed out) are reported, with a timestamped change log.

## 0.1.2

1. Full backup / restore (Settings > Backup and restore)
   - A single .json file contains: hosts and folders with all their settings (SSH options,
     forwarding, associated passwords…), known host keys, saved mosaics, command templates,
     preferences, network monitor corrections.
   - "Include the vault" option: SSH keys and passwords, encrypted with a password specific to
     the backup. Without the vault, the file contains no secrets.
   - Restore: "Merge" (keeps existing data) or "Replace".
     On a new computer, the vault is recreated identically and the backup password becomes the
     master password. A wrong password changes nothing.
   - Empty inventory: a "Restore a full backup" button appears on the Hosts page.

2. Personal templates for bulk actions (Command tab)
   - "Save as template", then "Update", "Rename", "Delete".
   - The "Template" list shows "My templates" then the built-in templates.
   - Parameters: write {{ServiceName}} in the script, the value is asked at each launch.
   - JSON import / export to share your templates with a colleague.

3. Status dots on hosts (green = responds, red = unreachable, grey = not checked)
   - ICMP ping first; if ICMP is filtered, TCP connection on the host's port then
     22, 3389, 445, 135, 5985, 443, 80, 23. An accepted OR refused connection proves the machine
     is on. Hovering over the dot: method used and latency.
   - Automatic check every 60 s (configurable in Settings, 0 = disabled), "Check" button on the
     Hosts page, online / unreachable counters.
   - Serial hosts or hosts reached through a jump host: not checked (grey).

4. "All hosts" grouped by folder
   - One section per folder with a thin separator, collapsible in one click (chevron),
     "Collapse all / Expand all", per-folder counters, right-click = folder menu.
   - Collapsing is specific to this view: the sidebar tree does not change.
   - "Group by folder" checkbox to go back to the flat view.

## 0.1.1 — fixes after the first tests

1. Silent terminal on first connection: FIXED
   When the first attempt required a confirmation (host key fingerprint, password, locked
   vault), the reconnection reused an already closed channel: green dot but nothing displayed.
   Each attempt now uses a fresh channel.

2. Paste a vault password into the terminal (sudo, su root, enable…)
   - Key button in the terminal bar, or Ctrl+Shift+P.
   - Passwords associated with the host appear first (star).
     Association: host form > Authentication > "Passwords to offer first".
   - The password goes directly from the vault to the session (no clipboard) and only into the
     current pane, even in synchronized mode (security). No automatic Enter.

3. Synchronized mosaic: paste is now broadcast
   Ctrl+Shift+V, right-click and regular paste go to all synchronized panes.
   "Synchronized typing: ON / off" bar at the top of the mosaic; a pane's antenna icon excludes
   it or brings it back.

4. New "Mosaic" page in the left bar
   Tick machines (filter, folder, tag), layout preview, editable order, one-click opening, saved
   and reusable mosaics. Also: right-click a host > "Add to mosaic".

5. OpenSSH-style SSH options per host (old devices)
   Host form > Advanced > "SSH options", for example:
       -o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1
   "Preset: old device (Cisco, Stormshield…)" button, which adds:
       KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1
       HostKeyAlgorithms +ssh-rsa
       Ciphers +aes128-cbc,aes256-cbc,3des-cbc
       MACs +hmac-sha1
   Supported options: HostKeyAlgorithms, PubkeyAcceptedAlgorithms, KexAlgorithms, Ciphers, MACs
   (+ adds, - removes, ^ prepends), ServerAliveInterval. "Check" button to validate.
