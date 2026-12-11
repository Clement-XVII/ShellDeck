import type { HelpBook } from "./types";

export const en: HelpBook = {
  hosts: {
    title: "Hosts",
    intro: "Your inventory of machines and devices, organized in folders. This is the starting point to connect, import machines or prepare a bulk action.",
    sections: [
      {
        title: "Getting started",
        items: [
          "Click \"New host\" or the + in the sidebar to create a host; \"Folder\" creates a folder inside the folder being shown.",
          "Double-click a host to open a terminal. A single click opens its settings. Ctrl+K: quick connect by name, IP or #tag (Shift+Enter opens SFTP).",
          "Import: \"Import CSV\" (Machines;Names lists...), \"Active Directory\" (discover the computers of an OU), or the sidebar import button for PuTTY, MobaXterm, mRemoteNG and ~/.ssh/config.",
          "Duplicates (same address, port and user) are skipped on import, and passwords are never imported.",
        ],
      },
      {
        title: "Common actions (right-click a host)",
        items: [
          "Open a terminal, SFTP (SSH), Monitoring and processes (SSH or WinRM), or system OpenSSH in an external console.",
          "Remote desktop: built-in client, or mstsc (Windows). \"Open web interface (HTTPS)\" opens the browser on the host.",
          "LAPS password: reads the local administrator password of a Windows machine (the read is logged; the window closes automatically after 60 s).",
          "Wake-on-LAN: available when the MAC address is set in the host settings; the machine may take a minute or two to start.",
          "Add to the mosaic or to the selection, see this host's action history, duplicate, favorite, delete.",
        ],
      },
      {
        title: "Organizing",
        items: [
          "Drag a host to move it into a folder or place it before another host; drag a folder to nest it in another.",
          "Right-click a folder: new host, subfolder, select for a bulk action, mosaic, rename, delete. Deleting a folder deletes no host.",
          "\"Group by folder\" shows collapsible folders; searching expands them all. The sidebar filters by name, IP or #tag.",
          "Green or red dots show whether the host responds. \"Check\" runs the test again (ping, then TCP if ping is filtered).",
        ],
      },
      {
        title: "Selecting for bulk actions",
        items: [
          "The \"Selection\" button lets you tick several hosts; \"Everything shown\" ticks the filtered list.",
          "\"Mosaic + broadcast\" opens the ticked hosts side by side with synchronized typing; \"Bulk actions\" opens that page with these targets.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "No hosts after a reinstall: restore a full backup from Settings.",
          "Greyed-out menu entries: the action depends on the protocol (SFTP, OpenSSH and mstsc do not work with every protocol), on the MAC address or on the Windows type.",
        ],
      },
    ],
  },

  hostEditor: {
    title: "Host settings",
    intro: "Settings for one machine: address, protocol, vault credentials, jump host and advanced options. Save, or \"Save and connect\" to open a terminal right away.",
    sections: [
      {
        title: "General",
        items: [
          "Name, address (IP or DNS name), protocol (SSH, Telnet, WinRM, raw TCP, Serial) and port. Empty port = the protocol's default port.",
          "Machine type (Windows, Linux, Cisco...), icon, folder, comma-separated tags, notes, documentation link and custom fields.",
          "\"Production host\" adds a stronger confirmation before dangerous commands (shutdown, Restart-Computer, rm -rf, reload...).",
          "Fill in the web address and RDP target if the web interface or Remote Desktop is not on the host's address. The MAC address is used for Wake-on-LAN: \"Detect\" reads it from the ARP table (machine powered on, same local network).",
          "The buttons at the top (Wake-on-LAN, HTTPS, RDP, Monitoring, SFTP, Connect) appear for a host that is already saved; the star marks it as a favorite.",
        ],
      },
      {
        title: "SSH: credentials and session",
        items: [
          "Keys and passwords come from the vault (unlock it to pick them). The key is tried first, the password is the fallback; with no linked password, it is asked at connection time.",
          "\"Passwords to paste in the terminal\": list offered first by the terminal's key button (Ctrl+Shift+P by default); ticking a vault folder offers all of its passwords.",
          "\"What to run on connection?\": the server's usual shell (recommended), a specific command instead of the shell (e.g. pwsh.exe -NoLogo, \"pwsh\" button), or an SSH subsystem (advanced).",
          "Port forwarding: -L tunnels and -D SOCKS5 proxy active during the terminal session. Listening stays on the loopback address unless you explicitly tick the box.",
        ],
      },
      {
        title: "SSH: advanced settings",
        items: [
          "Jump host: connect through another SSH host of the inventory. Keep-alive in seconds (0 = off) and the TERM variable.",
          "SSH options in OpenSSH format (HostKeyAlgorithms, KexAlgorithms, Ciphers, MACs...): \"Check\" validates them. The \"old\" (Cisco, Stormshield...) and \"very old\" (DH group1, 3DES, breakable) presets only apply to this host.",
          "Automatic fallback to legacy algorithms if negotiation fails: flagged on the session with a warning badge.",
          "Bulk actions: \"keyboard-interactive\" is refused by default (account lockout risk); tick the option if the device only accepts that method (Cisco SG). A separate box allows servers that require no SSH authentication.",
          "Automatic console login (Cisco SG...): answers the console's Username/Password prompts with the user and the fallback password, never over Telnet. The \"enable\" password is used by CLI scripts and configuration backups.",
        ],
      },
      {
        title: "WinRM",
        items: [
          "PowerShell Remoting through the Windows WinRM client. Empty user = your current Windows account (Kerberos or NTLM), otherwise user + vault password.",
          "Authentication: Negotiate (recommended), Kerberos, Basic (HTTPS required) or CredSSP (double hop, must be enabled on both machines).",
          "HTTPS uses port 5986 (5985 over HTTP). \"Ignore certificate\" keeps encryption but does not verify the machine's identity.",
          "Configuration: name of the PowerShell endpoint (e.g. PowerShell.7); empty = Windows PowerShell 5.1.",
        ],
      },
      {
        title: "Telnet, raw TCP, Serial",
        items: [
          "Telnet encrypts nothing: credentials and commands travel in clear text. Raw TCP sends bytes as they are and requires a port.",
          "Serial: choose the COM port (\"Detect\" reloads the list), speed, data bits, parity, stop bits and flow control.",
          "Terminal: the Enter key sends CR, LF or CR+LF depending on the device; local echo helps if the device does not echo characters back.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "WinRM fails on a machine: enable it with \"Enable-PSRemoting -Force\" in an administrator PowerShell on the remote machine.",
          "\"Authentication refused\" on a network device: try automatic console login or \"keyboard-interactive in bulk\".",
          "Cannot negotiate with an old device: apply the \"old\" preset, then \"very old\" as a last resort.",
        ],
      },
    ],
  },

  mosaic: {
    title: "Mosaic",
    intro: "Opens several machines side by side in one window, with optional synchronized typing.",
    sections: [
      {
        title: "Getting started",
        items: [
          "Tick machines in the tree on the left (filter by name, IP, tag or folder; \"Tick all\"; #tag buttons) then \"Open the mosaic\".",
          "Maximum 16 panes per window: beyond that, ShellDeck opens one mosaic per group of 16.",
          "The list on the right gives the order and a layout preview; up arrow moves a machine up, the cross removes it.",
          "You can also add a local shell, a continuous ping, a status card or a file tail from \"Add a panel\".",
        ],
      },
      {
        title: "Synchronized typing",
        items: [
          "Tick \"Synchronized typing on open\": what you type or paste goes to every terminal. Pasting into several terminals asks for confirmation.",
          "In the open mosaic, click a pane's broadcast icon to exclude or re-include it; \"Re-include all\" puts everyone back.",
          "The \"Screen\" button in the toolbar adds a machine to a mosaic that is already open.",
        ],
      },
      {
        title: "Saved mosaics",
        items: [
          "\"Save...\" stores the selection under a name; it appears at the top of the page with \"Open\", \"Load into selection\" and delete.",
          "Mosaics can also be opened from the Hosts page (folder menu or selection button).",
        ],
      },
    ],
  },

  mass: {
    title: "Bulk actions",
    intro: "Runs an action on several hosts at once (SSH or WinRM): commands, scripts, playbooks, transfers, Windows Update, network scripts. Results are shown host by host.",
    sections: [
      {
        title: "Choosing targets",
        items: [
          "The left panel lists the targets: add a host (name, IP, tag), a whole folder or a #tag, or arrive with the selection made in Hosts.",
          "Hosts that are neither SSH nor WinRM are ignored (flagged in orange).",
          "\"Simultaneous connections\" sets the parallelism. \"Stop after N consecutive authentication failures\" avoids locking accounts across the fleet when a password is wrong.",
          "\"Accept unknown host keys\" allows the first connection without confirmation; a changed key always stays blocking.",
        ],
      },
      {
        title: "Deploying in waves",
        items: [
          "Tick \"Deploy in waves\": the action starts on a small group (canary, e.g. 5%), then 25%, then 100% of targets.",
          "Automatic stop if the failure rate exceeds the threshold; pause between waves, time window (HH:MM-HH:MM) and automatic chaining are adjustable.",
          "Without automatic chaining, the \"Next wave\" button starts the next one after you have checked the results.",
        ],
      },
      {
        title: "Command tab",
        items: [
          "Pick the interpreter (PowerShell 7, Windows PowerShell 5.1, cmd.exe batch, raw command) and write or load a script (.ps1, .bat, .cmd, .sh).",
          "{{Name}} in a script: the value is asked at launch. \"Simulation (-WhatIf)\" only affects PowerShell cmdlets that support -WhatIf; an executable launched by the script really runs.",
          "My templates: save, update, rename or delete a template; import or export them as JSON (optional signature with a vault key, verified on import).",
          "The gear in the tab bar hides tabs and creates personal buttons that load (or run) a template.",
          "A confirmation is asked before running; on a production host, a dangerous command requires a stronger confirmation.",
        ],
      },
      {
        title: "Other tabs",
        items: [
          "Playbook: a sequence of steps on the same connection, with \"only if the previous step succeeded\", stop on failure and a timeout per step. Playbooks can be saved.",
          "User session (Windows): launches an application, program, command or file/URL in the logged-on user's session, through a temporary scheduled task. Administrator account required.",
          "Transfer: sends a file or folder to a remote folder on each host. Windows Update: search only, or install with optional automatic reboot (2-minute notice).",
          "Wake: Wake-on-LAN to each host's MAC address, waits for the reply, then an optional action (command, update search or install).",
          "Network CLI: sends lines as in a terminal, waiting for the prompt between lines (useful for Cisco SG). Configurations: \"show running-config\" backup, versions, comparison and export.",
          "SSH keys (SSH only): deploy, audit or revoke a vault key in the authorized_keys files. Nothing is disabled automatically.",
          "History: every action already run, filterable by host; click a row to see the output.",
        ],
      },
      {
        title: "Results",
        items: [
          "Each row goes through queued, running, OK, failed or cancelled; click it to read and copy the output. \"Cancel\" stops the running job.",
          "\"Select failures\" keeps only the failed hosts so you can run again. \"CSV\" exports the per-host results.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "Vault locked: ShellDeck offers to unlock it before running the action.",
          "\"Authentication refused\" on a Cisco, Stormshield or network device: check the host's machine type and the \"keyboard-interactive in bulk\" option.",
          "Unknown host key: tick \"Accept unknown host keys\", or connect once in a terminal first to validate the fingerprint.",
        ],
      },
    ],
  },

  network: {
    title: "Network",
    intro: "Sweeps an address range to discover the machines that respond: names, MAC address, vendor, services and an estimate of the type. Use only on networks you are responsible for.",
    sections: [
      {
        title: "Getting started",
        items: [
          "Enter a CIDR range (e.g. 192.168.1.0/24) or pick one of your local networks, then \"Sweep\". /20 maximum; a confirmation is asked the first time a range is scanned, stronger outside private networks.",
          "\"Ports to check\" (e.g. 22,3389,8000-8010) are tested on every machine during the sweep.",
          "Continuous mode: repeats the sweep at an adjustable interval and reports new or vanished machines under \"Detected changes\".",
          "\"Options\": ICMP timeout, parallelism, TCP probe when ping is filtered, service detection and DNS/NetBIOS resolution.",
        ],
      },
      {
        title: "Reading the results",
        items: [
          "The table gives IP, name, MAC, vendor, TTL, latency, open ports and estimated type; hover the type to see the reasons for the estimate.",
          "The MAC and vendor are only visible on the same local network as this computer. A ×N next to a MAC flags an ARP proxy, a router or a multi-address machine.",
          "Correct a type with the pencil: the correction is remembered by MAC address and by vendor, and reused in later sweeps.",
          "\"Export CSV/JSON\" saves the result.",
        ],
      },
      {
        title: "Inventory and ports",
        items: [
          "The + on a row adds the machine to the inventory. \"Compare\" flags unknown devices, MAC changes (replaced hardware, address conflict or ARP spoofing) and inventory hosts missing from the sweep.",
          "TCP port scan: pick a preset or a list, with optional banners. The scan is of the \"connect\" type and needs no special rights.",
          "\"Save these ports as the reference\" remembers a host's expected ports; later scans flag newly open ports and expected ports that are closed.",
          "Vendor database (OUI): already included; import a recent IEEE file or Wireshark's manuf file only if recent vendors are missing.",
        ],
      },
    ],
  },

  tunnels: {
    title: "Tunnels",
    intro: "Local SSH tunnels (-L) independent of terminals, to reach a device's web interface, a database or a Remote Desktop behind a jump server.",
    sections: [
      {
        title: "Getting started",
        items: [
          "Give a name, choose the SSH jump server, the destination as seen from the server and its port; the local port can stay empty (chosen automatically).",
          "\"Start\" opens the tunnel; \"Save\" keeps it in the saved tunnels list so you can start it again in one click.",
        ],
      },
      {
        title: "Using a tunnel",
        items: [
          "An active tunnel listens on 127.0.0.1:local port: \"Copy address\" puts it on the clipboard, then paste it in the browser or client.",
          "Listening is limited to this computer. \"Stop\" closes the tunnel.",
          "For a tunnel tied to a terminal session, use the port forwarding of the host settings instead.",
        ],
      },
    ],
  },

  status: {
    title: "Status",
    intro: "Continuous monitoring of your services while ShellDeck is open: what responds, since when, availability and alerts. A Windows notification reports an outage or a recovery.",
    sections: [
      {
        title: "Getting started",
        items: [
          "\"New check\": choose the type (ping, TCP port, HTTP/HTTPS, TLS certificate expiry, DNS resolution, SSH banner), the target or an inventory host.",
          "\"Test\" tries the check before saving it. The banner at the top sums up how many services are down or warning.",
        ],
      },
      {
        title: "Tuning a check",
        items: [
          "Interval, maximum timeout, failures before \"down\" and successes before recovery prevent false alarms.",
          "HTTP: expected status code, optional expected text, and an option to accept a self-signed certificate. TLS certificate: alert N days before expiry.",
          "Maintenance window (HH:MM-HH:MM): no alert during that slot. The group is used to cluster tiles.",
        ],
      },
      {
        title: "Reading and acting",
        items: [
          "Down tiles come first. Each tile shows the last message, the latency curve and availability over 24 h, 7 d and 30 d.",
          "\"Acknowledge\" signals that the outage is being handled. The tile buttons check now, edit or delete (with its history).",
          "\"Full screen\" shows a wall display (Esc to leave). \"CSV\" and \"HTML page\" export the state.",
          "In Mosaic, a status tile can be added as a panel.",
        ],
      },
    ],
  },

  fleet: {
    title: "Fleet",
    intro: "Hardware and system inventory collected from your machines: system, model, processor and memory, disks, uptime, BitLocker and antivirus.",
    sections: [
      {
        title: "Getting started",
        items: [
          "\"Collect the whole fleet\" (or \"the selection\") runs a collection on SSH or WinRM hosts; \"Collect the N missing\" only handles those never collected.",
          "The collection is a bulk action: progress is shown on the Bulk actions page, then the table updates.",
        ],
      },
      {
        title: "Reading the table",
        items: [
          "Click a column title to sort (host, system, free space, uptime, collection date). The filter searches name, system, model, serial number and user.",
          "Click a row for details: processor, last hotfix, OpenSSH version, all disks, custom fields and the documentation link from the host settings.",
          "A nearly full disk or a machine up for more than 30 days is highlighted.",
          "\"CSV\" exports the inventory.",
        ],
      },
      {
        title: "Good to know",
        items: [
          "On Windows the collection uses PowerShell; on Linux, basic commands: some columns may stay empty.",
        ],
      },
    ],
  },

  audit: {
    title: "Audit",
    intro: "Chained audit log of sensitive operations, and replay of recorded terminal sessions.",
    sections: [
      {
        title: "Audit log",
        items: [
          "Logged: session openings, bulk actions, backups and restores, deletion of hosts and vault entries. Recognized secrets are masked.",
          "Each entry contains the SHA-256 hash of the previous one: any modified, deleted or inserted line breaks the chain, and the indicator at the top switches to \"Chain broken\".",
          "Filter by text, then \"Export...\" as JSON; pick a vault key to sign the export (SSHSIG).",
        ],
      },
      {
        title: "Recorded sessions",
        items: [
          "Recording is turned on in Settings. Only terminal output is recorded, never keystrokes; a secret displayed on screen is recorded too.",
          "\"Replay\" plays the session back with pause, resume, replay and speed from ×0.5 to ×16; silences longer than 2 seconds are shortened.",
          "The trash can permanently deletes a recording. The \"● REC\" badge flags a recorded session.",
        ],
      },
      {
        title: "Difference with the history",
        items: [
          "The bulk action history (History tab) is a simple tracking log, not protected against modification; only this audit log is chained.",
        ],
      },
    ],
  },

  vault: {
    title: "Vault",
    intro: "Encrypted storage for your SSH private keys and passwords. Hosts refer to it: no secret is ever written in clear text on disk.",
    sections: [
      {
        title: "Getting started",
        items: [
          "First launch: \"Create the vault\" with a master password of at least 10 characters. It is stored nowhere: if lost, the content is unrecoverable.",
          "Add entries: import a key file, paste a key, generate an ed25519 key (then copy the public key to the machines) or add a password.",
          "Vault folders organize entries; \"Hosts\" shows how many hosts use each one. In a host's settings, a whole folder can be offered for password pasting.",
        ],
      },
      {
        title: "Passwords",
        items: [
          "The eye shows a password (the display is logged and hides again after 20 seconds). You must re-enter the master password, which then stays valid for 2 minutes.",
          "The pencil edits the user or the password; leaving the field empty keeps the old password.",
        ],
      },
      {
        title: "Security and backup",
        items: [
          "Automatic lock after inactivity (duration set in Settings); \"Lock\" does it right away. The \"Also lock the interface\" option adds a lock screen.",
          "\"Master password...\" changes it. \"Export\" creates an encrypted backup with a dedicated password; \"Restore\" adds its entries without touching existing ones.",
          "Deleting an entry is irreversible: hosts that reference it will no longer be able to use it.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "Vault locked: an unlock window opens when a host needs a credential; otherwise open this page.",
          "Forgotten master password: the vault is unrecoverable; restore an export backup if you have one.",
        ],
      },
    ],
  },

  knownHosts: {
    title: "Host keys",
    intro: "Fingerprints of servers already seen: SSH host keys and RDP certificates. A fingerprint different from the recorded one blocks the connection, which protects against interception.",
    sections: [
      {
        title: "How it works",
        items: [
          "On first connection, ShellDeck shows the fingerprint and asks you to trust it; it is then verified on every connection.",
          "SSH entries look like host:port. Certificates of the built-in Remote Desktop are stored as \"rdp://host:port\".",
          "If the key changes, the connection is blocked: replace it only by typing REPLACE (REMPLACER in the French interface), after checking the new fingerprint with the server.",
        ],
      },
      {
        title: "Managing the list",
        items: [
          "Filter by host name, tick rows (or the header box for the whole filtered list) then \"Forget\": the fingerprint will have to be accepted again.",
          "Forget an entry after a legitimate server reinstall, or to force a new verification.",
        ],
      },
    ],
  },

  settings: {
    title: "Settings",
    intro: "Appearance, terminal, security, log, updates, and backup and restore of the whole configuration.",
    sections: [
      {
        title: "Appearance and terminal",
        items: [
          "Dark or light theme, language (French or English) and terminal font size.",
          "Automatically copy the selection (right-click = paste); reopen tabs at startup, without reconnecting (Enter to connect).",
          "\"Paste a vault password\" shortcut: click the button then press the combination (with Ctrl, Alt or an F key); Esc cancels, the arrow restores Ctrl+Shift+P.",
          "Line highlighting: case-insensitive regular expressions with a color; an invalid expression is flagged.",
          "Command snippets: offered by Ctrl+K in a terminal, per machine type or per host. No passwords here: use the vault.",
        ],
      },
      {
        title: "Security and logs",
        items: [
          "Automatic vault lock after N minutes of inactivity (0 = never); the interface lock option asks for the master password.",
          "Action log: command output (8 KB maximum per host) and masking of recognized secrets. It is a tracking log, stored in clear text in the data folder.",
          "Session recording: writes everything displayed in new terminals to asciicast files, displayed secrets included; replay in Audit.",
        ],
      },
      {
        title: "Execution",
        items: [
          "Bulk actions: maximum number of simultaneous connections.",
          "Host status: how often the dots are checked (0 = off) and the timeout per probe.",
          "Windows output encoding: OEM code page (automatic by default) to correctly display the output of cmd.exe and console tools that are not in UTF-8.",
        ],
      },
      {
        title: "Updates",
        items: [
          "Enter the HTTPS address of the update server's latest.json file, then \"Check\"; \"Check at startup\" does it automatically.",
          "The installer is signed: the signature is verified before installing. ShellDeck closes (open sessions included) then restarts.",
          "The portable version is not updated automatically: replace the folder with the new version.",
        ],
      },
      {
        title: "Backup and restore",
        items: [
          "A single encrypted file holds hosts, folders, host keys, mosaics, templates, preferences and, optionally, the vault. Password of at least 10 characters; without it the file is unreadable.",
          "Restore: choose the file, enter its password, then \"Merge\" (adds and updates) or \"Replace\" (replaces the current configuration).",
          "Sensitive changes on existing hosts (address, port, jump host, credentials...) are listed and only applied if you tick the box.",
          "An old backup (format 1) is not protected: only restore it if you know where it comes from.",
          "With no vault on this computer, the backup password becomes the master password of the restored vault.",
        ],
      },
    ],
  },

  terminal: {
    title: "Terminal",
    intro: "Interactive session to a host or a local shell. Tabs split into panes, and several terminals can receive the same keystrokes.",
    sections: [
      {
        title: "Shortcuts",
        items: [
          "Ctrl+Shift+C copy, Ctrl+Shift+V paste (right-click pastes too). Ctrl+Shift+F searches the pane's history (Enter next, Shift+Enter previous, Esc closes).",
          "Ctrl+Shift+P: menu of vault passwords to paste (shortcut can be changed in Settings). Ctrl+K: quick connect and command snippets.",
          "Ctrl+Shift+K: search across all open sessions. Ctrl+Tab switches tab, Ctrl+Shift+W closes the tab. F11: full screen of a detached window.",
        ],
      },
      {
        title: "Pane bar",
        items: [
          "The \"Actions\" menu groups the same functions as the icons: password, broadcast, timestamps, capture, search, split, detach.",
          "Splitting vertically or horizontally creates a new pane; the other panes' sessions stay open. The \"detach\" icon moves the terminal to its own window.",
          "Timestamps prefix each line with the time (except full-screen editors such as vim or top).",
          "Capture writes the output to a chosen .log file; the \"● CAPTURE\" badge is shown while it is active.",
        ],
      },
      {
        title: "Synchronized typing",
        items: [
          "As soon as a tab has several panes, the \"Synchronized typing\" button sends keyboard and paste to all included panes.",
          "A pane's broadcast icon excludes or re-includes it; \"Re-include all\" puts them all back. Pasting while broadcasting asks for confirmation.",
        ],
      },
      {
        title: "Security",
        items: [
          "Pasting several lines, more than 500 characters, or while broadcasting asks for confirmation.",
          "On a production host, a dangerous line (shutdown, rm -rf...) requires a stronger confirmation before Enter is sent.",
          "Pasting a vault password on Telnet or raw TCP asks for explicit confirmation: it travels in clear text.",
          "Warning badges: legacy algorithms negotiated, SSH connection without authentication, recorded session (● REC).",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "Session closed or in error: press Enter in the pane to reconnect.",
          "Unknown fingerprint: verify it before accepting. Changed key: the connection is blocked (see Host keys).",
          "Vault locked: the unlock window opens when the host has a stored credential.",
        ],
      },
    ],
  },

  sftp: {
    title: "SFTP",
    intro: "File transfer between this computer (left pane) and the SSH server (right pane).",
    sections: [
      {
        title: "Transferring",
        items: [
          "Select a file or folder, then \"Send\" or \"Download\"; double-clicking a file transfers it, double-clicking a folder opens it.",
          "Drag files between the two panes, or from Windows Explorer onto the remote pane.",
          "The \"Transfers\" strip tracks progress (files, bytes); \"Clean up\" removes finished transfers.",
        ],
      },
      {
        title: "Browsing and managing",
        items: [
          "Each pane has a \"parent folder\" button, a path field (Enter to go there) and refresh; the drop-down changes drive.",
          "On the server side: new folder, rename, delete (permanent, with confirmation).",
        ],
      },
      {
        title: "Security",
        items: [
          "Names received from the server are filtered (Windows reserved names, separators...): skipped items are counted in the transfer.",
          "Links and junctions are not followed, and downloading into system folders is refused.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "SFTP connection error: \"Retry\". Check that the SFTP subsystem is enabled on the SSH server.",
        ],
      },
    ],
  },

  live: {
    title: "Monitoring",
    intro: "Live measurements of a host (processor, memory, network, disks) and a remote task manager: processes and services, over SSH or WinRM.",
    sections: [
      {
        title: "Reading the screen",
        items: [
          "Tiles show processor, memory, network, time since boot, logged-on user and, on Windows, pending reboot and last update.",
          "Choose the sampling rate (2, 5, 10 or 30 s). The first measurement can be slow; slow readings (services, disk health...) arrive with the second one.",
          "\"Disks\" shows free space and health; the list of stopped automatic services offers \"Start\".",
        ],
      },
      {
        title: "Processes",
        items: [
          "Filter by name, PID or user; click a title to sort by name, CPU or memory. \"Applications\" (Windows) hides common system processes.",
          "The cross ends a process after confirmation: unsaved data is lost.",
          "\"Launch an application\" (Windows) opens a program in the logged-on user's session.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "\"Messages from the machine\": errors returned by the measurement script are shown there; if nothing arrives, the reason it stopped is given.",
          "\"Reconnect\" restarts monitoring. A missing password is asked for; an unknown host key can be validated as for a terminal.",
          "WinRM refused: \"Enable-PSRemoting -Force\" on the remote machine.",
        ],
      },
    ],
  },

  rdp: {
    title: "Remote Desktop",
    intro: "Remote Desktop client built into ShellDeck: the Windows machine's screen is shown in a tab, without launching mstsc.",
    sections: [
      {
        title: "Connecting",
        items: [
          "Right-click a host, \"Remote desktop\": a tab opens and connects. The target can be overridden in the host settings (\"RDP target\" field, name[:port]).",
          "NLA authentication uses the host's user (DOMAIN\\user) and its vault password; with no linked password, it is asked for.",
          "On first access, the server certificate's fingerprint is shown: accept it if you trust the network. It is then verified on every connection (see Host keys, rdp:// entries).",
          "The resolution follows the tab size: resizing the window adjusts the remote desktop after a short pause.",
        ],
      },
      {
        title: "Toolbar",
        items: [
          "Send Ctrl+Alt+Del to the remote machine.",
          "Type the clipboard text: enters the text as if typed on the keyboard (4000 characters maximum), useful when normal pasting does not work.",
          "Full screen (Esc to leave) and Disconnect. After disconnecting, \"Reconnect\" appears.",
        ],
      },
      {
        title: "Keyboard and mouse",
        items: [
          "Keys are sent by physical position: the remote machine applies its own keyboard layout (AZERTY...).",
          "Click in the screen to give it focus; when leaving the tab, held keys are released.",
        ],
      },
      {
        title: "Troubleshooting",
        items: [
          "Authentication failure: check the user in DOMAIN\\user format and the vault password; unlock the vault if needed.",
          "Certificate changed: the connection is blocked; if the change is legitimate, forget the rdp:// entry in Host keys.",
          "The mstsc client remains available in the host menu (\"Remote desktop (mstsc)\").",
        ],
      },
    ],
  },
};
