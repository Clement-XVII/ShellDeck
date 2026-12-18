# ShellDeck — security

This document summarizes the protections in place, the checks to run before each release and the
known residual risks.

> ShellDeck is **beta** software, not recommended for production use (see the README).

## Reporting a vulnerability

**Do not open a public issue** for a security vulnerability. Use GitHub private reporting: the
repository's **Security** tab > **Report a vulnerability**. Include the version, the system, the
steps to reproduce and the estimated impact; remove any real data (addresses, machine names,
accounts, passwords).

As the project is maintained in spare time, no response time is guaranteed; confirmed
vulnerabilities are fixed as a priority and mentioned in the release notes.

## Protections in place

| Area | Measure |
|---|---|
| Vault | Argon2id (64 MiB, 3 passes, 4 lanes) + XChaCha20-Poly1305, KDF header as associated data, fresh nonce on every write, `zeroize`. Argon2 parameters bounded when read (≤ 512 MiB, ≤ 10 passes, ≤ 16 lanes). |
| Backup | Format v2, fully encrypted and authenticated (same scheme as the vault), password mandatory. v1 backups are flagged as "unprotected" and require confirmation; sensitive changes (address, port, protocol, jump host, credentials, SSH options) are only applied after confirmation. |
| SSH | Pinned host key (explicit TOFU, blocking on change, verified on every jump). `none` method detected: identification in the console, bulk actions refused unless enabled by a host option. Only the methods advertised by the server are tried, once. Legacy algorithms only on an explicit host option, flagged on the session and in bulk results. ECDH preferred over group-exchange (groups < 2048 bits refused). `ProxyCommand` and unknown options refused. |
| Bulk actions | Stop after N consecutive authentication failures (3 by default), keyboard-interactive disabled in bulk mode, concurrency capped at 8 for Windows Update with reboot, bounded output (1 MB per host sent to the interface). |
| Windows Update | `%ProgramData%\ShellDeck` folder verified (owned by SYSTEM/Administrators, no write access for other accounts, no link) or created with a restricted ACL; aborted otherwise. SHA-256 hash of the script verified right before the SYSTEM task is started. |
| SFTP | Received names filtered (separators, `:`, Windows reserved names, trailing dots/spaces), destination never outside the chosen folder, links and junctions not followed, depth ≤ 64, 200,000 entries maximum, download refused into system folders. |
| Terminal | Bracketed paste (`term.paste`), confirmation for multi-line, long or broadcast text. Pasting a vault secret refused by default on Telnet / raw TCP. No clipboard or links addon. |
| Forwarding | Listening restricted to loopback unless explicitly enabled; SOCKS5: negotiation ≤ 10 s, 64 connections maximum. |
| Interface | Strict production CSP (`object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, no WebSocket), separate `devCsp`. No `{@html}` / `innerHTML` (checked by `npm run check`). Files are only read / written through a token issued by a dialog opened on the Rust side (the webview is no longer allowed to open dialogs). |
| Local files | Data folder restricted to the user (Windows ACL without inheritance: user + SYSTEM; Unix 0700/0600). Atomic writes with a uniquely named temporary file. |
| Log | Output truncated to 8 KB, common secret patterns masked, rotation over 5 files. This is **not** a tamper-evident audit log. |
| CSV export | Cells neutralized against formula injection (`=`, `+`, `-`, `@`, tab, carriage return). |
| Locking | Inactivity timer **on the Rust side**: the vault locks even if the interface is unresponsive. Locking cancels all running bulk actions (the copies of passwords and keys they held are destroyed), cuts off the agent bridge and, optionally, closes open sessions and file explorers. |
| Production | The "production" status is enforced by the **backend**: a bulk action on a production host, or going through a production jump host, is refused without the reinforced confirmation. Unknown chain, missing jump host or loop: treated as production (fail closed). |
| Masking | In addition to patterns (`password=`…), every value stored in the vault is masked by exact value and its variants (base64, hexadecimal, URL, JSON, escaped line breaks), as are PEM private key blocks. Applied to action results, the log, the audit log, errors and everything sent to the agent. |
| Two-factor authentication | TOTP (RFC 6238, anti-replay, 5 failures → 5 min lockout), 10 single-use recovery codes (Argon2id-hashed), FIDO2 key (Windows WebAuthn API; U2F on Linux) and Windows Hello (TPM-bound key). Factors sealed in `factors.json` (XChaCha20-Poly1305, vault subkey). Adding or removing a factor requires the master password and an already registered factor. Optional: factor required to unlock the vault (the vault stays closed for all commands until the second factor is validated). |
| Security key | Optional: removing the registered FIDO2 key immediately locks the vault and the interface, cancels running actions and closes sessions. Failed enumeration → treated as removed. Plugging the key back in unlocks nothing. |
| AI agent | See the "AI agent bridge" section below. |

## AI agent bridge (MCP)

The bridge lets an agent (Hermes, Claude Code, Codex…) request actions on hosts **without ever
knowing the credentials**: the agent names a host, ShellDeck injects the authentication on the
Rust side.

**Invariants**
- No vault secret reaches the agent: outputs **and error messages** masked by exact value and
  its variants (base64, hexadecimal, URL, **Cisco type 7 encodings** for all 16 seeds), network
  device secrets masked for all hosts (`password 7 …`, `enable secret 5 …`,
  `snmp-server community`, `tacacs/radius-server key`, `isakmp key`, `pre-shared-key`…);
  addresses and users of **every hop** in the chain replaced with the host name or `<user>`; no
  tool returns an IP, user or credential name.
- **Production: no path.** A production host, or one reachable through a production jump host,
  is invisible to the agent (same response as "unknown host"), whether it is marked in the
  inventory **or** pinned in the policy when the policy was saved. An inventory entry whose
  address (or that of one of its jump hosts) is that of a production host — case, brackets,
  trailing dot and IPv4-mapped IPv6 normalized — is also production; production addresses are
  pinned in the policy.
- **Frozen scope**: when the policy is saved, a fingerprint of each host in scope (address,
  port, protocol, jump hosts, user, credentials and their folder, SSH and WinRM options) and of
  the list of credentials in the agent's folder is sealed in the policy. Any change (address,
  jump host, credential, credential dropped into the agent's folder…) blocks all calls ("Scope
  changed" alert) until the policy is saved again (master password + 2FA, widening delay).
- Bridge disabled by default, enabled for a limited lease (30 min by default); vault locked =
  bridge cut off. The agent cannot unlock the vault, nor modify the inventory, the policy, the
  vault or host keys. Unknown host key: refused (never trusted automatically).
- Approvals and the policy go **only** through the ShellDeck interface; the agent's channel
  exposes no approval endpoint.
- "Cut" button with no authentication, immediate effect (lease, pending approvals and running
  executions).

**Measures**
- Local channel: Windows named pipe restricted to the current account (protected ACL, remote
  clients refused, first instance required against spoofing); Unix socket 0600 in a 0700
  folder. The identity of the calling process (account, executable) is verified.
- Per-agent tokens: displayed only once, stored hashed and sealed, revocable, bound to the
  executable that first uses them. File reads/writes under a process lock (a revocation is never
  lost). Revocation cancels the token's pending approvals and interrupts its running executions;
  the token is re-checked after each approval and right before execution.
- **Anti-rollback**: the fingerprint of the last written version of the policy, the tokens and
  the 2FA factors is kept **in the encrypted vault** (two-phase write). An older copy put back in
  place (revoked token re-authorized, broader policy, TOTP lockout reset, removed factor
  restored) or a deleted file is refused as tampering.
- Sealed policy (`agent-policy.json`, vault subkey): allowlisted scope, mode (read-only by
  default / per-command approval / command allowlist), limits (1 host per call, rate, output
  size, timeout), allowed vault folder, decoy hosts. Missing, tampered or unknown-version file:
  everything is refused. A **widening** only takes effect after 60 s.
- Unsafe WinRM never entrusted to the agent (target or jump host): CredSSP (credential
  delegation), unverified certificate, Basic authentication over HTTP. These hosts are excluded
  when the policy is saved (marked "not eligible" in the interface) and refused at execution.
- Master password **and** two-factor authentication to enable the bridge, create a token or
  modify the policy (strong factor required if one exists). Each command submitted for approval
  is bound, through its fingerprint, to the proof of the second factor: single-use approval,
  expiring after 60 s.
- Automatically allowed commands: no metacharacters (`;`, `&&`, `|`, redirections,
  substitutions, line breaks). After a prefix rule, only simple words (paths, names) are
  accepted: no option (`-…`), no `=`, no wildcard, and no argument at all after a scriptable
  program (`sed`, `awk`, `find`, `tar`, `git`, `xargs`, `env`, interpreters…); otherwise the
  command goes to approval (refused in read-only mode). Backdoor patterns (`authorized_keys`,
  account creation, `crontab`, scheduled tasks, `sudoers`…), including when designated by
  wildcards (`authorized_ke?s`, `/etc/sudo*`), refused in automatic mode and flagged
  "reinforced" at approval.
- Approval card: invisible characters, long runs of spaces (≥ 8) and of blank lines (≥ 3)
  rendered as markers, line and character counts shown, warning if the command extends beyond
  the visible area.
- Decoy host touched, production attempt, out of scope, repeated failures, different executable
  or tampered policy: alert, and bridge cut off depending on the case.
- Inventory integrity: HMAC fingerprint recomputed on every save by ShellDeck; an external
  modification cuts off the bridge until it is validated in the AI agent tab. Once integrity has
  been initialized (sealed marker, or existing policy / tokens), a **deleted** `inventory.mac` is
  treated as tampering.
- Audit of every call (allowed, refused, approved, expired): agent, token fingerprint, tool,
  host, fingerprint of the command and of the output, approval method. Never the raw output.
  A "started" entry is written **before** execution; an interrupted call (client gone,
  cancellation, channel timeout) leaves an "abandoned" entry.
- FIDO2 keys: "Key PIN required" option (user verification, enabled by default for new keys on
  Windows), checked in the authenticator data on every verification. Unavailable on Linux (U2F).
- The CLI refuses `run`, `unlock-setup`, `config-backup` and `collect` while the bridge is
  enabled.

## Before each release

```text
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm run check            # includes the "no raw HTML rendering" check
npm run audit:all        # npm audit (production dependencies) + cargo audit
```

`cargo audit` is installed with `cargo install cargo-audit --locked`. To be integrated in CI
(with `cargo deny check` as an option). `Cargo.lock` and `package-lock.json` are versioned with
the sources: builds are reproducible.

Publish the `SHA256SUMS.txt` file with each release (hashes of the executables and installers,
generated by packaging). **Authenticode signing** of the NSIS/MSI installers requires a code
signing certificate: until there is one, Windows SmartScreen shows a warning and only the
SHA-256 hashes allow the files to be verified.

## Known residual risks

- **RUSTSEC-2023-0071** (`rsa` crate, "Marvin" timing attack): pulled in by russh's `rsa`
  feature, needed for devices that only accept `ssh-rsa`. The risk mainly concerns signing with
  a **user** RSA key observed closely on the network; prefer ed25519 user keys. No fixed version
  of `rsa` exists to date: the feature is kept as long as devices require it.
- **`ssh-key` 0.7.0-rc.12**: release candidate required by russh 0.65. Move to the stable
  version as soon as a compatible russh version is published.
- **Legacy algorithms** (SHA-1, CBC, 3DES, 1024-bit DH): available only per host, on an explicit
  option; they weaken the confidentiality of the session concerned.
- **"none" method**: a device that accepts it authenticates nobody at the SSH level; security
  relies on the identification in its console.
- **Log and inventory**: stored in clear text (without secrets) in the data folder; anyone with
  access to the Windows account can read or modify them. The inventory HMAC fingerprint detects
  a modification made outside ShellDeck; a save made while the vault is locked is recomputed at
  the next unlock, without being authenticated in the meantime.
- **AI agent under the same account**: the bridge guarantees that secrets never enter the
  agent's context or tools, not that a determined program running under the **same account**
  cannot read ShellDeck's memory. Real isolation requires running the agent under another
  account, in a container or a virtual machine (target architecture: a separate service that
  holds only the agent's credentials — not shipped).
- **Jump to production**: ShellDeck cannot prevent a non-production machine from having its own
  access to production. Dedicated agent accounts and a restricted `sudoers` are recommended.
- **Production aliases**: "same address" detection compares normalized addresses without DNS
  resolution; another DNS name (or another IP) designating the same machine as a production
  host is not recognized. Mark all entries of a sensitive machine as production.
- **Full rollback**: the anti-rollback anchors are in the vault; putting back an old copy of the
  vault **together** with the sealed files remains possible for anyone who controls the Windows
  account. Likewise, `inventory.json` and `inventory.mac` restored together to an authentic
  earlier version are accepted.
- **Administrator's WinRM**: the WinRM restrictions (CredSSP, certificate, Basic over HTTP) apply
  only to the agent.
- **Output sent to the model provider**: everything the agent receives goes to its model's
  provider. Prefer a local model for sensitive environments; masking only covers secrets known
  to ShellDeck (a secret split across two output chunks, or encoded differently, may get
  through; values shorter than 4 characters are ignored).
- **Two-factor authentication**: TOTP is a shared secret stored on the computer; it protects
  against a hijacked agent or a session left open, not against a fully compromised computer.
  FIDO2 and Windows Hello are more robust; Windows Hello always accepts the PIN as a fallback. A
  FIDO2 key enrolled without "Key PIN required" (or on Linux) only proves physical presence.
  These protections are application-level: with the vault file **and** the master password, the
  vault can still be decrypted outside ShellDeck.
- **Key removal**: reliable only for USB keys; two keys of the same model without a serial
  number cannot be told apart; NFC / Bluetooth keys are not monitored.
- **CLI marker**: the CLI's refusal while the bridge is enabled relies on a marker file; it is a
  safeguard, not a barrier.
- **Monitoring and masking**: secret masking in the log is "best effort"; a secret in an unusual
  format may get through.
- **Scheduled CLI (DPAPI)**: `shelldeck-cli unlock-setup` stores the master password encrypted
  with DPAPI. Any task or program running under **the same Windows account** can therefore open
  the vault. Use a service account and a dedicated data folder that contains only the tasks'
  credentials (see `packaging/CLI.md`). The password is never accepted as an argument or in an
  environment variable.
- **Session recording** (disabled by default): terminal output is written to disk, including a
  secret that a command might display. Keystrokes are never recorded.
- **Audit log**: the hash chain detects a modification, deletion or insertion. It does not
  prevent the whole file from being replaced by a recomputed chain. For evidence that holds up,
  regularly export the **signed** log and keep the final hash off the computer.
- **xterm `allowProposedApi`**: enabled only when a highlighting rule (F18) is active.
  Decorations require it. The terminal exposes no additional API to remote content.
