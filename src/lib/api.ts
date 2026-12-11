// Types et appels IPC vers le backend Rust. Les noms de champs suivent le serde camelCase.
import { invoke, Channel } from "@tauri-apps/api/core";

export type Protocol = "ssh" | "telnet" | "raw" | "serial" | "winrm";
export type WinrmAuth = "negotiate" | "kerberos" | "basic" | "credssp";
export interface WinrmOptions { https: boolean; auth: WinrmAuth; skipCertCheck: boolean; configuration: string }
export const defaultWinrm = (): WinrmOptions => ({ https: false, auth: "negotiate", skipCertCheck: false, configuration: "" });
/** Hôte utilisable par les actions de masse, la collecte et la supervision. */
export const isRemoteExec = (h: { protocol: Protocol }) => h.protocol === "ssh" || h.protocol === "winrm";
export type MachineType =
  | "unknown" | "windows" | "linux" | "ubuntu" | "debian"
  | "cisco" | "stormshield" | "network" | "serial";
/** Protocole d'accès aux fichiers d'un hôte. */
export type FileProto = "sftp" | "smb" | "ftps" | "nfs";
/** Réglages d'accès aux fichiers (FTPS, NFS). */
export interface FileAccess {
  smbUser?: string | null;
  ftpsPort: number | null;
  ftpsImplicit: boolean;
  nfsExport: string | null;
  nfsUid: number | null;
  nfsGid: number | null;
}
export const defaultFileAccess = (): FileAccess => ({ smbUser: null, ftpsPort: null, ftpsImplicit: false, nfsExport: null, nfsUid: null, nfsGid: null });
/** Équipement réseau (pas de partage de fichiers). */
export const isNetworkDevice = (h: { machineType: MachineType; protocol: Protocol }) =>
  h.protocol === "serial" || h.machineType === "cisco" || h.machineType === "stormshield" || h.machineType === "network" || h.machineType === "serial";
export type SshMode = "shell" | "command" | "subsystem";

export interface PortForward {
  kind: "local" | "dynamic";
  bindAddress: string | null;
  bindPort: number;
  destHost: string | null;
  destPort: number | null;
  /** Écoute autorisée hors de la boucle locale (tunnel accessible depuis le réseau). */
  allowNonLoopback?: boolean;
}

export interface SshOptions {
  jumpHostId: string | null;
  mode: SshMode;
  command: string | null;
  subsystem: string | null;
  keepaliveSecs: number | null;
  term: string | null;
  forwards: PortForward[];
  /** Options OpenSSH (-o HostKeyAlgorithms=+ssh-rsa...) */
  extraOptions: string;
  /** Repli automatique sur les algorithmes anciens (désactivé par défaut). */
  allowLegacyFallback: boolean;
  /** … y compris très anciens (group1-sha1, 3DES). */
  allowVeryOldAlgorithms: boolean;
  /** Actions de masse autorisées sans authentification SSH (méthode « none »). */
  allowUnauthenticatedExec: boolean;
  /** Actions de masse : keyboard-interactive autorisé. */
  massKeyboardInteractive: boolean;
  /** Identification « console » automatique (réponse unique à Username:/Password:). */
  cliLogin: boolean;
  /** Mot de passe « enable » dans le coffre. */
  enablePasswordId: string | null;
}

export interface TermOptions {
  localEcho: boolean;
  enter: "cr" | "lf" | "crlf";
}

export interface SerialOptions {
  port: string | null;
  baudRate: number;
  dataBits: number;
  parity: "none" | "odd" | "even";
  stopBits: number;
  flowControl: "none" | "software" | "hardware";
}

export interface Host {
  id: string;
  folderId: string | null;
  name: string;
  address: string;
  protocol: Protocol;
  port: number | null;
  username: string | null;
  keyId: string | null;
  passwordId: string | null;
  /** Mots de passe du coffre proposés en premier pour le collage (root, enable…) */
  pasteSecretIds: string[];
  /** Dossiers du coffre dont les mots de passe sont proposés en premier. */
  pasteFolderIds: string[];
  /** Adresse MAC (Wake-on-LAN). */
  mac: string | null;
  /** Hôte de production : garde-fous sur les commandes dangereuses. */
  production: boolean;
  /** Ports ouverts attendus (référence de dérive). */
  expectedPorts: number[];
  /** Champs personnalisés (emplacement, baie, garantie…). */
  custom: Record<string, string>;
  docUrl: string;
  /** Adresse web si elle diffère de l'adresse (nom DNS, port) : « https://192.168.1.1:983 ». */
  webUrl: string;
  /** Cible RDP si elle diffère de l'adresse : « nom[:port] ». */
  rdpTarget: string;
  /** Icône d'affichage (rôle) ; vide = icône du type de machine. */
  icon: string;
  /** Position manuelle dans le dossier (null = ordre alphabétique). */
  order: number | null;
  machineType: MachineType;
  tags: string[];
  favorite: boolean;
  notes: string;
  ssh: SshOptions;
  winrm: WinrmOptions;
  serial: SerialOptions;
  term: TermOptions;
  files: FileAccess;
}

export interface Folder { id: string; name: string; parentId: string | null }
export interface Inventory { folders: Folder[]; hosts: Host[] }

export interface CoreError {
  kind: string;
  message: string;
  detail: any;
}

export function isCoreError(e: unknown): e is CoreError {
  return typeof e === "object" && e !== null && "kind" in e && "message" in e;
}
export function errMsg(e: unknown): string {
  return isCoreError(e) ? e.message : String(e);
}

export interface CredentialSummary {
  id: string;
  name: string;
  folderId: string | null;
  kind: "sshKey" | "password";
  created: string;
  algorithm: string | null;
  fingerprint: string | null;
  publicKey: string | null;
  hasPassphrase: boolean;
  username: string | null;
}

export interface VaultFolder { id: string; name: string }

export interface KnownHostEntry {
  host: string; algorithm: string; fingerprint: string; key: string; added: string;
}

export interface CsvMapping {
  hasHeader: boolean;
  delimiter: string | null;
  address: number;
  name: number | null;
  folder: number | null;
  tags: number | null;
  port: number | null;
  username: number | null;
}
export interface CsvPreview {
  delimiter: string; encoding: string; headers: string[]; rows: string[][];
  totalRows: number; suggested: CsvMapping;
}
export interface ImportDefaults {
  folderId: string | null; protocol: Protocol; port: number | null; username: string | null;
  keyId: string | null; passwordId: string | null; machineType: MachineType; tags: string[];
  ssh: SshOptions; skipDuplicates: boolean;
}
export interface ImportReport { added: number; skipped: number; errors: string[] }

export interface FileEntry { name: string; path: string; isDir: boolean; size: number; modified: number | null }
export interface Progress {
  file: string; fileBytes: number; fileTotal: number; bytesDone: number; bytesTotal: number;
  filesDone: number; filesTotal: number; finished: boolean;
  /** Entrées ignorées (nom dangereux pour le système local, lien…). */
  skipped?: string[];
}

export type SessionEvent =
  | { type: "data"; data: string }
  | { type: "closed"; reason: string | null; exitStatus: number | null }
  | { type: "notice"; level: "info" | "warn"; text: string };

export interface AcceptKey { host: string; fingerprint: string }
export interface ConnectExtras { password?: string | null; accept?: AcceptKey | null; record?: boolean }

export const defaultSsh = (): SshOptions => ({
  jumpHostId: null, mode: "shell", command: null, subsystem: null, keepaliveSecs: 30, term: null, forwards: [], extraOptions: "",
  allowLegacyFallback: false, allowVeryOldAlgorithms: false, allowUnauthenticatedExec: false, massKeyboardInteractive: false, cliLogin: false, enablePasswordId: null,
});
export const defaultTerm = (): TermOptions => ({ localEcho: false, enter: "cr" });

// ── Phase 2 : actions de masse ──
export type Interpreter = "raw" | "pwsh" | "powershell";
export type MassAction =
  | { kind: "command"; interpreter: Interpreter; script: string; timeoutSecs: number; whatIf?: boolean }
  | { kind: "playbook"; steps: PlaybookStep[]; whatIf: boolean }
  | { kind: "upload"; localPath: string; remoteDir: string }
  | { kind: "windowsUpdate"; install: boolean; reboot: boolean }
  | { kind: "wake"; waitSecs: number; then: MassAction | null }
  | { kind: "cli"; lines: string[]; stopOnError: boolean; timeoutSecs: number }
  | { kind: "configBackup" }
  | { kind: "collect" }
  | { kind: "keys"; op: "deploy" | "audit" | "revoke"; keyId: string | null; publicKey: string; scope: "admin" | "user"; verify: boolean };
export type MassEvent =
  | { type: "started"; hostId: string }
  | { type: "output"; hostId: string; text: string; stderr: boolean }
  | { type: "progress"; hostId: string; file: string; bytesDone: number; bytesTotal: number }
  | { type: "status"; hostId: string; status: any }
  | { type: "warning"; hostId: string; text: string }
  | { type: "waveStarted"; wave: number; total: number; hosts: number }
  | { type: "waveDone"; wave: number; total: number; ok: number; failed: number }
  | { type: "waveWaiting"; wave: number; total: number; reason: string }
  | { type: "finished"; hostId: string; ok: boolean; exitCode: number | null; error: string | null; durationMs: number }
  | { type: "done"; ok: number; failed: number };
export interface HistoryEntry {
  id: string; jobId: string; time: string; hostId: string; hostName: string; kind: string; command: string;
  ok: boolean; exitCode: number | null; durationMs: number; output: string; error: string | null;
}

// ── Phase 3 ──
export interface HostStatus { hostId: string; state: "up" | "down" | "skipped"; method: string; rttMs: number | null }
export interface SerialPortInfo { name: string; description: string }
export interface BackupSummary {
  created: string; appVersion: string; version: number; authenticated: boolean;
  folders: number; hosts: number; knownHosts: number; hasVault: boolean; hasPrefs: boolean;
}
export interface SensitiveChange { hostId: string; hostName: string; field: string; old: string; new: string }
export interface BackupInspection { summary: BackupSummary; changes: SensitiveChange[] }
export interface RestoreReport {
  folders: number; hosts: number; knownHosts: number; credentials: number | null; uiPrefs: any;
  changes: SensitiveChange[]; appliedSensitive: boolean;
}

// ── Phase 4 : réseau ──
export interface PortResult { port: number; service: string; banner: string | null }
export interface Estimate { kind: string; label: string; confidence: number; reasons: string[] }
export interface HostResult {
  ip: string; aliveBy: string; ttl: number | null; latencyMs: number | null; hostname: string | null;
  netbios: string | null; workgroup: string | null; mac: string | null; vendor: string | null;
  openPorts: PortResult[]; estimate: Estimate; complete: boolean;
}
export type SweepEvent =
  | { type: "host"; host: HostResult }
  | { type: "progress"; done: number; total: number }
  | { type: "done"; alive: number; total: number; elapsedMs: number };
export type PortScanEvent =
  | { type: "open"; port: PortResult }
  | { type: "progress"; done: number; total: number }
  | { type: "done"; open: number; total: number; elapsedMs: number };
export interface SweepOptions { timeoutMs: number; concurrency: number; tcpFallback: boolean; services: boolean; resolveNames: boolean; /** Ports vérifiés sur chaque machine (« 22,3389,8000-8010 »). */ ports: string }
export interface RangeCheck { cidr: string; hosts: number; private: boolean; known: boolean }
export interface LocalSubnet { interface: string; ip: string; cidr: string }
export const defaultSerial = (): SerialOptions => ({
  port: null, baudRate: 9600, dataBits: 8, parity: "none", stopBits: 1, flowControl: "none",
});
export function newHost(folderId: string | null = null): Host {
  return {
    id: crypto.randomUUID(), folderId, name: "", address: "", protocol: "ssh", port: null,
    username: null, keyId: null, passwordId: null, pasteSecretIds: [], pasteFolderIds: [], mac: null, production: false, expectedPorts: [], custom: {}, docUrl: "", webUrl: "", rdpTarget: "", icon: "", order: null, machineType: "unknown", tags: [], favorite: false,
    notes: "", ssh: defaultSsh(), winrm: defaultWinrm(), serial: defaultSerial(), term: defaultTerm(), files: defaultFileAccess(),
  };
}

/** Complète un hôte chargé d'une ancienne version (champs ajoutés depuis). */
export function normalizeHost(h: Host): Host {
  h.term ??= defaultTerm();
  h.winrm ??= defaultWinrm();
  h.files ??= defaultFileAccess();
  h.ssh.forwards ??= [];
  h.ssh.extraOptions ??= "";
  h.ssh.allowLegacyFallback ??= false;
  h.ssh.allowVeryOldAlgorithms ??= false;
  h.ssh.allowUnauthenticatedExec ??= false;
  h.ssh.massKeyboardInteractive ??= false;
  h.ssh.cliLogin ??= false;
  h.ssh.enablePasswordId ??= null;
  h.pasteSecretIds ??= [];
  h.pasteFolderIds ??= [];
  h.mac ??= null;
  h.production ??= false;
  h.expectedPorts ??= [];
  h.custom ??= {};
  h.docUrl ??= "";
  h.webUrl ??= "";
  h.rdpTarget ??= "";
  h.icon ??= "";
  h.order ??= null;
  return h;
}

export interface ImportedHost {
  name: string; address: string; port: number | null; username: string | null; protocol: Protocol;
  folder: string; jump: string | null; hasPassword: boolean;
}
export type CheckKind =
  | { type: "icmp" }
  | { type: "tcp"; port: number }
  | { type: "http"; url: string; expectStatus: number; expectText: string; allowInvalidCert: boolean }
  | { type: "tlsExpiry"; port: number; warnDays: number }
  | { type: "dns"; expect: string }
  | { type: "sshBanner"; port: number };
export interface Maintenance { days: number[]; start: string; end: string }
export interface MonitorCheck {
  id: string; name: string; target: string; hostId: string | null; kind: CheckKind; intervalSecs: number; timeoutMs: number;
  failThreshold: number; recoverThreshold: number; group: string; tags: string[]; maintenance: Maintenance[]; enabled: boolean;
}
export type MonitorStatus = "unknown" | "up" | "down" | "warn";
export interface CheckState {
  id: string; status: MonitorStatus; since: string | null; lastRun: string | null; lastLatencyMs: number | null; message: string;
  consecutiveFail: number; consecutiveOk: number; latencies: (number | null)[]; uptime24h: number | null; uptime7d: number | null;
  uptime30d: number | null; medianMs: number | null; inMaintenance: boolean; acknowledged: boolean;
}
export interface WavePlan { percents: number[]; pauseSecs: number; autoContinue: boolean; maxFailurePercent: number; window: string }
export interface DriftReport { unknown: string[]; macChanged: [string, string, string][]; macOnSeveralIps: [string, string[]][]; missing: string[] }
export interface Facts {
  hostname: string; os: string; version: string; build: string; uptimeHours: number | null; cpu: string; cores: number | null;
  memoryGb: number | null; disks: { name: string; sizeGb: number; freeGb: number }[]; serial: string; model: string; lastHotfix: string;
  loggedUser: string; bitlocker: string; antivirus: string; openssh: string; collectedAt: string | null;
}
export interface AuditEntry { seq: number; time: string; actor: string; action: string; target: string; detail: string; prev: string; hash: string }
export interface AuditVerification { entries: number; ok: boolean; brokenAt: number | null; lastHash: string }
export interface RecordingInfo { name: string; size: number; modified: string | null }
/** Suite d'une étape : "next", "stop" ou saut vers une étape (id stable, ou index à partir de 0). */
export type StepOutcome = "next" | "stop" | { goto: string | number };
export interface PlaybookStep { name: string; interpreter: Interpreter; script: string; timeoutSecs: number; onlyIfPreviousOk: boolean; stopOnError: boolean; id?: string; onSuccess?: StepOutcome; onFailure?: StepOutcome }
export interface TemplatesImport { templates: any[]; signerFingerprint: string | null; signerKey: string | null; trustedAs: string | null }
export interface ConfigVersion { id: string; time: string; sha256: string; lines: number }
export type DiffLine = { op: "same" | "add" | "del"; text: string };
export interface TunnelInfo {
  id: string; name: string; viaHostId: string; viaName: string; destHost: string; destPort: number; localPort: number; started: string;
}
export interface Picked { token: string; path: string }
/** Supervision en direct (vue hôte). */
export type LiveEvent =
  | { type: "connected"; windows: boolean }
  | { type: "sample"; data: unknown }
  | { type: "ended"; message: string }
  | { type: "log"; text: string }
  | { type: "reconnecting"; message: string; attempt: number; max: number; delaySecs: number };
export type LiveAction =
  | { kind: "kill"; pid: number }
  | { kind: "startService"; name: string }
  | { kind: "stopService"; name: string }
  | { kind: "restartService"; name: string };
export interface FileFilter { name: string; extensions: string[] }
export interface UpdateInfo { version: string; current: string; notes: string | null; date: string | null }
export interface UpdateProgress { downloaded: number; total: number | null }
export interface LapsPassword { computer: string; account: string; password: string; expires: string | null; source: string }

export const api = {
  /** Boîte de dialogue native ouverte côté Rust : renvoie un jeton d'accès au fichier choisi (S11). */
  pickPath: (kind: "open" | "save" | "folder", title: string, defaultName?: string, filters?: FileFilter[]) =>
    invoke<Picked | null>("pick_path", { kind, title, defaultName: defaultName ?? null, filters: filters ?? null }),
  inventoryGet: async () => {
    const inv = await invoke<Inventory>("inventory_get");
    inv.hosts.forEach(normalizeHost);
    return inv;
  },
  hostSave: (host: Host) => invoke<Host>("host_save", { host }),
  hostsReorder: (folderId: string | null, ids: string[]) => invoke<void>("hosts_reorder", { folderId, ids }),
  /** Lecture des ordinateurs Active Directory depuis ce poste (sortie brute, marqueur @@SD@@). */
  adQueryLocal: (server: string, base: string, credentialId: string | null) => invoke<string>("ad_query_local", { server, base, credentialId }),
  /** Script de lecture de l'annuaire à exécuter via SSH. */
  adScript: (server: string, base: string) => invoke<string>("ad_script", { server, base }),
  liveStart: (hostId: string, intervalSecs: number, extras: ConnectExtras, onEvent: Channel<LiveEvent>) =>
    invoke<string>("live_start", { hostId, intervalSecs, password: extras.password ?? null, accept: extras.accept ?? null, onEvent }),
  liveStop: (id: string) => invoke<void>("live_stop", { id }),
  liveAction: (id: string, action: LiveAction) => invoke<string>("live_action", { id, action }),
  hostDelete: (id: string) => invoke<void>("host_delete", { id }),
  /** Mot de passe LAPS lu dans l'annuaire (compte Windows courant). */
  lapsRead: (hostId: string) => invoke<LapsPassword>("laps_read", { hostId }),
  folderSave: (folder: Folder) => invoke<Folder>("folder_save", { folder }),
  folderDelete: (id: string) => invoke<void>("folder_delete", { id }),
  csvPreview: (token: string) => invoke<CsvPreview>("csv_preview", { token }),
  csvImport: (token: string, mapping: CsvMapping, defaults: ImportDefaults) =>
    invoke<ImportReport>("csv_import", { token, mapping, defaults }),

  vaultStatus: () => invoke<{ exists: boolean; unlocked: boolean }>("vault_status"),
  vaultCreate: (password: string) => invoke<void>("vault_create", { password }),
  vaultUnlock: (password: string) => invoke<void>("vault_unlock", { password }),
  vaultLock: () => invoke<void>("vault_lock"),
  vaultChangePassword: (current: string, next: string) =>
    invoke<void>("vault_change_password", { current, new: next }),
  vaultExport: (token: string, password: string) => invoke<void>("vault_export", { token, password }),
  vaultList: () => invoke<CredentialSummary[]>("vault_list"),
  vaultAddKey: (name: string, privateKey: string, passphrase: string | null) =>
    invoke<CredentialSummary>("vault_add_key", { name, privateKey, passphrase }),
  vaultImportKeyFile: (name: string, token: string, passphrase: string | null) =>
    invoke<CredentialSummary>("vault_import_key_file", { name, token, passphrase }),
  vaultGenerateKey: (name: string, comment: string) =>
    invoke<CredentialSummary>("vault_generate_key", { name, comment }),
  vaultAddPassword: (name: string, username: string | null, password: string) =>
    invoke<CredentialSummary>("vault_add_password", { name, username, password }),
  vaultRename: (id: string, name: string) => invoke<void>("vault_rename", { id, name }),
  /** Exige le mot de passe maître (erreur « reauthRequired ») sauf ressaisie depuis moins de 2 min. */
  vaultRevealPassword: (id: string, master: string | null = null) => invoke<string>("vault_reveal_password", { id, master }),
  vaultUpdatePassword: (id: string, username: string | null, password: string | null) =>
    invoke<void>("vault_update_password", { id, username, password }),
  vaultDelete: (id: string) => invoke<void>("vault_delete", { id }),
  vaultFolders: () => invoke<VaultFolder[]>("vault_folders"),
  vaultFolderSave: (folder: VaultFolder) => invoke<VaultFolder>("vault_folder_save", { folder }),
  vaultFolderDelete: (id: string) => invoke<void>("vault_folder_delete", { id }),
  vaultSetFolder: (id: string, folderId: string | null) => invoke<void>("vault_set_folder", { id, folderId }),

  knownHostsList: () => invoke<KnownHostEntry[]>("known_hosts_list"),
  knownHostsRemove: (host: string) => invoke<void>("known_hosts_remove", { host }),
  knownHostsRemoveMany: (hosts: string[]) => invoke<number>("known_hosts_remove_many", { hosts }),

  sessionOpen: (hostId: string, cols: number, rows: number, x: ConnectExtras, onEvent: Channel<SessionEvent>) =>
    invoke<string>("session_open", {
      hostId, cols, rows, password: x.password ?? null, accept: x.accept ?? null, record: x.record ?? false, onEvent,
    }),
  serialListPorts: () => invoke<SerialPortInfo[]>("serial_list_ports"),

  massRun: (hostIds: string[], action: MassAction, limit: number, trustUnknown: boolean, maxAuthFailures: number, waves: WavePlan | null, onEvent: Channel<MassEvent>) =>
    invoke<string>("mass_run", { hostIds, action, limit, trustUnknown, maxAuthFailures, waves, onEvent }),
  jobNextWave: (id: string) => invoke<void>("job_next_wave", { id }),
  jobCancel: (id: string) => invoke<void>("job_cancel", { id }),
  historySetOptions: (logOutput: boolean, redact: boolean) => invoke<void>("history_set_options", { logOutput, redact }),
  updateCheck: (url: string) => invoke<UpdateInfo | null>("update_check", { url }),
  updateInstall: (url: string, onProgress: Channel<UpdateProgress>) => invoke<void>("update_install", { url, onProgress }),
  /** [version, portable] */
  appVersion: () => invoke<[string, boolean]>("app_version"),
  /** Page de code OEM (0 = automatique) ; renvoie la page utilisée. */
  oemCodepageSet: (cp: number) => invoke<number>("oem_codepage_set", { cp }),
  historyList: (hostId: string | null, limit = 500) => invoke<HistoryEntry[]>("history_list", { hostId, limit }),

  netLocalSubnets: () => invoke<LocalSubnet[]>("net_local_subnets"),
  netCheckRange: (cidr: string) => invoke<RangeCheck>("net_check_range", { cidr }),
  netSweep: (cidr: string, options: SweepOptions, allowPublic: boolean, onEvent: Channel<SweepEvent>) =>
    invoke<string>("net_sweep", { cidr, options, allowPublic, onEvent }),
  netPortScan: (ip: string, portsSpec: string, timeoutMs: number, concurrency: number, banner: boolean, onEvent: Channel<PortScanEvent>) =>
    invoke<string>("net_port_scan", { ip, portsSpec, timeoutMs, concurrency, banner, onEvent }),
  netExport: (token: string, hosts: HostResult[]) => invoke<void>("net_export", { token, hosts }),
  netCorrect: (mac: string, kind: string) => invoke<void>("net_correct", { mac, kind }),
  netReclassify: (hosts: HostResult[]) => invoke<HostResult[]>("net_reclassify", { hosts }),
  netOuiInfo: () => invoke<string>("net_oui_info"),
  netOuiImport: (token: string) => invoke<string>("net_oui_import", { token }),
  vaultImportBackup: (token: string, password: string) => invoke<number>("vault_import_backup", { token, password }),
  backupExport: (token: string, uiPrefs: unknown, password: string, includeVault: boolean) =>
    invoke<BackupSummary>("backup_export", { token, uiPrefs, password, includeVault }),
  hostsProbe: (hostIds: string[] | null, timeoutMs: number, onEvent: Channel<HostStatus>) =>
    invoke<string>("hosts_probe", { hostIds, timeoutMs, onEvent }),
  textFileRead: (token: string) => invoke<string>("text_file_read", { token }),
  textFileWrite: (token: string, content: string) => invoke<void>("text_file_write", { token, content }),
  backupInspect: (token: string, password: string | null) => invoke<BackupInspection>("backup_inspect", { token, password }),
  backupRestore: (token: string, password: string | null, replace: boolean, applySensitiveChanges: boolean) =>
    invoke<RestoreReport>("backup_restore", { token, password, replace, applySensitiveChanges }),
  sessionWrite: (id: string, data: string) => invoke<void>("session_write", { id, data }),
  sessionPasteSecret: (id: string, credentialId: string, enter: boolean, confirmCleartext = false) =>
    invoke<void>("session_paste_secret", { id, credentialId, enter, confirmCleartext }),
  /** Valide des options SSH ; renvoie le préréglage « ancien » ou « très ancien ». */
  sshOptionsCheck: (text: string, veryOld = false) => invoke<string>("ssh_options_check", { text, veryOld }),
  sessionResize: (id: string, cols: number, rows: number) => invoke<void>("session_resize", { id, cols, rows }),
  sessionClose: (id: string) => invoke<void>("session_close", { id }),
  /** Reprend une session existante (fenêtre détachée ou rattachement). */
  detachStash: (label: string, tab: unknown) => invoke<void>("detach_stash", { label, tab }),
  detachTake: <T>(label: string) => invoke<T | null>("detach_take", { label }),
  hostLookupMac: (address: string) => invoke<string | null>("host_lookup_mac", { address }),
  hostWake: (hostId: string) => invoke<void>("host_wake", { hostId }),
  tunnelStart: (viaHostId: string, destHost: string, destPort: number, localPort: number | null, name: string | null) =>
    invoke<TunnelInfo>("tunnel_start", { viaHostId, destHost, destPort, localPort, name }),
  tunnelList: () => invoke<TunnelInfo[]>("tunnel_list"),
  tunnelStop: (id: string) => invoke<void>("tunnel_stop", { id }),
  openWebUi: (hostId: string, https: boolean, port: number | null) => invoke<string>("open_web_ui", { hostId, https, port }),
  openRdp: (hostId: string) => invoke<string>("open_rdp", { hostId }),
  /** Bureau à distance intégré : trames binaires [type][contenu] (1 image, 2 événement JSON, 3 curseur). */
  rdpOpen: (hostId: string, width: number, height: number, x: ConnectExtras, onEvent: Channel<ArrayBuffer>) =>
    invoke<string>("rdp_open", { hostId, width, height, password: x.password ?? null, accept: x.accept ?? null, onEvent }),
  rdpInput: (id: string, events: object[]) => invoke<void>("rdp_input", { id, events }),
  rdpClose: (id: string) => invoke<void>("rdp_close", { id }),
  importPreview: (source: string, token: string | null) => invoke<ImportedHost[]>("import_preview", { source, token }),
  importApply: (hosts: ImportedHost[], rootFolder: string) =>
    invoke<{ added: number; skipped: number; errors: string[] }>("import_apply", { hosts, rootFolder }),
  importKnownHosts: (token: string | null) => invoke<{ added: number; hashed: number; invalid: number }>("import_known_hosts", { token }),
  monitorList: () => invoke<{ checks: MonitorCheck[]; states: CheckState[] }>("monitor_list"),
  monitorSave: (check: MonitorCheck) => invoke<MonitorCheck>("monitor_save", { check }),
  monitorDelete: (id: string) => invoke<void>("monitor_delete", { id }),
  monitorAck: (id: string) => invoke<void>("monitor_ack", { id }),
  monitorRun: (id: string) => invoke<CheckState>("monitor_run", { id }),
  monitorTry: (check: MonitorCheck) => invoke<string>("monitor_try", { check }),
  monitorExport: (token: string) => invoke<void>("monitor_export", { token }),
  configVersions: (hostId: string) => invoke<ConfigVersion[]>("config_versions", { hostId }),
  configRead: (hostId: string, id: string) => invoke<string>("config_read", { hostId, id }),
  configDiff: (hostId: string, a: string, b: string) => invoke<DiffLine[]>("config_diff", { hostId, a, b }),
  configExport: (hostId: string, id: string, token: string) => invoke<void>("config_export", { hostId, id, token }),
  netDrift: (hosts: HostResult[], cidr: string | null) => invoke<DriftReport>("net_drift", { hosts, cidr }),
  hostSetExpectedPorts: (hostId: string, ports: number[]) => invoke<void>("host_set_expected_ports", { hostId, ports }),
  factsList: () => invoke<Record<string, Facts>>("facts_list"),
  factsExport: (token: string) => invoke<void>("facts_export", { token }),
  templatesExportSigned: (token: string, templates: unknown, keyId: string) => invoke<string>("templates_export_signed", { token, templates, keyId }),
  templatesImport: (token: string) => invoke<TemplatesImport>("templates_import", { token }),
  localProfiles: () => invoke<{ id: string; name: string }[]>("local_profiles"),
  localShellOpen: (profileId: string, hostId: string | null, cols: number, rows: number, record: boolean, onEvent: Channel<SessionEvent>) =>
    invoke<string>("local_shell_open", { profileId, hostId, cols, rows, record, onEvent }),
  sessionCapture: (id: string, token: string | null) => invoke<void>("session_capture", { id, token }),
  auditList: (limit: number) => invoke<AuditEntry[]>("audit_list", { limit }),
  auditVerify: () => invoke<AuditVerification>("audit_verify"),
  auditExport: (token: string, keyId: string | null) => invoke<void>("audit_export", { token, keyId }),
  recordingsList: () => invoke<RecordingInfo[]>("recordings_list"),
  recordingRead: (name: string) => invoke<string>("recording_read", { name }),
  recordingDelete: (name: string) => invoke<void>("recording_delete", { name }),
  panelPing: (target: string, intervalMs: number, onEvent: Channel<any>) => invoke<string>("panel_ping", { target, intervalMs, onEvent }),
  panelTail: (hostId: string, path: string, onEvent: Channel<any>) => invoke<string>("panel_tail", { hostId, path, onEvent }),
  sessionAttach: (id: string, onEvent: Channel<SessionEvent>) => invoke<void>("session_attach", { id, onEvent }),

  sftpOpen: (hostId: string, x: ConnectExtras) =>
    invoke<{ id: string; home: string }>("sftp_open", {
      hostId, password: x.password ?? null, accept: x.accept ?? null,
    }),
  /** Explorateur de fichiers (SFTP, SMB, FTPS, NFS) : les opérations passent ensuite par sftp_*. */
  filesOpen: (hostId: string, proto: FileProto, x: ConnectExtras) =>
    invoke<{ id: string; home: string }>("files_open", {
      hostId, proto, password: x.password ?? null, accept: x.accept ?? null,
    }),
  sftpRoots: (id: string) => invoke<string[]>("sftp_roots", { id }),
  sftpList: (id: string, path: string) => invoke<FileEntry[]>("sftp_list", { id, path }),
  sftpMkdir: (id: string, path: string) => invoke<void>("sftp_mkdir", { id, path }),
  sftpRemove: (id: string, path: string, isDir: boolean) => invoke<void>("sftp_remove", { id, path, isDir }),
  sftpRename: (id: string, from: string, to: string) => invoke<void>("sftp_rename", { id, from, to }),
  sftpUpload: (id: string, localPath: string, remoteDir: string, onProgress: Channel<Progress>) =>
    invoke<void>("sftp_upload", { id, localPath, remoteDir, onProgress }),
  sftpDownload: (id: string, remotePath: string, isDir: boolean, localDir: string, onProgress: Channel<Progress>) =>
    invoke<void>("sftp_download", { id, remotePath, isDir, localDir, onProgress }),
  sftpClose: (id: string) => invoke<void>("sftp_close", { id }),

  localList: (path: string) => invoke<FileEntry[]>("local_list", { path }),
  localRoots: () => invoke<string[]>("local_roots"),
  localHome: () => invoke<string>("local_home"),
};

export { Channel };
