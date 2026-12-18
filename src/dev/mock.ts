// Backend simulé pour afficher l'interface dans un navigateur (npm run dev:mock) et pour les tests
// d'interface. Jamais inclus dans l'application : chargé seulement si VITE_MOCK=1.
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import { newHost, type Host, type Inventory, type CredentialSummary } from "../lib/api";

const folderId = "f-1";
const mk = (name: string, address: string, extra: Partial<Host> = {}): Host => ({ ...newHost(folderId), name, address, ...extra });
const inventory: Inventory = {
  folders: [{ id: folderId, name: "Lab", parentId: null }],
  hosts: [
    mk("SRV-AD01", "srv-ad01.lab.local", { protocol: "winrm", machineType: "windows" }),
    mk("web-01", "192.168.1.20", { machineType: "debian", username: "admin" }),
    mk("SW-CORE", "192.168.1.2", { machineType: "cisco", username: "admin" }),
  ],
};
const credentials: CredentialSummary[] = [
  { id: "c-1", name: "admin lab", folderId: null, kind: "password", created: "2026-01-01T00:00:00Z", algorithm: null, fingerprint: null, publicKey: null, hasPassphrase: false, username: "admin" },
];
let unlocked = true;
const MASTER = "test";
let reauthUntil = 0;
const security = { idleMinutes: 15, closeSessionsOnLock: false, lockOnKeyRemoval: false, watchedKeys: [] as any[], require2faUnlock: false };

/** Réponses par commande ; les commandes absentes renvoient null. */
const handlers: Record<string, (a: any) => unknown> = {
  inventory_get: () => structuredClone(inventory),
  host_save: (a) => {
    const i = inventory.hosts.findIndex((h) => h.id === a.host.id);
    if (i >= 0) inventory.hosts[i] = a.host;
    else inventory.hosts.push(a.host);
    return a.host;
  },
  vault_status: () => ({ exists: true, unlocked }),
  vault_unlock: (a) => {
    if (a.password !== MASTER) throw { kind: "badPassword", message: "Mot de passe incorrect", detail: null };
    // A2F au déverrouillage : le coffre reste verrouillé jusqu'au second facteur.
    if (security.require2faUnlock) {
      pendingUnlock = true;
      const usable = factors.filter((f) => !(f.kind === "backup" && f.remaining === 0));
      return { secondFactor: { factors: structuredClone(usable), backupOnly: false, keyAbsent: false, expiresInSecs: 120, lockedUntil: null } };
    }
    unlocked = true;
    return { secondFactor: null };
  },
  vault_lock: () => { unlocked = false; },
  activity_ping: () => null,
  security_get: () => ({ ...security }),
  security_set_idle: (a) => ((security.idleMinutes = a.minutes), { ...security }),
  security_set_close_sessions: (a) => ((security.closeSessionsOnLock = a.enabled), { ...security }),
  vault_verify_master: (a) => {
    if (a.password !== MASTER) throw { kind: "badPassword", message: "Mot de passe incorrect", detail: null };
  },
  vault_list: () => credentials,
  vault_folders: () => [],
  vault_reveal_password: (a) => {
    if (a.master == null && Date.now() > reauthUntil) throw { kind: "reauthRequired", message: "Ressaisissez le mot de passe maître", detail: null };
    if (a.master != null && a.master !== MASTER) throw { kind: "badPassword", message: "Mot de passe incorrect", detail: null };
    if (a.master != null) reauthUntil = Date.now() + 120_000;
    return "s3cret!";
  },
  local_profiles: () => [{ id: "powershell", name: "Windows PowerShell" }],
  known_hosts_list: () => [],
  tunnel_list: () => [],
  monitor_list: () => ({ checks: [], states: [] }),
  facts_list: () => ({}),
  history_list: () => [],
  audit_list: () => [],
  recordings_list: () => [],
  serial_list_ports: () => [],
  net_local_subnets: () => [],
  update_check: () => ({ version: "0.4.1", current: "0.4.0", notes: "Corrections", date: null }),
  laps_read: () => ({ computer: "SRV-AD01", account: "Administrator", password: "Lx9#mP2!vQ7z", expires: "2026-12-31T10:00:00Z", source: "Windows LAPS" }),
  oem_codepage_set: (a) => (a.cp === 0 ? 850 : a.cp),
  app_version: () => ["0.4.0", false],
  files_open: (a) => ({ id: "files-" + a.proto, home: "/" }),
  sftp_roots: () => ["/C$/", "/D$/"],
  sftp_list: (a) =>
    a.path === "/"
      ? [{ name: "C$", path: "/C$", isDir: true, size: 0, modified: null }, { name: "Partage", path: "/Partage", isDir: true, size: 0, modified: null }]
      : [{ name: "Windows", path: a.path.replace(/\/$/, "") + "/Windows", isDir: true, size: 0, modified: null }],
  local_roots: () => ["C:\\"],
  local_list: () => [],
  local_home: () => "C:\\Users\\test",
  net_oui_info: () => "IEEE 2026-01 (38000)",
};

// Double authentification (A2F) : facteurs simulés. TOTP de démonstration : code « 123456 ».
const factors: any[] = [];
const MOCK_TOTP = "123456";
const mockQr = (): boolean[][] =>
  Array.from({ length: 21 }, (_, y) => Array.from({ length: 21 }, (_, x) => {
    const finder = (cx: number, cy: number) => x >= cx && x < cx + 7 && y >= cy && y < cy + 7 && !(x > cx && x < cx + 6 && y > cy && y < cy + 6 && !(x > cx + 1 && x < cx + 5 && y > cy + 1 && y < cy + 5));
    return finder(0, 0) || finder(14, 0) || finder(0, 14) || (x > 7 && y > 7 && (x * 7 + y * 3) % 5 === 0);
  }));
const pendingTotp = new Map<string, string>();
const factorAuth = (a: any) => {
  if (!unlocked) throw { kind: "vaultLocked", message: "Le coffre est verrouillé", detail: null };
  if (a.master !== MASTER) throw { kind: "badPassword", message: "Mot de passe maître incorrect ou coffre corrompu", detail: null };
  const others = factors.filter((f) => f.id !== a.id);
  if (others.length && !a.proof) throw { kind: "invalid", message: "Entrée invalide : vérification par un facteur déjà enrôlé requise", detail: null };
  if (a.proof && (a.proof.kind === "totp" || a.proof.kind === "backup") && a.proof.code !== MOCK_TOTP)
    throw { kind: "invalid", message: "Entrée invalide : code incorrect", detail: null };
};
const addFactor = (kind: string, label: string, extra: any = {}) => {
  const f = { id: crypto.randomUUID(), kind, label, created: new Date().toISOString(), strong: kind === "fido2" || kind === "hello", device: null, remaining: null, ...extra };
  factors.push(f);
  return f;
};
Object.assign(handlers, {
  factors_list: () => {
    if (!unlocked) throw { kind: "vaultLocked", message: "Le coffre est verrouillé", detail: null };
    return structuredClone(factors);
  },
  factors_availability: () => ({ hello: true, fido2: true, fido2Uv: true, devices: [{ vid: 0x1050, pid: 0x0407, serial: null, product: "YubiKey" }], lockedUntil: null }),
  factors_totp_begin: (a: any) => {
    factorAuth(a);
    const id = crypto.randomUUID();
    pendingTotp.set(id, a.label || "Application TOTP");
    return { id, secretBase32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", otpauthUri: "otpauth://totp/ShellDeck:demo?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=ShellDeck", qr: mockQr() };
  },
  factors_totp_confirm: (a: any) => {
    const label = pendingTotp.get(a.id);
    if (!label) throw { kind: "notFound", message: "Introuvable : enrôlement TOTP expiré : recommencez", detail: null };
    if (a.code.replace(/\s/g, "") !== MOCK_TOTP) throw { kind: "invalid", message: "Entrée invalide : code incorrect (vérifiez l'heure du téléphone)", detail: null };
    pendingTotp.delete(a.id);
    return addFactor("totp", label);
  },
  factors_backup_generate: (a: any) => {
    factorAuth(a);
    const i = factors.findIndex((f) => f.kind === "backup");
    if (i >= 0) factors.splice(i, 1);
    addFactor("backup", "Codes de secours", { remaining: 10 });
    return Array.from({ length: 10 }, (_, k) => `ABCDE-${String(10000 + k * 1111).slice(0, 5)}`);
  },
  factors_fido2_enroll: (a: any) => {
    factorAuth(a);
    return addFactor("fido2", a.label || "Clé FIDO2", { device: { vid: 0x1050, pid: 0x0407, serial: null, product: "YubiKey" }, userVerification: a.userVerification ?? true });
  },
  factors_fido2_bind: (a: any) => Object.assign(factors.find((f) => f.id === a.id), { device: a.device }),
  factors_hello_enroll: (a: any) => {
    factorAuth(a);
    return addFactor("hello", a.label || "Windows Hello");
  },
  factors_remove: (a: any) => {
    factorAuth(a);
    const i = factors.findIndex((f) => f.id === a.id);
    if (i < 0) throw { kind: "notFound", message: "Introuvable : facteur", detail: null };
    factors.splice(i, 1);
  },
  factors_verify: (a: any) => {
    const f = a.response.factorId ? factors.find((x) => x.id === a.response.factorId) : factors.find((x) => x.kind === a.response.kind);
    if (!f || ((a.response.kind === "totp" || a.response.kind === "backup") && a.response.code !== MOCK_TOTP))
      throw { kind: "invalid", message: "Entrée invalide : code incorrect", detail: null };
    return { factorId: f.id, kind: f.kind, strong: f.strong };
  },
});

// A2F au déverrouillage et verrouillage au retrait de la clé (unlock2fa.rs, keywatch.rs).
let pendingUnlock = false;
const mockVerifyProof = (proof: any) => {
  if (!factors.length) return;
  if (!proof) throw { kind: "invalid", message: "Entrée invalide : vérification par un facteur enrôlé requise", detail: null };
  if ((proof.kind === "totp" || proof.kind === "backup") && proof.code !== MOCK_TOTP) throw { kind: "invalid", message: "Entrée invalide : code incorrect", detail: null };
};
Object.assign(handlers, {
  vault_unlock_second_factor: (a: any) => {
    if (!pendingUnlock) throw { kind: "other", message: "Demande de déverrouillage expirée : ressaisissez le mot de passe maître.", detail: null };
    const r = a.response;
    if ((r.kind === "totp" || r.kind === "backup") && r.code !== MOCK_TOTP) throw { kind: "invalid", message: "Entrée invalide : code TOTP incorrect ou déjà utilisé", detail: null };
    pendingUnlock = false;
    unlocked = true;
  },
  vault_unlock_cancel: () => {
    pendingUnlock = false;
  },
  security_set_unlock_2fa: (a: any) => {
    if (!unlocked) throw { kind: "vaultLocked", message: "Le coffre est verrouillé", detail: null };
    if (a.master !== MASTER) throw { kind: "badPassword", message: "Mot de passe maître incorrect ou coffre corrompu", detail: null };
    if (a.enabled && !factors.some((f) => f.kind !== "backup")) throw { kind: "other", message: "Enrôlez d'abord un facteur (application TOTP, clé FIDO2 ou Windows Hello).", detail: null };
    if (a.enabled && !factors.some((f) => f.kind === "backup" && f.remaining > 0)) throw { kind: "other", message: "Générez d'abord des codes de secours : ils sont le recours en cas de perte du facteur.", detail: null };
    mockVerifyProof(a.proof);
    security.require2faUnlock = a.enabled;
    return structuredClone(security);
  },
  security_set_key_removal_lock: (a: any) => {
    if (!unlocked) throw { kind: "vaultLocked", message: "Le coffre est verrouillé", detail: null };
    if (a.master !== MASTER) throw { kind: "badPassword", message: "Mot de passe maître incorrect ou coffre corrompu", detail: null };
    const devs = factors.filter((f) => f.kind === "fido2" && f.device).map((f) => f.device);
    if (a.enabled) {
      if (!devs.length) throw { kind: "other", message: "Aucune clé FIDO2 USB associée : enrôlez d'abord une clé dans « Double authentification ».", detail: null };
      mockVerifyProof(a.proof);
      security.watchedKeys = devs;
    }
    security.lockOnKeyRemoval = a.enabled;
    return structuredClone(security);
  },
  keywatch_status: () => ({
    enabled: security.lockOnKeyRemoval,
    active: security.lockOnKeyRemoval && unlocked,
    suspended: false,
    watched: security.watchedKeys.map((key) => ({ key, present: true })),
    enrolled: unlocked ? factors.filter((f) => f.kind === "fido2" && f.device).map((f) => f.device) : null,
    error: null,
  }),
});

// Pont « Agent IA » (agent.rs) : état simulé plausible pour construire l'onglet Agent.
const agentNow = () => new Date().toISOString();
const agentLimits = { hostsPerCall: 1, callsPerMinute: 20, maxOutputBytes: 65536, maxTimeoutSecs: 300, leaseMinutes: 30, approvalTtlSecs: 60 };
const agent = {
  enabled: false,
  leaseUntil: null as string | null,
  alerts: [
    { id: "al-1", time: "2026-12-18T09:12:00Z", kind: "prodAttempt", agent: "hermes", message: "tentative d'accès à l'hôte de production « SRV-AD01 » (refusée)" },
  ] as any[],
  policy: {
    scope: [] as string[], scopeTags: ["agent"], scopeFolders: [] as string[], pinnedProduction: [inventory.hosts[0].id] as string[],
    mode: "readOnly", allowlist: [
      { pattern: "uptime", prefix: false, write: false, interpreter: null },
      { pattern: "systemctl status", prefix: true, write: false, interpreter: null },
      { pattern: "systemctl restart nginx", prefix: false, write: true, interpreter: "raw" },
    ],
    limits: agentLimits, credentialFolder: null as string | null, decoys: [] as string[], runbookSigners: [] as string[],
    readOnlyRunbooks: [] as any[], exposeProdReadonlyFacts: false, savedAt: "2026-12-18T08:00:00Z", effectiveAt: "2026-12-18T08:01:00Z",
  } as any,
  pending: null as any,
  tokens: [
    { id: "tk-1", name: "hermes", fingerprint: "3f9a0c12", created: "2026-12-17T10:00:00Z", lastUsed: "2026-12-18T09:12:00Z", revoked: false, revokedAt: null, bindExe: true, boundExe: "C:\\Program Files\\ShellDeck\\shelldeck-mcp.exe", bound: true },
  ] as any[],
  approvals: [
    {
      id: "ap-1", agent: "hermes", tokenFingerprint: "3f9a0c12", host: "web-01", hostId: inventory.hosts[1].id, tool: "run_command", runbook: null,
      command: "systemctl restart php8.2-fpm", commandVisible: "systemctl restart php8.2-fpm", interpreter: "raw", timeoutSecs: 60,
      created: agentNow(), expires: new Date(Date.now() + 60_000).toISOString(),
      digest: "9c1b6f0e4d2a7b3c8e5f1a2d3c4b5a6978e0f1d2c3b4a5968778695a4b3c2d1e", reinforced: false, findings: [],
    },
    {
      id: "ap-2", agent: "hermes", tokenFingerprint: "3f9a0c12", host: "web-01", hostId: inventory.hosts[1].id, tool: "run_command", runbook: null,
      command: "useradd -m deploy", commandVisible: "useradd -m deploy", interpreter: "raw", timeoutSecs: 60,
      created: agentNow(), expires: new Date(Date.now() + 60_000).toISOString(),
      digest: "1e2d3c4b5a6978e0f1d2c3b4a5968778695a4b3c2d1e9c1b6f0e4d2a7b3c8e5f", reinforced: true, findings: ["création ou modification de compte"],
    },
  ] as any[],
  activity: [
    { id: "ac-1", time: "2026-12-18T09:10:00Z", agent: "hermes", tokenFingerprint: "3f9a0c12", tool: "run_command", host: "web-01", command: "uptime", commandSha256: "a1b2c3", decision: "allowed", reason: null, approverFactor: null, outputSha256: "d4e5f6", durationMs: 412, exitCode: 0 },
    { id: "ac-2", time: "2026-12-18T09:12:00Z", agent: "hermes", tokenFingerprint: "3f9a0c12", tool: "run_command", host: null, command: "hostname", commandSha256: "0a0b0c", decision: "refused", reason: "hôte de production « SRV-AD01 »", approverFactor: null, outputSha256: null, durationMs: 3, exitCode: null },
  ] as any[],
};
const agentAuth = (a: any) => {
  if (a.masterPassword !== MASTER) throw { kind: "badPassword", message: "Mot de passe maître incorrect ou coffre corrompu", detail: null };
  if (!factors.some((f) => f.kind !== "backup"))
    throw { kind: "invalid", message: "Entrée invalide : double authentification requise : enrôlez d'abord un second facteur (application TOTP, clé FIDO2 ou Windows Hello) dans Réglages › Sécurité", detail: null };
  mockVerifyProof(a.factorResponse);
};
const agentStatus = () => ({
  enabled: agent.enabled,
  leaseUntil: agent.enabled ? agent.leaseUntil : null,
  leaseRemainingSecs: agent.enabled && agent.leaseUntil ? Math.max(0, Math.round((Date.parse(agent.leaseUntil) - Date.now()) / 1000)) : null,
  endpoint: agent.enabled ? "\\\\.\\pipe\\shelldeck-agent-0123456789abcdef" : null,
  peers: agent.enabled ? [{ pid: 4242, exe: "C:\\Program Files\\ShellDeck\\shelldeck-mcp.exe", agent: "hermes", lastSeen: agentNow(), calls: 12 }] : [],
  pendingApprovals: agent.approvals.length,
  running: 0,
  alerts: structuredClone(agent.alerts),
  lastCut: null,
  vaultUnlocked: unlocked,
  defaultEndpoint: "\\\\.\\pipe\\shelldeck-agent-0123456789abcdef",
  policy: unlocked ? { state: "ok", mode: agent.policy.mode, scopeCount: agent.policy.scope.length, pendingAt: agent.pending?.effectiveAt ?? null } : { state: "locked", mode: null, scopeCount: 0, pendingAt: null },
  integrity: unlocked ? "ok" : "unknown",
});
const agentRunbooks = () => ({
  runbooks: [
    { name: "service_status", description: "État d'un service systemd", interpreter: "raw", script: "systemctl status {{svc}}", timeoutSecs: 30, params: [{ name: "svc", kind: "string", description: "Nom du service", values: [], pattern: "[a-z0-9@._-]+", maxLength: null }], sha256: "77aa" },
  ],
  signer: "SHA256:mockSignerFingerprint",
  trusted: agent.policy.runbookSigners.includes("SHA256:mockSignerFingerprint"),
  error: null,
});
Object.assign(handlers, {
  agent_status: () => agentStatus(),
  agent_policy_get: () => ({ active: structuredClone(agent.policy), pending: structuredClone(agent.pending), state: "ok" }),
  agent_policy_save: (a: any) => {
    agentAuth(a);
    const p = a.policy;
    if (p.exposeProdReadonlyFacts) throw { kind: "invalid", message: "Entrée invalide : la production reste invisible pour l'agent", detail: null };
    const prod = [...new Set([...agent.policy.pinnedProduction.filter((id: string) => !p.unpin.includes(id)), ...inventory.hosts.filter((h) => h.production).map((h) => h.id)])];
    const scope = [...new Set([...p.hosts, ...inventory.hosts.filter((h) => h.tags.some((t) => p.tags.includes(t))).map((h) => h.id)])].filter((id) => !prod.includes(id) && !p.decoys.includes(id));
    const now = new Date();
    const next = { ...p, scope, scopeTags: p.tags, scopeFolders: p.folders, pinnedProduction: prod, readOnlyRunbooks: p.readOnlyRunbooks.map((name: string) => ({ name, sha256: "77aa" })), savedAt: now.toISOString(), effectiveAt: now.toISOString() };
    const widened = scope.some((id: string) => !agent.policy.scope.includes(id)) || p.mode !== agent.policy.mode;
    if (widened) {
      next.effectiveAt = new Date(now.getTime() + 60_000).toISOString();
      agent.pending = next;
    } else {
      agent.policy = next;
      agent.pending = null;
    }
    return { policy: structuredClone(next), widened, effectiveAt: next.effectiveAt, warnings: factors.some((f) => f.strong) ? [] : ["aucun facteur fort (clé FIDO2, Windows Hello) enrôlé : la politique est protégée par TOTP seul"] };
  },
  agent_policy_cancel_pending: () => {
    const had = agent.pending != null;
    agent.pending = null;
    return had;
  },
  agent_enable: (a: any) => {
    agentAuth(a);
    const minutes = Math.min(Math.max(1, a.leaseMinutes), agent.policy.limits.leaseMinutes);
    agent.enabled = true;
    agent.leaseUntil = new Date(Date.now() + minutes * 60_000).toISOString();
    return agentStatus();
  },
  agent_cut: () => {
    agent.enabled = false;
    agent.approvals = [];
  },
  agent_tokens: () => structuredClone(agent.tokens),
  agent_token_create: (a: any) => {
    agentAuth(a);
    const info = { id: `tk-${agent.tokens.length + 1}`, name: a.name, fingerprint: Math.random().toString(16).slice(2, 10), created: agentNow(), lastUsed: null, revoked: false, revokedAt: null, bindExe: a.bindExe, boundExe: null, bound: false };
    agent.tokens.push(info);
    return { info: structuredClone(info), token: "sdagent_" + "x".repeat(43) };
  },
  agent_token_revoke: (a: any) => {
    const t = agent.tokens.find((x) => x.id === a.id);
    if (!t) throw { kind: "notFound", message: "Introuvable : jeton", detail: null };
    t.revoked = true;
    t.revokedAt = agentNow();
    return structuredClone(t);
  },
  agent_approvals: () => structuredClone(agent.approvals),
  agent_approve: (a: any) => {
    const i = agent.approvals.findIndex((x) => x.id === a.id);
    if (i < 0) throw { kind: "notFound", message: "Introuvable : demande d'approbation (expirée, déjà traitée ou annulée)", detail: null };
    if (agent.approvals[i].reinforced && factors.some((f) => f.strong) && (a.factorResponse?.kind === "totp" || a.factorResponse?.kind === "backup"))
      throw { kind: "invalid", message: "Entrée invalide : approbation renforcée : un facteur fort (clé FIDO2 ou Windows Hello) est exigé", detail: null };
    mockVerifyProof(a.factorResponse);
    const [ap] = agent.approvals.splice(i, 1);
    agent.activity.push({ id: `ac-${Date.now()}`, time: agentNow(), agent: ap.agent, tokenFingerprint: ap.tokenFingerprint, tool: ap.tool, host: ap.host, command: ap.command, commandSha256: "ff00", decision: "approved", reason: null, approverFactor: a.factorResponse?.kind ?? "totp", outputSha256: "00ff", durationMs: 820, exitCode: 0 });
    return ap;
  },
  agent_reject: (a: any) => {
    agent.approvals = agent.approvals.filter((x) => x.id !== a.id);
  },
  agent_activity: (a: any) => structuredClone(agent.activity).reverse().slice(0, a?.limit ?? 200),
  agent_alerts_clear: () => {
    agent.alerts = [];
  },
  agent_inventory_trust: (a: any) => {
    agentAuth(a);
    return "ok";
  },
  agent_runbooks: () => agentRunbooks(),
  agent_runbooks_import: () => agentRunbooks(),
  agent_mcp_snippet: (a: any) => {
    const command = "C:\\Program Files\\ShellDeck\\shelldeck-mcp.exe";
    const args = ["--data-dir", "C:\\Users\\demo\\AppData\\Roaming\\fr.shelldeck.app", "--token-file", "C:\\Users\\<vous>\\.shelldeck\\agent.token"];
    const q = (s: string) => JSON.stringify(s);
    if (a.client === "hermes")
      return { client: "hermes", command, args, found: true, format: "yaml", configFile: "~/.hermes/config.yaml", text: `mcp_servers:\n  shelldeck:\n    command: ${q(command)}\n    args: [${args.map(q).join(", ")}]\n` };
    if (a.client === "codex")
      return { client: "codex", command, args, found: true, format: "toml", configFile: "~/.codex/config.toml", text: `[mcp_servers.shelldeck]\ncommand = ${q(command)}\nargs = [${args.map(q).join(", ")}]\n` };
    return { client: "claude", command, args, found: true, format: "json", configFile: ".mcp.json (projet) ou ~/.claude.json", text: JSON.stringify({ mcpServers: { shelldeck: { type: "stdio", command, args } } }, null, 2) };
  },
});

export function installMock() {
  mockWindows("main");
  mockIPC(
    (cmd, args) => {
      const h = handlers[cmd];
      if (h) return h(args);
      if (cmd.startsWith("plugin:")) return null;
      return null;
    },
    { shouldMockEvents: true },
  );
  (window as any).__mock = { inventory, handlers };
}
