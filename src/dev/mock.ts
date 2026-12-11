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
    unlocked = true;
  },
  vault_lock: () => { unlocked = false; },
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
};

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
