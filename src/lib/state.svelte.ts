// État global de l'interface (runes Svelte 5).
import { api, type CredentialSummary, type Host, type Inventory, type VaultFolder, type FileProto } from "./api";
import { t } from "./i18n.svelte";
import type { UiInterp } from "./winscripts";

export type PaneNode =
  | { type: "leaf"; id: string; hostId: string; /** Restauré au démarrage : connexion à la demande (Entrée). */ deferred?: boolean }
  | { type: "split"; id: string; dir: "row" | "column"; a: PaneNode; b: PaneNode; ratio?: number };

export type Tab =
  | {
      id: string; kind: "terminal"; title: string; hostId: string; root: PaneNode; focusedPane: string;
      /** Diffusion de la frappe à tous les panneaux de l'onglet (façon MobaXterm). */
      broadcast: boolean;
      /** Panneaux exclus de la diffusion. */
      excluded: string[];
      /** Session ouverte par panneau (id de panneau → id de session) : sert au détachement. */
      sessions?: Record<string, string>;
    }
  | { id: string; kind: "sftp"; title: string; hostId: string; proto?: FileProto }
  | { id: string; kind: "live"; title: string; hostId: string }
  | { id: string; kind: "rdp"; title: string; hostId: string }
  /** Accueil supplémentaire (comme un nouvel onglet de navigateur) : sa propre page. */
  | { id: string; kind: "home"; title: string; page: Page };

/** Règle de coloration (F18). */
export interface HighlightRule { pattern: string; color: string; enabled: boolean }
/** Extrait de commande (F18) : global, ou limité à un type de machine / un hôte. */
export interface Snippet { id: string; name: string; text: string; machineType: string; hostId: string; enter: boolean }

export const defaultHighlightRules = (): HighlightRule[] => [
  { pattern: "(?<![\\wÀ-ÿ])(error|erreur|failed|échec|denied|refusé|critical|fatal)(?![\\wÀ-ÿ])", color: "#f85149", enabled: true },
  { pattern: "(?<![\\wÀ-ÿ])(warn(ing)?|avertissement|attention)(?![\\wÀ-ÿ])", color: "#d29922", enabled: true },
  { pattern: "(?<![\\wÀ-ÿ])(ok|success|succès|up|connected)(?![\\wÀ-ÿ])", color: "#3fb950", enabled: false },
];

export interface MassTemplate { id: string; label: string; interp: UiInterp; script: string; timeoutSecs: number }
/** Bouton personnel de la page Actions de masse : charge un modèle (et peut le lancer). */
export interface MassButton { id: string; label: string; templateId: string; run: boolean }

export type Page = "hosts" | "mosaic" | "mass" | "network" | "tunnels" | "status" | "fleet" | "audit" | "vault" | "knownHosts" | "settings" | "agent";

function loadPref<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem("shelldeck." + key);
    return v === null ? fallback : (JSON.parse(v) as T);
  } catch {
    return fallback;
  }
}
export function savePref(key: string, value: unknown) {
  try {
    localStorage.setItem("shelldeck." + key, JSON.stringify(value));
  } catch {
    /* stockage indisponible : préférence non conservée */
  }
}

export const app = $state({
  inventory: { folders: [], hosts: [] } as Inventory,
  vault: { exists: false, unlocked: false },
  credentials: [] as CredentialSummary[],
  vaultFolders: [] as VaultFolder[],
  tabs: [] as Tab[],
  /** "home" ou l'id d'un onglet */
  active: "home",
  page: "hosts" as Page,
  /** hôte en cours d'édition (copie de travail) */
  editing: null as Host | null,
  /** dossier filtré dans la grille (null = tous) */
  folderFilter: null as string | null,
  search: "",
  paletteOpen: false,
  csvOpen: false,
  importToolsOpen: false,
  /** Import depuis Active Directory. */
  adOpen: false,
  /** Hôtes cochés pour les actions de masse. */
  selection: [] as string[],
  selecting: false,
  /** Filtre d'hôte demandé pour l'onglet Historique des actions de masse. */
  historyHost: null as string | null,
  /** Hôtes choisis dans la page Mosaïque. */
  mosaicSelection: [] as string[],
  /** Modèles de commandes personnels (actions de masse). */
  massTemplates: loadPref<MassTemplate[]>("massTemplates", []),
  /** Mosaïques enregistrées (nom + hôtes). */
  mosaics: loadPref<{ name: string; hostIds: string[]; broadcast: boolean }[]>("mosaics", []),
  /** Interface verrouillée après inactivité (déverrouillage par mot de passe maître). */
  locked: false,
  /** Panneau d'aide (F1). */
  helpOpen: false,
  /** Version plus récente disponible (vérification au démarrage ou dans les paramètres). */
  update: null as import("./api").UpdateInfo | null,
  collapsed: loadPref<Record<string, boolean>>("collapsed", {}),
  /** Sections repliées dans la vue « Tous les hôtes » (indépendant de l'arborescence). */
  gridCollapsed: loadPref<Record<string, boolean>>("gridCollapsed", {}),
  prefs: {
    theme: loadPref<"dark" | "light">("theme", "dark"),
    fontSize: loadPref<number>("fontSize", 14),
    autoLockMinutes: loadPref<number>("autoLockMinutes", 15),
    copyOnSelect: loadPref<boolean>("copyOnSelect", true),
    parallel: loadPref<number>("parallel", 10),
    lockUi: loadPref<boolean>("lockUi", true),
    /** Vérification de l'état des hôtes : intervalle (s, 0 = désactivée) et délai par sonde. */
    statusInterval: loadPref<number>("statusInterval", 60),
    statusTimeoutMs: loadPref<number>("statusTimeoutMs", 1000),
    /** Vue « Tous les hôtes » regroupée par dossier. */
    groupByFolder: loadPref<boolean>("groupByFolder", true),
    /** Actions de masse : arrêt après N échecs d'authentification consécutifs (0 = jamais). */
    maxAuthFailures: loadPref<number>("maxAuthFailures", 3),
    /** Journal des actions : sortie journalisée (8 Ko max) et masquage des secrets. */
    historyLogOutput: loadPref<boolean>("historyLogOutput", true),
    historyRedact: loadPref<boolean>("historyRedact", true),
    /** Page de code des sorties Windows non UTF-8 (0 = celle de ce poste). */
    oemCodepage: loadPref<number>("oemCodepage", 0),
    /** Bureau à distance des boutons : client intégré ou client du système (mstsc, FreeRDP / Remmina). */
    rdpClient: loadPref<"builtin" | "system">("rdpClient", "builtin"),
    /** Mise à jour automatique : manifeste latest.json (HTTPS) et vérification au démarrage. */
    updateUrl: loadPref<string>("updateUrl", ""),
    updateAuto: loadPref<boolean>("updateAuto", true),
    /** Enregistrement des sessions (asciicast), désactivé par défaut. */
    recordSessions: loadPref<boolean>("recordSessions", false),
    /** Langue de l'interface (F18). */
    lang: loadPref<"fr" | "en">("lang", "fr"),
    /** Rouvrir les onglets au démarrage, sans reconnexion automatique. */
    restoreTabs: loadPref<boolean>("restoreTabs", true),
    highlightRules: loadPref<HighlightRule[]>("highlightRules", defaultHighlightRules()),
    snippets: loadPref<Snippet[]>("snippets", []),
    /** Raccourci « coller un mot de passe du coffre » dans le terminal. */
    pasteSecretShortcut: loadPref<string>("pasteSecretShortcut", "Ctrl+Shift+P"),
    /** Boutons de la barre des actions de masse : onglets masqués et ordre. */
    massHiddenTabs: loadPref<string[]>("massHiddenTabs", []),
    /** Boutons personnels de la barre des actions de masse (raccourcis vers un modèle). */
    massButtons: loadPref<MassButton[]>("massButtons", []),
  },
});

export function toggleSelected(id: string, on?: boolean) {
  const has = app.selection.includes(id);
  const want = on ?? !has;
  if (want && !has) app.selection.push(id);
  if (!want && has) app.selection.splice(app.selection.indexOf(id), 1);
}

/** Hôtes d'un dossier et de ses sous-dossiers. */
export function hostsInFolder(folderId: string): string[] {
  const inSub = (fid: string | null) => {
    let cur = fid;
    let guard = 0;
    while (cur && guard++ < 32) {
      if (cur === folderId) return true;
      cur = app.inventory.folders.find((f) => f.id === cur)?.parentId ?? null;
    }
    return false;
  };
  return app.inventory.hosts.filter((h) => inSub(h.folderId)).map((h) => h.id);
}

/** Nombre maximal de panneaux par mosaïque (au-delà : une fenêtre de plus). */
export const GRID_MAX = 16;

/** Disposition équilibrée de panneaux existants (identifiants conservés : aucun terminal n'est démonté). */
export function gridLayout(list: { id: string; hostId: string; deferred?: boolean }[], dir: "row" | "column" = "row"): PaneNode {
  if (list.length === 1) return { type: "leaf", id: list[0].id, hostId: list[0].hostId, deferred: list[0].deferred };
  const k = Math.ceil(list.length / 2);
  const next = dir === "row" ? "column" : "row";
  return { type: "split", id: uid(), dir, ratio: k / list.length, a: gridLayout(list.slice(0, k), next), b: gridLayout(list.slice(k), next) };
}

/** Onglet mosaïque (non ajouté à la fenêtre). */
export function buildGridTab(hostIds: string[], broadcast = true, title?: string): Extract<Tab, { kind: "terminal" }> | null {
  const ids = hostIds.filter((id) => hostById(id)?.protocol !== "serial").slice(0, GRID_MAX);
  if (!ids.length) return null;
  const root = gridLayout(ids.map((hostId) => ({ id: uid(), hostId })));
  return {
    id: uid(), kind: "terminal", title: title ?? `Mosaïque (${ids.length})`, hostId: ids[0], root,
    focusedPane: leaves(root)[0].id, broadcast, excluded: [],
  };
}

/** Ouvre plusieurs hôtes en mosaïque dans un seul onglet, diffusion activée. */
export function openGrid(hostIds: string[], broadcast = true, title?: string) {
  const tab = buildGridTab(hostIds, broadcast, title);
  if (!tab) return;
  app.tabs.push(tab);
  app.active = tab.id;
}

/** Ajoute un panneau à une mosaïque ouverte et rééquilibre la disposition. */
export function addPaneToGrid(tab: Tab, hostId: string): boolean {
  if (tab.kind !== "terminal") return false;
  const ls = leafList(tab.root);
  if (ls.length >= GRID_MAX) return false;
  const fresh = { id: uid(), hostId };
  tab.root = gridLayout([...ls, fresh]);
  tab.focusedPane = fresh.id;
  if (ls.length === 1 || /^(Mosaïque|Mosaic) \(/.test(tab.title)) tab.title = t("Mosaïque ({n})", { n: ls.length + 1 });
  return true;
}

function leafList(n: PaneNode): { id: string; hostId: string; deferred?: boolean }[] {
  return n.type === "leaf" ? [{ id: n.id, hostId: n.hostId, deferred: n.deferred }] : [...leafList(n.a), ...leafList(n.b)];
}

export async function refreshInventory() {
  app.inventory = await api.inventoryGet();
}

export async function refreshVault() {
  app.vault = await api.vaultStatus();
  app.credentials = app.vault.unlocked ? await api.vaultList() : [];
  app.vaultFolders = app.vault.unlocked ? await api.vaultFolders().catch(() => []) : [];
}

/** Icônes de rôle proposées pour un hôte. */
export const HOST_ICONS: [string, string][] = [
  ["server", "Serveur"], ["backup", "Sauvegarde"], ["database", "Base de données"], ["nas", "NAS / stockage"],
  ["virtual", "Hyperviseur / VM"], ["cloud", "Cloud"], ["mail", "Messagerie"], ["globe", "Serveur web"],
  ["unknown", "Poste fixe"], ["laptop", "Portable"], ["printer", "Imprimante"], ["phone", "Téléphone"],
  ["camera", "Caméra"], ["router", "Routeur"], ["firewall", "Pare-feu"], ["switch", "Switch"],
  ["wifi", "Borne Wi-Fi"], ["plc", "Automate"], ["iot", "Objet connecté"], ["power", "Onduleur"],
];
/** Icône affichée : rôle choisi, sinon type de machine. */
export function hostIcon(h: { icon?: string; machineType: string } | undefined): string {
  return h?.icon || h?.machineType || "unknown";
}

/** Ordre d'affichage : position manuelle d'abord, puis alphabétique. */
export function compareHosts(a: Host, b: Host): number {
  const oa = a.order ?? Number.MAX_SAFE_INTEGER;
  const ob = b.order ?? Number.MAX_SAFE_INTEGER;
  return oa - ob || a.name.localeCompare(b.name);
}

export function hostById(id: string | null | undefined): Host | undefined {
  return id ? app.inventory.hosts.find((h) => h.id === id) : undefined;
}

const uid = () => crypto.randomUUID();

export function openTerminal(hostId: string) {
  const host = hostById(hostId);
  if (!host) return;
  const leaf: PaneNode = { type: "leaf", id: uid(), hostId };
  const tab: Tab = { id: uid(), kind: "terminal", title: host.name, hostId, root: leaf, focusedPane: leaf.id, broadcast: false, excluded: [] };
  app.tabs.push(tab);
  app.active = tab.id;
}

/** Explorateur de fichiers (SFTP par défaut, ou SMB, FTPS, NFS). */
export function openSftp(hostId: string, proto: FileProto = "sftp") {
  const host = hostById(hostId);
  if (!host) return;
  const title = proto === "sftp" ? host.name : `${host.name} (${proto.toUpperCase()})`;
  const tab: Tab = { id: uid(), kind: "sftp", title, hostId, proto };
  app.tabs.push(tab);
  app.active = tab.id;
}

/** Supervision en direct d'un hôte (onglet réutilisé s'il est déjà ouvert). */
export function openLive(hostId: string) {
  const host = hostById(hostId);
  if (!host) return;
  const open = app.tabs.find((t) => t.kind === "live" && t.hostId === hostId);
  if (open) {
    app.active = open.id;
    return;
  }
  const tab: Tab = { id: uid(), kind: "live", title: host.name, hostId };
  app.tabs.push(tab);
  app.active = tab.id;
}

/** Bureau à distance intégré (onglet réutilisé s'il est déjà ouvert). */
export function openRdpTab(hostId: string) {
  const host = hostById(hostId);
  if (!host) return;
  const open = app.tabs.find((t) => t.kind === "rdp" && t.hostId === hostId);
  if (open) {
    app.active = open.id;
    return;
  }
  const tab: Tab = { id: uid(), kind: "rdp", title: host.name, hostId };
  app.tabs.push(tab);
  app.active = tab.id;
}

/** Vrai pour l'accueil fixe et les onglets d'accueil supplémentaires. */
export function isHomeTab(id: string): boolean {
  return id === "home" || app.tabs.some((t) => t.id === id && t.kind === "home");
}
/** Un onglet d'accueil est affiché. */
export function onHome(): boolean {
  return isHomeTab(app.active);
}
/** Affiche les pages d'accueil : reste sur l'onglet d'accueil courant s'il y en a un d'actif. */
export function goHome() {
  if (!onHome()) app.active = "home";
}
/** Nouvel onglet d'accueil (Ctrl+T). */
export function newHomeTab(page: Page = "hosts") {
  const tab: Tab = { id: uid(), kind: "home", title: "", page };
  app.tabs.push(tab);
  app.active = tab.id;
}
/** Libellés des pages (clés françaises, traduites à l'affichage). */
export const PAGE_LABELS: Record<Page, string> = {
  hosts: "Hôtes", mosaic: "Mosaïque", mass: "Actions de masse", network: "Réseau", tunnels: "Tunnels", status: "Statut",
  fleet: "Parc", audit: "Audit", vault: "Coffre", knownHosts: "Clés d'hôte", settings: "Paramètres", agent: "Agent IA",
};
/** Filtre pré-rempli à la prochaine ouverture de la page Audit (lien depuis la page Agent). */
export const auditPrefill = $state({ text: "" });

export function closeTab(id: string) {
  const i = app.tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  app.tabs.splice(i, 1);
  if (app.active === id) {
    app.active = app.tabs[Math.min(i, app.tabs.length - 1)]?.id ?? "home";
  }
}

export function splitPane(tab: Tab, paneId: string, dir: "row" | "column") {
  if (tab.kind !== "terminal") return;
  const replace = (n: PaneNode): PaneNode => {
    if (n.type === "leaf") {
      if (n.id !== paneId) return n;
      const fresh: PaneNode = { type: "leaf", id: uid(), hostId: n.hostId };
      tab.focusedPane = fresh.id;
      return { type: "split", id: uid(), dir, a: n, b: fresh };
    }
    return { ...n, a: replace(n.a), b: replace(n.b) };
  };
  tab.root = replace(tab.root);
}

export function closePane(tab: Tab, paneId: string) {
  if (tab.kind !== "terminal") return;
  if (tab.root.type === "leaf") {
    closeTab(tab.id);
    return;
  }
  const remove = (n: PaneNode): PaneNode => {
    if (n.type === "leaf") return n;
    if (n.a.type === "leaf" && n.a.id === paneId) return n.b;
    if (n.b.type === "leaf" && n.b.id === paneId) return n.a;
    return { ...n, a: remove(n.a), b: remove(n.b) };
  };
  tab.root = remove(tab.root);
  const first = leaves(tab.root)[0];
  if (first && !leaves(tab.root).some((l) => l.id === tab.focusedPane)) tab.focusedPane = first.id;
}

export interface LeafRect { id: string; hostId: string; deferred?: boolean; x: number; y: number; w: number; h: number }

export function leaves(n: PaneNode): { id: string; hostId: string }[] {
  return n.type === "leaf" ? [{ id: n.id, hostId: n.hostId }] : [...leaves(n.a), ...leaves(n.b)];
}

/** Positions (en %) de chaque panneau : permet de garder les terminaux montés lors d'un split. */
export function layoutRects(n: PaneNode, x = 0, y = 0, w = 100, h = 100): LeafRect[] {
  if (n.type === "leaf") return [{ id: n.id, hostId: n.hostId, deferred: n.deferred, x, y, w, h }];
  const r = n.ratio ?? 0.5;
  if (n.dir === "row") {
    return [...layoutRects(n.a, x, y, w * r, h), ...layoutRects(n.b, x + w * r, y, w * (1 - r), h)];
  }
  return [...layoutRects(n.a, x, y, w, h * r), ...layoutRects(n.b, x, y + h * r, w, h * (1 - r))];
}

/** Chemin lisible d'un dossier : « Site A / Bâtiment A ». */
export function folderPath(id: string | null): string {
  const parts: string[] = [];
  let cur = id;
  let guard = 0;
  while (cur && guard++ < 32) {
    const f = app.inventory.folders.find((x) => x.id === cur);
    if (!f) break;
    parts.unshift(f.name);
    cur = f.parentId;
  }
  return parts.join(" / ");
}

export function matchesSearch(h: Host, q: string): boolean {
  if (!q.trim()) return true;
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  const hay = [h.name, h.address, h.username ?? "", ...h.tags.map((t) => "#" + t), ...h.tags, folderPath(h.folderId)]
    .join(" ")
    .toLowerCase();
  return terms.every((t) => hay.includes(t));
}

/** Préférences d'interface incluses dans la sauvegarde complète. */
export function collectUiPrefs() {
  return $state.snapshot({ ...app.prefs, mosaics: app.mosaics, collapsed: app.collapsed, gridCollapsed: app.gridCollapsed, massTemplates: app.massTemplates });
}

/** Réapplique les préférences d'une sauvegarde (valeurs absentes ou invalides ignorées). */
export function applyUiPrefs(p: any) {
  if (!p || typeof p !== "object") return;
  const prefs = app.prefs as Record<string, unknown>;
  for (const k of Object.keys(app.prefs)) {
    if (k in p && typeof p[k] === typeof prefs[k]) {
      prefs[k] = p[k];
      savePref(k, p[k]);
    }
  }
  if (Array.isArray(p.mosaics)) {
    app.mosaics = p.mosaics;
    savePref("mosaics", app.mosaics);
  }
  mergeMassTemplates(p.massTemplates);
  if (p.gridCollapsed && typeof p.gridCollapsed === "object") {
    app.gridCollapsed = p.gridCollapsed;
    savePref("gridCollapsed", app.gridCollapsed);
  }
  if (p.collapsed && typeof p.collapsed === "object") {
    app.collapsed = p.collapsed;
    savePref("collapsed", app.collapsed);
  }
}

/** Fusionne des modèles de commandes (même identifiant : la version importée l'emporte). */
export function mergeMassTemplates(list: unknown) {
  if (!Array.isArray(list)) return;
  for (const t of list as MassTemplate[]) {
    if (!t || typeof t.label !== "string" || typeof t.script !== "string") continue;
    const tpl: MassTemplate = {
      id: typeof t.id === "string" ? t.id : crypto.randomUUID(),
      label: t.label,
      interp: (["pwsh", "powershell", "raw", "cmd"] as const).includes(t.interp) ? t.interp : "pwsh",
      script: t.script,
      timeoutSecs: Number(t.timeoutSecs) > 0 ? Number(t.timeoutSecs) : 120,
    };
    const i = app.massTemplates.findIndex((x) => x.id === tpl.id);
    if (i >= 0) app.massTemplates[i] = tpl;
    else app.massTemplates.push(tpl);
  }
  savePref("massTemplates", app.massTemplates);
}

/** Sessions à ne pas fermer à la destruction de leur panneau (transférées vers une autre fenêtre). */
export const keepSessions = new Set<string>();

/** Mots de passe associés à un hôte : mot de passe de secours, choix individuels et dossiers du coffre. */
export function linkedSecretIds(h: Host | undefined): Set<string> {
  const ids = new Set<string>();
  if (!h) return ids;
  if (h.passwordId) ids.add(h.passwordId);
  (h.pasteSecretIds ?? []).forEach((id) => ids.add(id));
  const folders = new Set(h.pasteFolderIds ?? []);
  for (const c of app.credentials) if (c.folderId && folders.has(c.folderId)) ids.add(c.id);
  return ids;
}

// ── Shells locaux (F1) : pseudo-hôtes « local:<profil> » et « sshsys:<hôte> » ──
export interface ShellProfileInfo { id: string; name: string }
export const shells = $state({ profiles: [] as ShellProfileInfo[] });

export async function refreshShellProfiles() {
  shells.profiles = await api.localProfiles().catch(() => []);
}

/** Vrai pour un panneau de shell local (ou OpenSSH système), pas un hôte de l'inventaire. */
export function isLocalPseudo(hostId: string): boolean {
  return hostId.startsWith("local:") || hostId.startsWith("sshsys:");
}

/** Nom affiché d'un hôte ou d'un pseudo-hôte. */
export function displayName(hostId: string): string {
  if (isPanel(hostId)) return panelInfo(hostId).title;
  if (hostId.startsWith("local:")) return shells.profiles.find((p) => p.id === hostId.slice(6))?.name ?? "Shell local";
  if (hostId.startsWith("sshsys:")) return `${hostById(hostId.slice(7))?.name ?? "?"} (OpenSSH)`;
  return hostById(hostId)?.name ?? "?";
}

function openPseudo(hostId: string) {
  const leaf: PaneNode = { type: "leaf", id: uid(), hostId };
  const tab: Tab = { id: uid(), kind: "terminal", title: displayName(hostId), hostId, root: leaf, focusedPane: leaf.id, broadcast: false, excluded: [] };
  app.tabs.push(tab);
  app.active = tab.id;
}

export function openLocalShell(profileId: string) {
  openPseudo(`local:${profileId}`);
}

/** « Ouvrir avec OpenSSH système » : clés FIDO, certificats, équipements que russh ne gère pas. */
export function openSystemSsh(hostId: string) {
  openPseudo(`sshsys:${hostId}`);
}

// ── Panneaux non-terminal de mosaïque (F3) : « ping:<cible> », « check:<id> », « tail:<hôte>:<chemin b64> » ──
export type PanelInfo =
  | { kind: "ping"; target: string; title: string }
  | { kind: "check"; checkId: string; title: string }
  | { kind: "tail"; hostId: string; path: string; title: string }
  | { kind: "none"; title: string };

const b64e = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const b64d = (s: string) => new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));

export const panelId = {
  ping: (target: string) => `ping:${target.trim()}`,
  check: (checkId: string) => `check:${checkId}`,
  tail: (hostId: string, path: string) => `tail:${hostId}:${b64e(path)}`,
};

export function isPanel(id: string): boolean {
  return id.startsWith("ping:") || id.startsWith("check:") || id.startsWith("tail:");
}

export function panelInfo(id: string): PanelInfo {
  if (id.startsWith("ping:")) return { kind: "ping", target: id.slice(5), title: `Ping ${id.slice(5)}` };
  if (id.startsWith("check:")) return { kind: "check", checkId: id.slice(6), title: "Statut" };
  if (id.startsWith("tail:")) {
    const [hostId, enc] = [id.slice(5, 41), id.slice(42)];
    let path = "";
    try {
      path = b64d(enc);
    } catch {
      /* identifiant altéré */
    }
    return { kind: "tail", hostId, path, title: `${hostById(hostId)?.name ?? "?"} : ${path}` };
  }
  return { kind: "none", title: "?" };
}

// ── Restauration des onglets (F18) ──
type SavedTab = { kind: "terminal"; title: string; hostId: string; root: PaneNode } | { kind: "sftp"; title: string; hostId: string };

/** Onglets à rouvrir au prochain démarrage (sans les sessions). */
export function saveOpenTabs() {
  if (!app.prefs.restoreTabs) return;
  const strip = (n: PaneNode): PaneNode =>
    n.type === "leaf" ? { type: "leaf", id: n.id, hostId: n.hostId } : { ...n, a: strip(n.a), b: strip(n.b) };
  // SFTP et panneaux (ping, suivi de journal) se connectent dès leur ouverture : non restaurés.
  const list: SavedTab[] = app.tabs
    .filter((t): t is Extract<Tab, { kind: "terminal" }> => t.kind === "terminal" && !leaves(t.root).some((l) => isPanel(l.hostId)))
    .map((t) => ({ kind: "terminal", title: t.title, hostId: t.hostId, root: strip($state.snapshot(t.root) as PaneNode) }));
  savePref("openTabs", list);
}

/** Rouvre les onglets de la session précédente : les terminaux attendent Entrée pour se connecter. */
export function restoreOpenTabs() {
  if (!app.prefs.restoreTabs || app.tabs.length) return;
  const list = loadPref<SavedTab[]>("openTabs", []);
  const defer = (n: PaneNode): PaneNode =>
    n.type === "leaf" ? { type: "leaf", id: uid(), hostId: n.hostId, deferred: true } : { ...n, id: uid(), a: defer(n.a), b: defer(n.b) };
  for (const s of list.slice(0, 30)) {
    if (s.kind === "terminal") {
      const root = defer(s.root);
      app.tabs.push({ id: uid(), kind: "terminal", title: s.title, hostId: s.hostId, root, focusedPane: leaves(root)[0].id, broadcast: false, excluded: [] });
    } else {
      app.tabs.push({ id: uid(), kind: "sftp", title: s.title, hostId: s.hostId });
    }
  }
}
