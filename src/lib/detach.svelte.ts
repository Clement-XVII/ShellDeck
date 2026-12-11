// Détachement d'onglets / panneaux terminal dans des fenêtres séparées (façon console Proxmox),
// et rattachement à la fenêtre principale. Les sessions ne sont jamais coupées : la fenêtre qui
// les reprend appelle session_attach (la sortie est redirigée, l'historique récent rejoué).
import { WebviewWindow } from "@tauri-apps/api/webviewWindow";
import { emitTo } from "@tauri-apps/api/event";
import { app, buildGridTab, closePane, closeTab, GRID_MAX, keepSessions, leaves, openGrid, type PaneNode, type Tab } from "./state.svelte";
import { alertBox, confirm } from "./dialogs.svelte";
import { api } from "./api";
import { t } from "./i18n.svelte";

export type TerminalTab = Extract<Tab, { kind: "terminal" }>;

export const DETACH_LABEL_PREFIX = "detached-";

async function openWindow(snap: TerminalTab): Promise<boolean> {
  const label = DETACH_LABEL_PREFIX + snap.id.replace(/[^a-zA-Z0-9-]/g, "");
  // L'onglet est confié au cœur ; la nouvelle fenêtre le récupère grâce à son libellé.
  await api.detachStash(label, snap);
  return new Promise((resolve) => {
    const w = new WebviewWindow(label, {
      url: "index.html",
      title: `${snap.title} — ShellDeck`,
      width: 1100,
      height: 720,
      minWidth: 420,
      minHeight: 260,
      focus: true,
    });
    w.once("tauri://created", () => resolve(true));
    w.once("tauri://error", async (e) => {
      await alertBox(t("Détachement impossible"), String((e as { payload?: unknown }).payload ?? e));
      resolve(false);
    });
  });
}

/**
 * Ouvre une sélection de plus de GRID_MAX machines : première mosaïque dans un onglet, les
 * suivantes directement dans des fenêtres séparées (aucune session n'est ouverte deux fois).
 */
export async function openGridSplit(hostIds: string[], broadcast: boolean, title?: string) {
  const chunks: string[][] = [];
  for (let i = 0; i < hostIds.length; i += GRID_MAX) chunks.push(hostIds.slice(i, i + GRID_MAX));
  if (!chunks.length) return;
  openGrid(chunks[0], broadcast, chunks.length > 1 ? `${title ?? t("Mosaïque")} 1/${chunks.length}` : title);
  for (let i = 1; i < chunks.length; i++) {
    const tab = buildGridTab(chunks[i], broadcast, `${title ?? t("Mosaïque")} ${i + 1}/${chunks.length}`);
    if (tab) await openWindow($state.snapshot(tab) as TerminalTab);
  }
}

/** Ouvre une mosaïque ; au-delà de GRID_MAX machines, demande l'accord puis répartit sur plusieurs fenêtres. */
export async function openMosaic(hostIds: string[], broadcast = true, title?: string) {
  const ids = hostIds.filter((id) => app.inventory.hosts.find((h) => h.id === id)?.protocol !== "serial");
  const n = Math.ceil(ids.length / GRID_MAX);
  if (n > 1 && !(await confirm(
    t("Plus de 16 machines"),
    t("{count} machines : une mosaïque est limitée à {max} panneaux. Ouvrir {n} mosaïques (la première ici, les autres dans des fenêtres séparées) ?", { count: ids.length, max: GRID_MAX, n }),
    false,
    t("Ouvrir {n} mosaïques", { n }),
  ))) return;
  await openGridSplit(ids, broadcast, title);
}

/** Détache tout un onglet (avec sa mosaïque éventuelle) dans sa propre fenêtre. */
export async function detachTab(tabId: string) {
  const t = app.tabs.find((x) => x.id === tabId);
  if (!t || t.kind !== "terminal") return;
  const snap = $state.snapshot(t) as TerminalTab;
  const ids = Object.values(snap.sessions ?? {});
  ids.forEach((id) => keepSessions.add(id));
  if (await openWindow(snap)) closeTab(tabId);
  else ids.forEach((id) => keepSessions.delete(id));
}

/** Détache un seul panneau d'une mosaïque dans sa propre fenêtre. */
export async function detachPane(tab: TerminalTab, paneId: string) {
  const leaf = leaves(tab.root).find((l) => l.id === paneId);
  if (!leaf) return;
  if (leaves(tab.root).length === 1) return detachTab(tab.id);
  const sid = tab.sessions?.[paneId];
  const host = app.inventory.hosts.find((h) => h.id === leaf.hostId);
  const root: PaneNode = { type: "leaf", id: paneId, hostId: leaf.hostId };
  const snap: TerminalTab = {
    id: crypto.randomUUID(),
    kind: "terminal",
    title: host?.name ?? tab.title,
    hostId: leaf.hostId,
    root,
    focusedPane: paneId,
    broadcast: false,
    excluded: [],
    sessions: sid ? { [paneId]: sid } : {},
  };
  if (sid) keepSessions.add(sid);
  if (await openWindow(snap)) {
    if (tab.sessions) delete tab.sessions[paneId];
    closePane(tab, paneId);
  } else if (sid) keepSessions.delete(sid);
}

/** Depuis une fenêtre détachée : renvoie l'onglet dans la fenêtre principale. */
export async function reattach(snap: TerminalTab) {
  Object.values(snap.sessions ?? {}).forEach((id) => keepSessions.add(id));
  await emitTo("main", "tab-reattach", snap);
}

/** Fenêtre principale : accueille un onglet renvoyé par une fenêtre détachée. */
export function receiveTab(snap: TerminalTab) {
  const tab: TerminalTab = { ...snap, id: crypto.randomUUID(), excluded: snap.excluded ?? [] };
  app.tabs.push(tab);
  app.active = tab.id;
}
