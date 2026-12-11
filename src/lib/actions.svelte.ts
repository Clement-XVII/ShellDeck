// Actions partagées (menus contextuels, palette, grille) sur les hôtes et dossiers.
import { api, errMsg, isRemoteExec, newHost, type Folder, type Host, isNetworkDevice } from "./api";
import { app, compareHosts, hostsInFolder, openLive, openSftp, openSystemSsh, openTerminal, refreshInventory, toggleSelected, openRdpTab, goHome } from "./state.svelte";
import { openMosaic } from "./detach.svelte";
import { alertBox, confirm, prompt, ask } from "./dialogs.svelte";
import { openMenu, type MenuItem } from "./menu.svelte";
import { t } from "./i18n.svelte";

/**
 * Clic simple différé : un double-clic annule le clic simple (sinon l'ouverture de la fiche
 * remplace l'élément avant que le double-clic n'arrive).
 */
let clickTimer: ReturnType<typeof setTimeout> | null = null;
export function clickOrDouble(single: () => void, double: () => void, e: MouseEvent) {
  if (clickTimer) clearTimeout(clickTimer);
  clickTimer = null;
  if (e.detail >= 2) {
    double();
    return;
  }
  clickTimer = setTimeout(() => {
    clickTimer = null;
    single();
  }, 230);
}

export function editHost(h: Host) {
  app.editing = structuredClone($state.snapshot(h)) as Host;
  app.page = "hosts";
  goHome();
}

export function createHost(folderId: string | null = null) {
  app.editing = newHost(folderId);
  app.page = "hosts";
  goHome();
}

export async function toggleFavorite(h: Host) {
  try {
    await api.hostSave({ ...($state.snapshot(h) as Host), favorite: !h.favorite });
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Erreur"), errMsg(e));
  }
}

export async function duplicateHost(h: Host) {
  const copy = { ...(structuredClone($state.snapshot(h)) as Host), id: crypto.randomUUID(), name: h.name + t(" (copie)") };
  editHost(copy);
}

export async function deleteHost(h: Host) {
  if (!(await confirm(t("Supprimer l'hôte"), t("Supprimer « {name} » de l'inventaire ?", { name: h.name }), true, t("Supprimer")))) return;
  await api.hostDelete(h.id);
  if (app.editing?.id === h.id) app.editing = null;
  await refreshInventory();
}

export async function createFolder(parentId: string | null) {
  const name = await prompt(t("Nouveau dossier"), t("Nom du dossier"));
  if (!name?.trim()) return;
  try {
    await api.folderSave({ id: crypto.randomUUID(), name: name.trim(), parentId });
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Erreur"), errMsg(e));
  }
}

export async function renameFolder(f: Folder) {
  const name = await prompt(t("Renommer le dossier"), t("Nom"), f.name);
  if (!name?.trim() || name === f.name) return;
  try {
    await api.folderSave({ ...f, name: name.trim() });
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Erreur"), errMsg(e));
  }
}

export async function deleteFolder(f: Folder) {
  const ok = await confirm(
    t("Supprimer le dossier"),
    t("Supprimer « {name} » ? Ses hôtes et sous-dossiers remontent d'un niveau (aucun hôte n'est supprimé).", { name: f.name }),
    true,
    t("Supprimer"),
  );
  if (!ok) return;
  await api.folderDelete(f.id);
  if (app.folderFilter === f.id) app.folderFilter = null;
  await refreshInventory();
}

export async function moveHost(hostId: string, folderId: string | null) {
  const h = app.inventory.hosts.find((x) => x.id === hostId);
  if (!h || h.folderId === folderId) return;
  try {
    await api.hostSave({ ...($state.snapshot(h) as Host), folderId });
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Déplacement impossible"), errMsg(e));
  }
}

/** Dossier visé par une cible de dépôt (un hôte vaut son dossier). */
export function dropFolder(target: string): string | null {
  if (target.startsWith("host:")) return app.inventory.hosts.find((h) => h.id === target.slice(5))?.folderId ?? null;
  return target === "root" ? null : target;
}

/**
 * Dépose un hôte sur une cible : dans un dossier (à la fin) ou avant un autre hôte. L'ordre
 * de tout le dossier est enregistré, ce qui fige la position choisie.
 */
export async function dropHost(hostId: string, target: string) {
  const h = app.inventory.hosts.find((x) => x.id === hostId);
  if (!h) return;
  const folderId = dropFolder(target);
  const before = target.startsWith("host:") ? target.slice(5) : null;
  if (before === hostId) return;
  const siblings = app.inventory.hosts.filter((x) => x.folderId === folderId && x.id !== hostId).sort(compareHosts).map((x) => x.id);
  const i = before ? siblings.indexOf(before) : -1;
  siblings.splice(i < 0 ? siblings.length : i, 0, hostId);
  try {
    await api.hostsReorder(folderId, siblings);
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Déplacement impossible"), errMsg(e));
  }
}

export async function moveFolder(folderId: string, parentId: string | null) {
  const f = app.inventory.folders.find((x) => x.id === folderId);
  if (!f || f.parentId === parentId || f.id === parentId) return;
  try {
    await api.folderSave({ ...f, parentId });
    await refreshInventory();
  } catch (e) {
    await alertBox(t("Déplacement impossible"), errMsg(e));
  }
}

const isWindowsLike = (h: Host) => h.machineType === "windows" || h.machineType === "unknown";

/** Mot de passe administrateur local géré par LAPS (lecture journalisée). */
async function showLaps(h: Host) {
  try {
    const data = await api.lapsRead(h.id);
    await ask({ kind: "laps", host: h.name, data });
  } catch (e) {
    await alertBox(t("Mot de passe LAPS"), errMsg(e));
  }
}

const isWinUi = navigator.userAgent.includes("Windows");
/** Nom du client RDP du système. */
export const systemRdpLabel = () => (isWinUi ? t("Bureau à distance (mstsc)") : t("Bureau à distance (FreeRDP / Remmina)"));

/** Bureau à distance avec le client choisi dans les paramètres. */
export function openRdp(h: Host) {
  if (app.prefs.rdpClient === "system") external(() => api.openRdp(h.id));
  else openRdpTab(h.id);
}

/** Ouverture externe (navigateur, mstsc), avec message d'erreur lisible. */
export async function external(run: () => Promise<string>) {
  try {
    await run();
  } catch (e) {
    await alertBox(t("Ouverture impossible"), errMsg(e));
  }
}

/** Clic droit sur un bouton RDP : les deux clients. */
export function rdpMenu(e: MouseEvent, h: Host) {
  e.preventDefault();
  openMenu(e, [
    { label: t("Bureau à distance (intégré)"), icon: "desktop", action: () => openRdpTab(h.id) },
    { label: systemRdpLabel(), icon: "external", action: () => external(() => api.openRdp(h.id)) },
  ]);
}

export function hostMenu(e: MouseEvent, h: Host) {
  const items: MenuItem[] = [
    { label: t("Ouvrir un terminal"), icon: "terminal", action: () => openTerminal(h.id) },
    { label: t("Ouvrir SFTP"), icon: "files", action: () => openSftp(h.id), disabled: h.protocol !== "ssh" },
    { label: t("Fichiers SMB (partages Windows)"), icon: "files", action: () => openSftp(h.id, "smb"), disabled: isNetworkDevice(h) },
    { label: t("Fichiers FTPS"), icon: "files", action: () => openSftp(h.id, "ftps"), disabled: isNetworkDevice(h) },
    { label: t("Fichiers NFS"), icon: "files", action: () => openSftp(h.id, "nfs"), disabled: isNetworkDevice(h) },
    { label: t("Supervision et processus"), icon: "activity", action: () => openLive(h.id), disabled: !isRemoteExec(h) },
    { label: t("Ouvrir avec OpenSSH système"), icon: "terminal", action: () => openSystemSsh(h.id), disabled: h.protocol !== "ssh" },
    { label: t("Ouvrir l'interface web (HTTPS)"), icon: "files", disabled: h.protocol === "serial", action: () => external(() => api.openWebUi(h.id, true, null)) },
    { label: t("Bureau à distance (intégré)"), icon: "desktop", disabled: h.protocol === "serial", action: () => openRdpTab(h.id) },
    { label: systemRdpLabel(), icon: "external", disabled: h.protocol === "serial", action: () => external(() => api.openRdp(h.id)) },
    { label: t("Mot de passe LAPS"), icon: "key", disabled: !navigator.userAgent.includes("Windows") || !isWindowsLike(h), action: () => showLaps(h) },
    {
      label: t("Réveiller (Wake-on-LAN)"),
      icon: "sun",
      disabled: !h.mac,
      action: async () => {
        try {
          await api.hostWake(h.id);
          await alertBox("Wake-on-LAN", t("Paquet magique envoyé à {mac}. Le poste peut mettre une à deux minutes à démarrer.", { mac: h.mac ?? "" }));
        } catch (e) {
          await alertBox(t("Réveil impossible"), errMsg(e));
        }
      },
    },
    {
      label: app.mosaicSelection.includes(h.id) ? t("Retirer de la mosaïque") : t("Ajouter à la mosaïque"),
      icon: "grid",
      disabled: h.protocol === "serial",
      action: () => {
        const i = app.mosaicSelection.indexOf(h.id);
        if (i >= 0) app.mosaicSelection.splice(i, 1);
        else app.mosaicSelection.push(h.id);
      },
    },
    {
      label: app.selection.includes(h.id) ? t("Retirer de la sélection") : t("Ajouter à la sélection"),
      icon: "layers",
      action: () => toggleSelected(h.id),
    },
    { label: t("Historique des actions"), icon: "history", action: () => { app.page = "mass"; goHome(); app.historyHost = h.id; } },
    "sep",
    { label: t("Modifier"), icon: "edit", action: () => editHost(h) },
    { label: t("Dupliquer"), icon: "copy", action: () => duplicateHost(h) },
    { label: h.favorite ? t("Retirer des favoris") : t("Ajouter aux favoris"), icon: "star", action: () => toggleFavorite(h) },
    "sep",
    { label: t("Supprimer"), icon: "trash", danger: true, action: () => deleteHost(h) },
  ];
  openMenu(e, items);
}

export function folderMenu(e: MouseEvent, f: Folder) {
  openMenu(e, [
    { label: t("Nouvel hôte ici"), icon: "plus", action: () => createHost(f.id) },
    { label: t("Nouveau sous-dossier"), icon: "folder-plus", action: () => createFolder(f.id) },
    "sep",
    {
      label: t("Sélectionner pour une action de masse"),
      icon: "layers",
      action: () => {
        hostsInFolder(f.id).forEach((id) => toggleSelected(id, true));
        app.page = "mass";
        goHome();
      },
    },
    { label: t("Ouvrir en mosaïque + diffusion"), icon: "grid", action: () => openMosaic(hostsInFolder(f.id)) },
    "sep",
    { label: t("Renommer"), icon: "edit", action: () => renameFolder(f) },
    { label: t("Supprimer le dossier"), icon: "trash", danger: true, action: () => deleteFolder(f) },
  ]);
}
