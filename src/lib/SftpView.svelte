<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { api, Channel, errMsg, type FileEntry, type FileProto, type Progress } from "./api";
  import { app, hostById } from "./state.svelte";
  import { t } from "./i18n.svelte";
  import { confirm, prompt, withConnectPrompts, alertBox } from "./dialogs.svelte";
  import Icon from "./Icon.svelte";
  import { dnd, startDrag, wasDragging } from "./dnd.svelte";

  let { hostId, proto = "sftp", visible }: { hostId: string; proto?: FileProto; visible: boolean } = $props();
  const host = $derived(hostById(hostId));

  let sftpId: string | null = $state(null);
  let status = $state<"connecting" | "ready" | "error">("connecting");
  let error = $state("");

  let localPath = $state("");
  let localEntries: FileEntry[] = $state([]);
  let localSel: FileEntry | null = $state(null);
  let roots: string[] = $state([]);

  let remotePath = $state("");
  let remoteEntries: FileEntry[] = $state([]);
  let remoteSel: FileEntry | null = $state(null);
  /** Lecteurs (Windows) ou points de montage (Linux) du serveur. */
  let remoteRoots: string[] = $state([]);
  let remoteBox = $state<HTMLElement>();
  let localBox = $state<HTMLElement>();

  type Job = { id: number; label: string; dir: "up" | "down"; p: Progress | null; error: string | null; done: boolean };
  let jobs: Job[] = $state([]);
  let jobSeq = 0;
  let unlistenDrop: (() => void) | null = null;

  const isWinLocal = navigator.userAgent.includes("Windows");
  const localSep = isWinLocal ? "\\" : "/";

  function localJoin(dir: string, name: string) {
    return dir.endsWith("\\") || dir.endsWith("/") ? dir + name : dir + localSep + name;
  }
  function localParent(p: string): string {
    const trimmed = p.replace(/[\\/]+$/, "");
    const i = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
    if (i < 0) return p;
    const parent = trimmed.slice(0, i + 1);
    return /^[A-Za-z]:$/.test(parent) ? parent + "\\" : parent;
  }
  function remoteParent(p: string): string {
    const t = p.replace(/\/+$/, "");
    // Serveur Windows : on ne remonte pas au-dessus de la racine du lecteur (/C:/).
    if (/^\/[A-Za-z]:$/.test(t)) return t + "/";
    const i = t.lastIndexOf("/");
    if (i <= 0) return "/";
    const parent = t.slice(0, i);
    return /^\/[A-Za-z]:$/.test(parent) ? parent + "/" : parent;
  }
  function remoteJoin(dir: string, name: string) {
    return dir.endsWith("/") ? dir + name : dir + "/" + name;
  }
  function fmtSize(n: number) {
    if (n < 1024) return t("{n} o", { n });
    const u = [t("Ko"), t("Mo"), t("Go"), t("To")];
    let i = -1;
    do {
      n /= 1024;
      i++;
    } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n < 10 ? 1 : 0) + " " + u[i];
  }
  function fmtDate(s: number | null) {
    return s ? new Date(s * 1000).toLocaleString(app.prefs.lang === "en" ? "en-GB" : "fr-FR", { dateStyle: "short", timeStyle: "short" }) : "";
  }

  async function loadLocal(p: string) {
    try {
      localEntries = await api.localList(p);
      localPath = p;
      localSel = null;
    } catch (e) {
      await alertBox(t("Dossier local"), errMsg(e));
    }
  }
  async function loadRemote(p: string) {
    if (!sftpId) return;
    try {
      remoteEntries = await api.sftpList(sftpId, p);
      remotePath = p;
      remoteSel = null;
    } catch (e) {
      await alertBox(t("Dossier distant"), errMsg(e));
    }
  }

  async function connect() {
    if (!host) return;
    status = "connecting";
    error = "";
    try {
      const who = proto === "smb" && host.files?.smbUser?.trim() ? { ...host, username: host.files.smbUser.trim() } : host;
      const r = await withConnectPrompts(who, (x) => api.filesOpen(hostId, proto, x));
      sftpId = r.id;
      status = "ready";
      await loadRemote(r.home);
      remoteRoots = await api.sftpRoots(r.id).catch(() => []);
    } catch (e) {
      status = "error";
      error = errMsg(e);
    }
  }

  function startJob(label: string, dir: "up" | "down", run: (ch: Channel<Progress>) => Promise<void>) {
    const job: Job = { id: ++jobSeq, label, dir, p: null, error: null, done: false };
    jobs.unshift(job);
    const j = jobs[0];
    const ch = new Channel<Progress>();
    ch.onmessage = (p) => (j.p = p);
    run(ch)
      .then(() => {
        j.done = true;
        dir === "up" ? loadRemote(remotePath) : loadLocal(localPath);
      })
      .catch((e) => (j.error = errMsg(e)));
  }

  function upload(localFile: string) {
    if (!sftpId) return;
    const id = sftpId;
    const dest = remotePath;
    startJob(localFile, "up", (ch) => api.sftpUpload(id, localFile, dest, ch));
  }
  function download(entry: FileEntry) {
    if (!sftpId) return;
    const id = sftpId;
    const dest = localPath;
    startJob(entry.path, "down", (ch) => api.sftpDownload(id, entry.path, entry.isDir, dest, ch));
  }

  async function remoteMkdir() {
    const name = await prompt(t("Nouveau dossier distant"), t("Nom du dossier"));
    if (!name || !sftpId) return;
    try {
      await api.sftpMkdir(sftpId, remoteJoin(remotePath, name));
      await loadRemote(remotePath);
    } catch (e) {
      await alertBox(t("Création impossible"), errMsg(e));
    }
  }
  async function remoteDelete() {
    const e = remoteSel;
    if (!e || !sftpId) return;
    const ok = await confirm(
      t("Supprimer sur le serveur"),
      t("Supprimer définitivement {what} « {path} » ? Cette action est irréversible.", { what: e.isDir ? t("le dossier (et tout son contenu)") : t("le fichier"), path: e.path }),
      true,
      t("Supprimer"),
    );
    if (!ok) return;
    try {
      await api.sftpRemove(sftpId, e.path, e.isDir);
      await loadRemote(remotePath);
    } catch (err) {
      await alertBox(t("Suppression impossible"), errMsg(err));
    }
  }
  async function remoteRename() {
    const e = remoteSel;
    if (!e || !sftpId) return;
    const name = await prompt(t("Renommer"), t("Nouveau nom"), e.name);
    if (!name || name === e.name) return;
    try {
      await api.sftpRename(sftpId, e.path, remoteJoin(remotePath, name));
      await loadRemote(remotePath);
    } catch (err) {
      await alertBox(t("Renommage impossible"), errMsg(err));
    }
  }

  function inside(box: HTMLElement | undefined, x: number, y: number) {
    if (!box) return false;
    const r = box.getBoundingClientRect();
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
  }

  onMount(async () => {
    roots = await api.localRoots().catch(() => []);
    await loadLocal(await api.localHome());
    connect();
    // Glisser-déposer depuis l'explorateur Windows vers le volet distant.
    unlistenDrop = await getCurrentWebview().onDragDropEvent((ev) => {
      if (!visible || ev.payload.type !== "drop") return;
      const scale = window.devicePixelRatio || 1;
      const { x, y } = ev.payload.position;
      if (inside(remoteBox, x / scale, y / scale)) ev.payload.paths.forEach(upload);
    });
  });

  onDestroy(() => {
    unlistenDrop?.();
    if (sftpId) api.sftpClose(sftpId).catch(() => {});
  });

  // Glisser-déposer interne entre les deux volets (à la souris : le glisser HTML5 est
  // réservé sous Windows à la réception de fichiers depuis l'Explorateur).
  function dragEntry(e: PointerEvent, side: "local" | "remote", entry: FileEntry) {
    startDrag(
      e,
      entry.name,
      () => (side === "local" ? upload(entry.path) : download(entry)),
      (target) => target !== side && (target === "local" || status === "ready"),
    );
  }
  /** Point d'entrée distant actuellement ouvert (lecteur ou montage le plus long). */
  const currentRoot = $derived(
    remoteRoots
      .filter((r) => remotePath === r.replace(/\/$/, "") || remotePath.startsWith(r))
      .sort((a, b) => b.length - a.length)[0] ?? "",
  );
  function rootLabel(r: string) {
    return /^\/[A-Za-z]:\/$/.test(r) ? t("Lecteur {l}:", { l: r[1] }) : r;
  }
</script>

<div class="sftp">
  <div class="panes">
    <!-- Volet local -->
    <section class="side" class:dropping={dnd.active && dnd.over === "local"} bind:this={localBox} data-drop="local" aria-label={t("Fichiers locaux")}>
      <header>
        <strong>{t("Local")}</strong>
        {#if roots.length > 1}
          <select onchange={(e) => loadLocal((e.target as HTMLSelectElement).value)}>
            {#each roots as r}<option value={r} selected={localPath.startsWith(r)}>{r}</option>{/each}
          </select>
        {/if}
        <button class="ghost icon" title={t("Dossier parent")} onclick={() => loadLocal(localParent(localPath))}><Icon name="up" size={14} /></button>
        <input class="grow mono path" value={localPath} onkeydown={(e) => e.key === "Enter" && loadLocal((e.target as HTMLInputElement).value)} />
        <button class="ghost icon" title={t("Actualiser")} onclick={() => loadLocal(localPath)}><Icon name="refresh" size={14} /></button>
        <button title={t("Envoyer la sélection vers le serveur")} disabled={!localSel || status !== "ready"} onclick={() => localSel && upload(localSel.path)}>
          <Icon name="upload" size={14} /> {t("Envoyer")}
        </button>
      </header>
      <div class="list">
        <table class="list">
          <thead><tr><th>{t("Nom")}</th><th class="num">{t("Taille")}</th><th>{t("Modifié")}</th></tr></thead>
          <tbody>
            {#each localEntries as e (e.path)}
              <tr class:sel={localSel?.path === e.path} onpointerdown={(ev) => dragEntry(ev, "local", e)}
                onclick={() => !wasDragging() && (localSel = e)} ondblclick={() => (e.isDir ? loadLocal(e.path) : upload(e.path))}>
                <td><span class="ico"><Icon name={e.isDir ? "folder" : "files"} size={14} /></span>{e.name}</td>
                <td class="num">{e.isDir ? "" : fmtSize(e.size)}</td>
                <td class="muted">{fmtDate(e.modified)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

    <!-- Volet distant -->
    <section class="side" class:dropping={dnd.active && dnd.over === "remote"} bind:this={remoteBox} data-drop="remote" aria-label={t("Fichiers distants")}>
      <header>
        <strong>{host?.name ?? t("Distant")}</strong>
        {#if remoteRoots.length > 1}
          <select title={t("Lecteurs et points de montage du serveur")} disabled={status !== "ready"}
            onchange={(e) => loadRemote((e.target as HTMLSelectElement).value)}>
            {#if !currentRoot}<option value="" selected>—</option>{/if}
            {#each remoteRoots as r}<option value={r} selected={r === currentRoot}>{rootLabel(r)}</option>{/each}
          </select>
        {/if}
        <button class="ghost icon" title={t("Dossier parent")} disabled={status !== "ready"} onclick={() => loadRemote(remoteParent(remotePath))}><Icon name="up" size={14} /></button>
        <input class="grow mono path" value={remotePath} disabled={status !== "ready"} onkeydown={(e) => e.key === "Enter" && loadRemote((e.target as HTMLInputElement).value)} />
        <button class="ghost icon" title={t("Actualiser")} disabled={status !== "ready"} onclick={() => loadRemote(remotePath)}><Icon name="refresh" size={14} /></button>
        <button class="ghost icon" title={t("Nouveau dossier")} disabled={status !== "ready"} onclick={remoteMkdir}><Icon name="folder-plus" size={14} /></button>
        <button class="ghost icon" title={t("Renommer")} disabled={!remoteSel} onclick={remoteRename}><Icon name="edit" size={14} /></button>
        <button class="ghost icon danger" title={t("Supprimer")} disabled={!remoteSel} onclick={remoteDelete}><Icon name="trash" size={14} /></button>
        <button title={t("Télécharger la sélection")} disabled={!remoteSel} onclick={() => remoteSel && download(remoteSel)}>
          <Icon name="download" size={14} /> {t("Télécharger")}
        </button>
      </header>
      <div class="list">
        {#if status === "connecting"}
          <p class="muted center">{t("Connexion {proto}…", { proto: proto.toUpperCase() })}</p>
        {:else if status === "error"}
          <div class="center">
            <p class="error">{error}</p>
            <button onclick={connect}>{t("Réessayer")}</button>
          </div>
        {:else}
          <table class="list">
            <thead><tr><th>{t("Nom")}</th><th class="num">{t("Taille")}</th><th>{t("Modifié")}</th></tr></thead>
            <tbody>
              {#each remoteEntries as e (e.path)}
                <tr class:sel={remoteSel?.path === e.path} onpointerdown={(ev) => dragEntry(ev, "remote", e)}
                  onclick={() => !wasDragging() && (remoteSel = e)} ondblclick={() => (e.isDir ? loadRemote(e.path) : download(e))}>
                  <td><span class="ico"><Icon name={e.isDir ? "folder" : "files"} size={14} /></span>{e.name}</td>
                  <td class="num">{e.isDir ? "" : fmtSize(e.size)}</td>
                  <td class="muted">{fmtDate(e.modified)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
          <p class="hint muted small">{t("Glissez des fichiers depuis l'explorateur Windows ou le volet local pour les envoyer ici.")}</p>
        {/if}
      </div>
    </section>
  </div>

  {#if jobs.length}
    <div class="jobs">
      <div class="row"><h3>{t("Transferts")}</h3><span class="grow"></span>
        <button class="ghost small" onclick={() => (jobs = jobs.filter((j) => !j.done && !j.error))}>{t("Nettoyer")}</button></div>
      {#each jobs as j (j.id)}
        {@const pct = j.p && j.p.bytesTotal > 0 ? Math.round((j.p.bytesDone / j.p.bytesTotal) * 100) : j.done ? 100 : 0}
        <div class="job">
          <Icon name={j.dir === "up" ? "upload" : "download"} size={14} />
          <span class="label mono" title={j.label}>{j.label}</span>
          <div class="bar"><div class="fill" class:err={!!j.error} style="width:{pct}%"></div></div>
          <span class="small muted state">
            {#if j.error}<span class="error">{j.error}</span>
            {:else if j.done}{t("Terminé")}{#if j.p?.skipped?.length}<span class="error" title={t("Ignorés (nom dangereux pour Windows ou lien) :") + "\n" + j.p.skipped.join("\n")}> · {t("{n} élément(s) ignoré(s)", { n: j.p.skipped.length })}</span>{/if}
            {:else if j.p}{t("{done}/{total} fichiers", { done: j.p.filesDone, total: j.p.filesTotal })} · {fmtSize(j.p.bytesDone)} / {fmtSize(j.p.bytesTotal)}
            {:else}{t("Préparation…")}{/if}
          </span>
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .sftp {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg);
  }
  .panes {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 8px;
    padding: 8px;
  }
  .side.dropping {
    outline: 2px dashed var(--accent);
    outline-offset: -4px;
  }
  .side {
    display: flex;
    flex-direction: column;
    min-width: 0;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    align-items: center;
    padding: 6px;
    border-bottom: 1px solid var(--border);
  }
  header > * {
    flex-shrink: 0;
  }
  header > select {
    min-width: 90px;
    max-width: 160px;
  }
  /* Le chemin prend la place restante sans être écrasé par les boutons. */
  .path {
    font-size: 12px;
    padding: 4px 6px;
    flex: 1 1 160px;
    min-width: 120px;
  }
  .list {
    flex: 1;
    overflow: auto;
  }
  tr {
    cursor: default;
  }
  tr:hover td {
    background: var(--bg-hover);
  }
  tr.sel td {
    background: var(--accent-soft);
  }
  td {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 320px;
  }
  .num {
    text-align: right;
  }
  .ico {
    color: var(--text-2);
    margin-right: 6px;
    vertical-align: -2px;
    display: inline-block;
  }
  .center {
    text-align: center;
    padding: 30px;
  }
  .hint {
    padding: 8px 10px;
  }
  .jobs {
    max-height: 30%;
    overflow: auto;
    border-top: 1px solid var(--border);
    background: var(--bg-2);
    padding: 8px 12px;
  }
  .job {
    display: grid;
    grid-template-columns: 18px minmax(120px, 2fr) 1fr minmax(160px, 1.4fr);
    gap: 8px;
    align-items: center;
    padding: 3px 0;
  }
  .label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
  }
  .bar {
    height: 6px;
    background: var(--bg-3);
    border-radius: 3px;
    overflow: hidden;
  }
  .fill {
    height: 100%;
    background: var(--accent);
    transition: width 0.15s;
  }
  .fill.err {
    background: var(--danger);
  }
  .state {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
