<script lang="ts">
  import Icon from "./Icon.svelte";
  import HostEditor from "./HostEditor.svelte";
  import { hostIcon, app, compareHosts, folderPath, matchesSearch, openTerminal, savePref, toggleSelected } from "./state.svelte";
  import type { Folder, Host } from "./api";
  import { dnd, startDrag, wasDragging } from "./dnd.svelte";
  import { openMosaic } from "./detach.svelte";
  import { clickOrDouble, createFolder, createHost, dropFolder, dropHost, editHost, folderMenu, hostMenu, moveFolder } from "./actions.svelte";
  import { probeHosts, status, statusTitle } from "./status.svelte";
  import { t } from "./i18n.svelte";

  /** Hôtes du dossier filtré et de ses descendants. */
  function inSubtree(folderId: string | null, root: string): boolean {
    let cur = folderId;
    let guard = 0;
    while (cur && guard++ < 32) {
      if (cur === root) return true;
      cur = app.inventory.folders.find((f) => f.id === cur)?.parentId ?? null;
    }
    return false;
  }

  const hosts = $derived(
    app.inventory.hosts
      .filter((h) => (app.folderFilter ? inSubtree(h.folderId, app.folderFilter) : true))
      .filter((h) => matchesSearch(h, app.search))
      .sort(compareHosts),
  );
  const title = $derived(app.folderFilter ? folderPath(app.folderFilter) : t("Tous les hôtes"));
  const upCount = $derived(hosts.filter((h) => status.map[h.id]?.state === "up").length);
  const downCount = $derived(hosts.filter((h) => status.map[h.id]?.state === "down").length);

  // ── Vue regroupée : vraie arborescence (replier un dossier masque ses sous-dossiers) ──
  const grouped = $derived(app.prefs.groupByFolder);
  const byName = (x: Folder, y: Folder) => x.name.localeCompare(y.name);
  const childFolders = (id: string | null) => app.inventory.folders.filter((f) => f.parentId === id).sort(byName);
  const directHosts = (id: string | null) => hosts.filter((h) => h.folderId === id);
  /** Hôtes affichés d'un dossier et de ses sous-dossiers. */
  function deepHosts(id: string): Host[] {
    const out = directHosts(id);
    for (const c of childFolders(id)) out.push(...deepHosts(c.id));
    return out;
  }
  /** Repli propre à la page (indépendant de la barre latérale) ; la recherche déplie tout. */
  const isClosed = (id: string) => !app.search.trim() && !!app.gridCollapsed[id];
  function toggleGroup(id: string) {
    app.gridCollapsed[id] = !app.gridCollapsed[id];
    savePref("gridCollapsed", app.gridCollapsed);
  }
  function setAll(closed: boolean) {
    app.gridCollapsed = Object.fromEntries(app.inventory.folders.map((f) => [f.id, closed]));
    savePref("gridCollapsed", app.gridCollapsed);
  }
  function insideFolder(id: string | null, root: string): boolean {
    for (let cur = id, i = 0; cur && i < 64; i++) {
      if (cur === root) return true;
      cur = app.inventory.folders.find((f) => f.id === cur)?.parentId ?? null;
    }
    return false;
  }
</script>

{#if app.editing}
  {#key app.editing.id}
    <HostEditor bind:host={app.editing} />
  {/key}
{:else}
  <div class="page">
    <div class="head">
      <div class="grow">
        <h1>{title}</h1>
        <span class="muted small" title={t("Double-clic : se connecter · clic droit : plus d'actions · Ctrl+K : connexion rapide")}>{t("{n} hôte(s)", { n: hosts.length })}</span>
        <span class="small statusline">
          <span class="dot up"></span> {t("{n} allumé(s)", { n: upCount })}
          <span class="dot down"></span> {t("{n} injoignable(s)", { n: downCount })}
          <button class="ghost small" disabled={status.running} title={t("Vérifier maintenant (ICMP, puis TCP si le ping est filtré)")} onclick={() => probeHosts(hosts.map((h) => h.id))}>
            <Icon name="refresh" size={12} /> {status.running ? t("Vérification…") : t("Vérifier")}</button>
        </span>
      </div>
      <button class:primary={app.selecting} onclick={() => (app.selecting = !app.selecting)}>
        <Icon name="layers" size={14} /> {t("Sélection")}{app.selection.length ? ` (${app.selection.length})` : ""}
      </button>
      <button onclick={() => (app.adOpen = true)} title={t("Découvrir les ordinateurs du domaine (OU → dossiers)")}><Icon name="server" size={14} /> Active Directory</button>
      <button onclick={() => (app.csvOpen = true)}><Icon name="import" size={14} /> {t("Importer CSV")}</button>
      <button onclick={() => createFolder(app.folderFilter)}><Icon name="folder-plus" size={14} /> {t("Dossier")}</button>
      <button class="primary" onclick={() => createHost(app.folderFilter)}><Icon name="plus" size={14} /> {t("Nouvel hôte")}</button>
    </div>

    {#if app.selecting}
      <div class="selbar card">
        <span><strong>{app.selection.length}</strong> {t("hôte(s) sélectionné(s)")}</span>
        <button class="ghost" onclick={() => hosts.forEach((h) => toggleSelected(h.id, true))}>{t("Tout ce qui est affiché")}</button>
        <button class="ghost" onclick={() => (app.selection = [])}>{t("Vider")}</button>
        <span class="grow"></span>
        <button disabled={!app.selection.length} onclick={() => openMosaic(app.selection)}><Icon name="grid" size={14} /> {t("Mosaïque + diffusion")}</button>
        <button class="primary" disabled={!app.selection.length} onclick={() => { app.page = "mass"; }}>
          <Icon name="play" size={14} /> {t("Actions de masse")}</button>
      </div>
    {/if}

    {#if hosts.length}
      <div class="viewbar small">
        <label class="row"><input type="checkbox" bind:checked={app.prefs.groupByFolder}
          onchange={() => savePref("groupByFolder", app.prefs.groupByFolder)} /> {t("Regrouper par dossier")}</label>
        {#if grouped && app.inventory.folders.length}
          <span class="grow"></span>
          <button class="ghost small" onclick={() => setAll(true)}><Icon name="chevron-right" size={12} /> {t("Tout replier")}</button>
          <button class="ghost small" onclick={() => setAll(false)}><Icon name="chevron-down" size={12} /> {t("Tout déplier")}</button>
        {/if}
      </div>
    {/if}

    {#snippet card(h: (typeof hosts)[number])}
      {@const sel = app.selection.includes(h.id)}
      <button class="hostcard" class:sel class:over={dnd.active && dnd.over === "host:" + h.id} data-drop={"host:" + h.id}
        title={t("Glisser pour déplacer ou réordonner")}
        onpointerdown={(e) => !app.selecting && startDrag(e, h.name, (t) => dropHost(h.id, t))}
        onclick={(e) => { if (wasDragging()) return; app.selecting ? toggleSelected(h.id) : clickOrDouble(() => editHost(h), () => openTerminal(h.id), e); }}
        oncontextmenu={(e) => hostMenu(e, h)}>
        {#if app.selecting}<input type="checkbox" checked={sel} tabindex="-1" />{/if}
        <span class="mt {h.machineType}"><Icon name={hostIcon(h)} size={20} />
          <span class="dot badge {status.map[h.id]?.state ?? 'unknown'}" title={statusTitle(h.id)}></span></span>
        <span class="info">
          <span class="name">{h.name}{#if h.favorite}<span class="star"><Icon name="star-fill" size={11} /></span>{/if}</span>
          <span class="addr mono">{h.protocol}://{h.username ? h.username + "@" : ""}{h.address}{h.port ? ":" + h.port : ""}</span>
          <span class="tags">{#each h.tags as t}<span class="tag">{t}</span>{/each}</span>
        </span>
      </button>
    {/snippet}

    {#snippet section(f: Folder, depth: number)}
      {@const all = deepHosts(f.id)}
      {#if all.length || !app.search.trim()}
        {@const closed = isClosed(f.id)}
        {@const up = all.filter((h) => status.map[h.id]?.state === "up").length}
        {@const down = all.filter((h) => status.map[h.id]?.state === "down").length}
        {@const own = directHosts(f.id)}
        <div class="group" style="margin-left:{depth * 18}px">
          <button class="ghead" class:closed class:over={dnd.active && dnd.over === f.id} data-drop={f.id}
            onpointerdown={(e) => startDrag(e, f.name, (t) => moveFolder(f.id, dropFolder(t)), (t) => { const d = dropFolder(t); return d === null || !insideFolder(d, f.id); })}
            onclick={() => !wasDragging() && toggleGroup(f.id)}
            oncontextmenu={(e) => { e.preventDefault(); folderMenu(e, f); }}
            title={closed ? t("Déplier") : t("Replier")}>
            <Icon name={closed ? "chevron-right" : "chevron-down"} size={13} />
            <Icon name="folder" size={14} />
            <span class="glabel">{f.name}</span>
            <span class="gcount">{all.length}</span>
            {#if up}<span class="gstat"><span class="dot up"></span>{up}</span>{/if}
            {#if down}<span class="gstat"><span class="dot down"></span>{down}</span>{/if}
            <span class="gline"></span>
          </button>
          {#if !closed}
            {#if own.length}
              <div class="cards">{#each own as h (h.id)}{@render card(h)}{/each}</div>
            {/if}
            {#each childFolders(f.id) as c (c.id)}{@render section(c, 1)}{/each}
          {/if}
        </div>
      {/if}
    {/snippet}

    {#if grouped && hosts.length}
      {#if directHosts(app.folderFilter).length}
        <div class="cards rootcards" data-drop={app.folderFilter ?? "root"}>{#each directHosts(app.folderFilter) as h (h.id)}{@render card(h)}{/each}</div>
      {/if}
      {#each childFolders(app.folderFilter) as f (f.id)}{@render section(f, 0)}{/each}
    {/if}

    <div class="cards">
      {#each grouped ? [] : hosts as h (h.id)}
        {@render card(h)}
      {:else}
        {#if !hosts.length}
        <div class="empty card">
          <p>{t("Aucun hôte ici.")}</p>
          <p class="muted small">{t("Créez un hôte, ou importez votre liste existante au format")} <code>Machines;Noms</code>.</p>
          {#if !app.inventory.hosts.length}
            <p><button class="ghost small" onclick={() => (app.page = "settings")}><Icon name="import" size={13} /> {t("Réinstallation ? Restaurer une sauvegarde complète")}</button></p>
          {/if}
        </div>
        {/if}
      {/each}
    </div>
  </div>
{/if}

<style>
  .page {
    padding: 22px 26px;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-bottom: 18px;
  }
  .viewbar {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: -8px 0 10px;
    color: var(--text-2);
  }
  .group {
    margin-bottom: 14px;
  }
  .ghead {
    display: flex;
    align-items: center;
    gap: 7px;
    width: 100%;
    padding: 4px 2px;
    margin-bottom: 8px;
    background: none;
    border: none;
    color: var(--text-2);
    font-weight: 600;
    text-align: left;
  }
  .ghead:hover {
    background: none;
    color: var(--text);
  }
  .ghead.over,
  .hostcard.over {
    outline: 2px dashed var(--accent);
    outline-offset: 2px;
  }
  .rootcards {
    margin-bottom: 14px;
  }
  .ghead.closed {
    margin-bottom: 0;
  }
  .glabel {
    white-space: nowrap;
  }
  .gcount {
    font-size: 11px;
    font-weight: 400;
    color: var(--text-3);
  }
  .gstat {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 400;
    color: var(--text-3);
  }
  .gline {
    flex: 1;
    height: 1px;
    background: var(--border);
    margin-left: 6px;
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
    gap: 10px;
  }
  .hostcard {
    display: flex;
    gap: 12px;
    align-items: center;
    text-align: left;
    padding: 12px;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    white-space: normal;
  }
  .hostcard:hover {
    border-color: var(--accent);
    background: var(--bg-2);
  }
  .hostcard.sel {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .selbar {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 8px 12px;
    margin-bottom: 12px;
  }
  .statusline {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 4px;
    color: var(--text-2);
  }
  .statusline .dot:not(:first-child) {
    margin-left: 8px;
  }
  .dot {
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--text-3);
    flex: none;
  }
  .dot.up {
    background: var(--ok);
    box-shadow: 0 0 0 2px rgba(63, 185, 80, 0.2);
  }
  .dot.down {
    background: var(--danger);
  }
  .dot.skipped,
  .dot.unknown {
    background: var(--text-3);
    opacity: 0.6;
  }
  .dot.badge {
    position: absolute;
    right: -2px;
    bottom: -2px;
    width: 11px;
    height: 11px;
    border: 2px solid var(--bg-2);
  }
  .mt {
    width: 38px;
    position: relative;
    height: 38px;
    flex: none;
    border-radius: 9px;
    background: var(--bg-3);
    display: grid;
    place-items: center;
    color: var(--text-2);
  }
  .mt.windows { color: #4aa3ff; }
  .mt.linux { color: #f0b429; }
  .mt.ubuntu { color: #e95420; }
  .mt.debian { color: #d70a53; }
  .mt.cisco { color: #1ba0d7; }
  .mt.stormshield { color: #3fb950; }
  .mt.network { color: #a78bfa; }
  .info {
    display: flex;
    flex-direction: column;
    min-width: 0;
    gap: 2px;
  }
  .name {
    font-weight: 600;
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .star {
    color: var(--warn);
    display: inline-flex;
  }
  .addr {
    font-size: 11px;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .empty {
    grid-column: 1 / -1;
    text-align: center;
  }
  code {
    font-family: "Cascadia Mono", Consolas, monospace;
  }
</style>
