<script lang="ts">
  import { t } from "./i18n.svelte";
  import Icon from "./Icon.svelte";
  import FolderNode from "./FolderNode.svelte";
  import HostRow from "./HostRow.svelte";
  import { app, compareHosts, folderPath, matchesSearch, openLocalShell, shells, type Page, goHome, onHome } from "./state.svelte";
  import { openMenu } from "./menu.svelte";
  import { downCount } from "./monitor.svelte";
  import { createFolder, createHost } from "./actions.svelte";
  import { dnd } from "./dnd.svelte";
  import { agentWatch, startAgentWatch } from "./agentwatch.svelte";

  startAgentWatch();

  const roots = $derived(
    app.inventory.folders.filter((f) => !f.parentId).sort((a, b) => a.name.localeCompare(b.name)),
  );
  const rootHosts = $derived(
    app.inventory.hosts.filter((h) => !h.folderId).sort(compareHosts),
  );
  const favorites = $derived(app.inventory.hosts.filter((h) => h.favorite));
  const results = $derived(
    app.search.trim() ? app.inventory.hosts.filter((h) => matchesSearch(h, app.search)) : [],
  );
  const overRoot = $derived(dnd.active && dnd.over === "root");

  function importMenu(e: MouseEvent) {
    openMenu(e, [
      { label: t("Active Directory…"), icon: "server", action: () => (app.adOpen = true) },
      { label: t("Liste CSV (Machines;Noms…)"), icon: "import", action: () => (app.csvOpen = true) },
      { label: t("PuTTY, MobaXterm, mRemoteNG, ~/.ssh/config…"), icon: "import", action: () => (app.importToolsOpen = true) },
    ]);
  }

  function localMenu(e: MouseEvent) {
    openMenu(
      e,
      shells.profiles.length
        ? shells.profiles.map((p) => ({ label: p.name, icon: "terminal", action: () => openLocalShell(p.id) }))
        : [{ label: t("Aucun shell détecté"), action: () => {}, disabled: true }],
    );
  }

  const home = $derived(onHome());

  function go(p: Page) {
    app.page = p;
    goHome();
    app.editing = null;
  }
</script>

<aside>
  <div class="brand">
    <Icon name="terminal" size={18} />
    <span>ShellDeck</span>
  </div>

  <nav>
    <button class="ghost" class:on={app.page === "hosts" && home} onclick={() => go("hosts")}>
      <Icon name="host" /> {t("Hôtes")}
    </button>
    <button class="ghost" class:on={app.page === "mosaic" && home} onclick={() => go("mosaic")}>
      <Icon name="grid" /> {t("Mosaïque")}
      {#if app.mosaicSelection.length}<span class="badge sel">{app.mosaicSelection.length}</span>{/if}
    </button>
    <button class="ghost" class:on={app.page === "mass" && home} onclick={() => go("mass")}>
      <Icon name="layers" /> {t("Actions de masse")}
      {#if app.selection.length}<span class="badge sel">{app.selection.length}</span>{/if}
    </button>
    <button class="ghost" class:on={app.page === "network" && home} onclick={() => go("network")}>
      <Icon name="radar" /> {t("Réseau")}
    </button>
    <button class="ghost" class:on={app.page === "status" && home} onclick={() => go("status")}>
      <Icon name="radar" /> {t("Statut")}
      {#if downCount()}<span class="badge">{downCount()} {t("en panne")}</span>{/if}
    </button>
    <button class="ghost" class:on={app.page === "fleet" && home} onclick={() => go("fleet")}>
      <Icon name="nas" /> {t("Parc")}
    </button>
    <button class="ghost" class:on={app.page === "audit" && home} onclick={() => go("audit")}>
      <Icon name="history" /> {t("Audit")}
      {#if app.prefs.recordSessions}<span class="badge rec" title={t("Enregistrement des sessions activé")}>● REC</span>{/if}
    </button>
    <button class="ghost" class:on={app.page === "tunnels" && home} onclick={() => go("tunnels")}>
      <Icon name="split-h" /> {t("Tunnels")}
    </button>
    <button class="ghost" class:on={app.page === "vault" && home} onclick={() => go("vault")}>
      <Icon name={app.vault.unlocked ? "unlock" : "lock"} /> {t("Coffre")}
      <span class="badge" class:open={app.vault.unlocked}>{app.vault.unlocked ? t("ouvert") : t("verrouillé")}</span>
    </button>
    <button class="ghost" class:on={app.page === "knownHosts" && home} onclick={() => go("knownHosts")}>
      <Icon name="shield" /> {t("Clés d'hôte")}
    </button>
    <button class="ghost" class:on={app.page === "agent" && home} onclick={() => go("agent")}>
      <Icon name="bot" /> {t("Agent IA")}
      {#if agentWatch.pending}<span class="badge" title={t("Demandes d'approbation en attente")}>{agentWatch.pending}</span>
      {:else if agentWatch.alerts || agentWatch.tampered}<span class="badge" title={t("Alertes de l'agent")}>!</span>
      {:else if agentWatch.enabled}<span class="badge open" title={t("Pont agent actif")}>{t("actif")}</span>{/if}
    </button>
    <button class="ghost" class:on={app.page === "settings" && home} onclick={() => go("settings")}>
      <Icon name="settings" /> {t("Paramètres")}
      {#if app.update}<span class="badge open" title={t("Mise à jour disponible")}>{app.update.version}</span>{/if}
    </button>
  </nav>

  <div class="search">
    <Icon name="search" size={14} />
    <input placeholder={t("Filtrer (nom, IP, #tag)…")} bind:value={app.search}
      onkeydown={(e) => e.key === "Escape" && (app.search = "")} />
  </div>

  <div class="toolbar">
    <h3>{t("Connexions")}</h3>
    <span class="grow"></span>
    <button class="ghost icon" title={t("Nouvel hôte")} onclick={() => createHost(app.folderFilter)}><Icon name="plus" size={15} /></button>
    <button class="ghost icon" title={t("Nouveau dossier")} onclick={() => createFolder(null)}><Icon name="folder-plus" size={15} /></button>
    <button class="ghost icon" title={t("Importer (CSV, PuTTY, MobaXterm, mRemoteNG, ~/.ssh/config)")} onclick={importMenu}><Icon name="import" size={15} /></button>
    <button class="ghost icon" title={t("Shell local (PowerShell, cmd, WSL…)")} onclick={localMenu}><Icon name="terminal" size={15} /></button>
  </div>

  <div class="tree" role="tree" tabindex="-1" data-drop="root" class:over={overRoot}>
    {#if app.search.trim()}
      {#each results as h (h.id)}
        <HostRow host={h} depth={-1} showPath={folderPath(h.folderId)} />
      {:else}
        <p class="muted small empty">{t("Aucun résultat.")}</p>
      {/each}
    {:else}
      {#if favorites.length}
        <div class="section">{t("Favoris")}</div>
        {#each favorites as h (h.id)}
          <HostRow host={h} depth={-1} />
        {/each}
        <div class="section">{t("Tous")}</div>
      {/if}
      <div
        class="allrow"
        class:active={app.folderFilter === null && app.page === "hosts" && home && !app.editing}
        role="treeitem" aria-selected={app.folderFilter === null} tabindex="-1"
        onclick={() => { app.folderFilter = null; app.editing = null; go("hosts"); }}
        onkeydown={() => {}}
      >
        <Icon name="home" size={14} /> {t("Tous les hôtes")} <span class="count">{app.inventory.hosts.length}</span>
      </div>
      {#each roots as f (f.id)}
        <FolderNode folder={f} />
      {/each}
      {#each rootHosts as h (h.id)}
        <HostRow host={h} depth={-1} />
      {/each}
      {#if !app.inventory.hosts.length && !app.inventory.folders.length}
        <p class="muted small empty">{t("Aucun hôte. Créez-en un ou importez un CSV.")}</p>
      {/if}
    {/if}
  </div>
</aside>

<style>
  aside {
    width: 270px;
    flex: none;
    display: flex;
    flex-direction: column;
    background: var(--bg-2);
    border-right: 1px solid var(--border);
    min-height: 0;
  }
  .brand {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 14px 16px 10px;
    font-weight: 700;
    font-size: 15px;
    color: var(--accent);
  }
  .brand span {
    color: var(--text);
  }
  nav {
    display: flex;
    flex-direction: column;
    padding: 0 8px 8px;
    gap: 1px;
    border-bottom: 1px solid var(--border);
  }
  nav button {
    display: flex;
    align-items: center;
    gap: 9px;
    text-align: left;
    color: var(--text-2);
  }
  nav button.on {
    background: var(--bg-3);
    color: var(--text);
  }
  .badge {
    margin-left: auto;
    font-size: 10px;
    padding: 0 6px;
    border-radius: 8px;
    background: var(--danger-soft);
    color: var(--danger);
  }
  .badge.sel {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .badge.rec {
    color: #fff;
    background: var(--danger, #d73a49);
  }
  .badge.open {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .search {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 10px 10px 4px;
    padding: 0 8px;
    background: var(--bg-3);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text-3);
  }
  .search input {
    border: none;
    background: transparent;
    flex: 1;
    padding: 6px 0;
  }
  .toolbar {
    display: flex;
    align-items: center;
    padding: 6px 8px 4px 14px;
  }
  .tree {
    flex: 1;
    overflow: auto;
    padding: 0 6px 12px;
  }
  .tree.over {
    background: var(--accent-soft);
  }
  .section {
    font-size: 11px;
    color: var(--text-3);
    padding: 8px 8px 2px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .allrow {
    display: flex;
    align-items: center;
    gap: 8px;
    height: 28px;
    padding: 0 8px;
    border-radius: 6px;
    color: var(--text-2);
    cursor: pointer;
  }
  .allrow:hover {
    background: var(--bg-hover);
  }
  .allrow.active {
    background: var(--bg-3);
    color: var(--text);
  }
  .count {
    margin-left: auto;
    font-size: 11px;
    color: var(--text-3);
  }
  .empty {
    padding: 10px;
  }
</style>
