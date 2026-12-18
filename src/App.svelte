<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import Sidebar from "./lib/Sidebar.svelte";
  import HostsPage from "./lib/HostsPage.svelte";
  import VaultPage from "./lib/VaultPage.svelte";
  import KnownHostsPage from "./lib/KnownHostsPage.svelte";
  import SettingsPage from "./lib/SettingsPage.svelte";
  import TerminalTab from "./lib/TerminalTab.svelte";
  import SftpView from "./lib/SftpView.svelte";
  import LiveView from "./lib/LiveView.svelte";
  import RdpView from "./lib/RdpView.svelte";
  import CsvImport from "./lib/CsvImport.svelte";
  import ImportTools from "./lib/ImportTools.svelte";
  import AdImport from "./lib/AdImport.svelte";
  import VarsDialog from "./lib/VarsDialog.svelte";
  import CommandPalette from "./lib/CommandPalette.svelte";
  import DialogHost from "./lib/DialogHost.svelte";
  import ContextMenu from "./lib/ContextMenu.svelte";
  import Icon from "./lib/Icon.svelte";
  import MassPage from "./lib/MassPage.svelte";
  import MosaicPage from "./lib/MosaicPage.svelte";
  import NetworkPage from "./lib/NetworkPage.svelte";
  import TunnelsPage from "./lib/TunnelsPage.svelte";
  import StatusPage from "./lib/StatusPage.svelte";
  import FleetPage from "./lib/FleetPage.svelte";
  import AuditPage from "./lib/AuditPage.svelte";
  import AgentPage from "./lib/AgentPage.svelte";
  import { listenMonitor, refreshMonitor } from "./lib/monitor.svelte";
  import LockScreen from "./lib/LockScreen.svelte";
  import SecondFactorPrompt from "./lib/SecondFactorPrompt.svelte";
  import { lockInfo } from "./lib/unlock2fa.svelte";
  import HelpPanel from "./lib/HelpPanel.svelte";
  import { listen } from "@tauri-apps/api/event";
  import { api, type SecurityLocked } from "./lib/api";
  import { mass } from "./lib/mass.svelte";
  import { app, closeTab, hostById, isHomeTab, leaves, newHomeTab, onHome, PAGE_LABELS, refreshInventory, refreshShellProfiles, refreshVault, restoreOpenTabs, saveOpenTabs, savePref } from "./lib/state.svelte";
  import SessionSearch from "./lib/SessionSearch.svelte";
  import { termState } from "./lib/termreg.svelte";
  import { t as tr } from "./lib/i18n.svelte";
  import { startStatusLoop } from "./lib/status.svelte";
  import { dnd } from "./lib/dnd.svelte";
  import { detachTab, receiveTab, type TerminalTab as TTab } from "./lib/detach.svelte";

  // Activité de l'utilisateur signalée au backend, qui pilote le verrouillage automatique (C1) ;
  // au plus un signal toutes les 20 s.
  let lastPing = 0;
  function activity() {
    const now = Date.now();
    if (now - lastPing < 20_000) return;
    lastPing = now;
    api.activityPing().catch(() => {});
  }

  // Chaque onglet d'accueil est indépendant : page, fiche hôte ouverte, dossier filtré et position de
  // défilement sont mémorisés en le quittant et restaurés en y revenant.
  const fixedHome = { page: app.page };
  type HomeView = { editing: typeof app.editing; folderFilter: string | null; scroll: number };
  const views = new Map<string, HomeView>();
  let homeScroller = $state<HTMLElement>();
  let lastActive = app.active;
  const isHomeId = (id: string) => id === "home" || app.tabs.some((x) => x.id === id && x.kind === "home");
  $effect(() => {
    const a = app.active;
    const p = app.page;
    untrack(() => {
      const holder = a === "home" ? fixedHome : app.tabs.find((x) => x.id === a && x.kind === "home");
      if (a !== lastActive) {
        if (isHomeId(lastActive)) {
          views.set(lastActive, { editing: app.editing, folderFilter: app.folderFilter, scroll: homeScroller?.scrollTop ?? 0 });
        }
        lastActive = a;
        if (holder && "page" in holder) {
          if (holder.page !== p) app.page = holder.page;
          const v = views.get(a) ?? { editing: null, folderFilter: null, scroll: 0 };
          app.editing = v.editing;
          app.folderFilter = v.folderFilter;
          requestAnimationFrame(() => { if (homeScroller) homeScroller.scrollTop = v.scroll; });
        }
      } else if (holder && "page" in holder) holder.page = p;
    });
  });
  // Onglet fermé : on oublie sa vue.
  $effect(() => {
    const ids = new Set(app.tabs.map((x) => x.id));
    untrack(() => { for (const k of views.keys()) if (k !== "home" && !ids.has(k)) views.delete(k); });
  });
  const homeShown = $derived(onHome());

  // Plein écran de toute l'application (F11), comme un navigateur.
  let fsHint = $state(false);
  let fsTimer: ReturnType<typeof setTimeout> | undefined;
  async function toggleFullscreen() {
    const win = getCurrentWindow();
    const on = !(await win.isFullscreen());
    await win.setFullscreen(on);
    fsHint = on;
    clearTimeout(fsTimer);
    if (on) fsTimer = setTimeout(() => (fsHint = false), 2500);
  }
  // Intercepté en phase de capture : F11 ne part ni vers un terminal ni vers un bureau à distance.
  function onKeyCapture(e: KeyboardEvent) {
    if (e.key === "F11") {
      e.preventDefault();
      e.stopPropagation();
      toggleFullscreen();
    }
  }

  $effect(() => {
    document.documentElement.dataset.theme = app.prefs.theme;
  });

  function onKey(e: KeyboardEvent) {
    activity();
    if (e.key === "F1") {
      e.preventDefault();
      app.helpOpen = !app.helpOpen;
    } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      termState.searchOpen = !termState.searchOpen;
    } else if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      app.paletteOpen = !app.paletteOpen;
    } else if (e.ctrlKey && e.key === "Tab" && app.tabs.length) {
      e.preventDefault();
      const ids = ["home", ...app.tabs.map((t) => t.id)];
      const i = ids.indexOf(app.active);
      app.active = ids[(i + (e.shiftKey ? ids.length - 1 : 1)) % ids.length];
    } else if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === "t") {
      e.preventDefault();
      newHomeTab();
    } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "w" && app.active !== "home") {
      e.preventDefault();
      closeTab(app.active);
    }
  }

  function toggleTheme() {
    app.prefs.theme = app.prefs.theme === "dark" ? "light" : "dark";
    savePref("theme", app.prefs.theme);
  }

  // Onglets ouverts mémorisés pour le prochain démarrage (F18). La restauration a lieu ici, à
  // l'initialisation, avant le premier passage de l'effet de sauvegarde (sinon il écrirait une liste vide).
  restoreOpenTabs();
  $effect(() => {
    JSON.stringify(app.tabs.map((t) => (t.kind === "terminal" ? [t.title, t.root] : t.kind === "home" ? [t.id] : [t.title, t.hostId])));
    saveOpenTabs();
  });

  onMount(() => {
    refreshInventory();
    refreshVault();
    refreshShellProfiles();
    refreshMonitor();
    const stopMonitor = listenMonitor();
    api.historySetOptions(app.prefs.historyLogOutput, app.prefs.historyRedact).catch(() => {});
    api.oemCodepageSet(app.prefs.oemCodepage).catch(() => {});
    if (app.prefs.updateAuto && app.prefs.updateUrl.trim()) api.updateCheck(app.prefs.updateUrl).then((u) => (app.update = u)).catch(() => {});
    // Type de machine détecté après une connexion : rafraîchir l'arborescence.
    const unlisten = listen("inventory-changed", () => refreshInventory());
    // Terminal renvoyé par une fenêtre détachée (« Rattacher »).
    const unReattach = listen<TTab>("tab-reattach", (e) => receiveTab(e.payload));
    // Pastilles allumé / éteint des hôtes.
    const stopStatus = startStatusLoop();
    // Verrouillage automatique piloté par le backend (minuteur côté Rust) : l'interface lui transmet
    // le délai choisi et reflète chaque verrouillage (coffre, tâches annulées, écran de verrouillage).
    api.securitySetIdle(app.prefs.autoLockMinutes).catch(() => {});
    activity();
    const unLocked = listen<SecurityLocked>("security-locked", async (e) => {
      for (const j of mass.jobs) {
        if (!j.running) continue;
        j.running = false;
        j.waiting = null;
        for (const r of j.rows) if (r.state === "queued" || r.state === "running") r.state = "cancelled";
        j.error = tr("Annulé : coffre verrouillé");
      }
      await refreshVault();
      // Verrouillage manuel du coffre : l'interface reste ouverte, comme avant.
      // Retrait de la clé de sécurité : écran de verrouillage dans tous les cas (réglage lockUi ignoré).
      const force = e.payload.reason === "keyRemoved";
      if (e.payload.reason !== "manual" && e.payload.reason !== "shutdown" && (app.prefs.lockUi || force) && app.vault.exists && !app.locked) {
        lockInfo.reason = e.payload.reason;
        app.locked = true;
      }
    });
    return () => {
      unLocked.then((f) => f());
      stopStatus();
      stopMonitor();
      unReattach.then((f) => f());
      unlisten.then((f) => f());
    };
  });
</script>

<svelte:window onkeydowncapture={onKeyCapture} onkeydown={onKey} onmousedown={activity} onwheel={activity} />

<div class="shell">
  <Sidebar />
  <main>
    <div class="tabs">
      <button class="tab home" class:on={app.active === "home"} onclick={() => { if (app.active === "home") app.editing = null; app.active = "home"; }} title={tr("Accueil")}>
        <Icon name="home" size={14} />
      </button>
      {#each app.tabs as t (t.id)}
        <div class="tab" class:on={app.active === t.id} role="tab" tabindex="0" aria-selected={app.active === t.id}
          onclick={() => (app.active = t.id)}
          onkeydown={(e) => e.key === "Enter" && (app.active = t.id)}
          onauxclick={(e) => e.button === 1 && closeTab(t.id)}>
          <Icon name={t.kind === "home" ? "home" : t.kind === "sftp" ? "files" : t.kind === "live" ? "activity" : t.kind === "rdp" ? "desktop" : "terminal"} size={13} />
          <span class="label">{t.kind === "home" ? tr(PAGE_LABELS[t.page]) : t.title}</span>
          {#if t.kind === "terminal" && leaves(t.root).some((l) => hostById(l.hostId)?.production)}<span class="prod" title={tr("Hôte de production : garde-fous actifs")}>PROD</span>{/if}
          {#if t.kind === "terminal"}
            <button class="ghost x" title={tr("Détacher dans une fenêtre (plein écran avec F11)")} onclick={(e) => { e.stopPropagation(); detachTab(t.id); }}><Icon name="external" size={11} /></button>
          {/if}
          <button class="ghost x" title={tr("Fermer (Ctrl+Maj+W)")} onclick={(e) => { e.stopPropagation(); closeTab(t.id); }}><Icon name="close" size={11} /></button>
        </div>
      {/each}
      <button class="ghost icon newtab" title={tr("Nouvel onglet d'accueil (Ctrl+T)")} onclick={() => newHomeTab()}><Icon name="plus" size={14} /></button>
      <span class="grow"></span>
      <button class="ghost icon" title={tr("Plein écran (F11)")} onclick={toggleFullscreen}><Icon name="fullscreen" size={15} /></button>
      <button class="ghost icon" title={tr("Rechercher dans toutes les sessions (Ctrl+Maj+K)")} onclick={() => (termState.searchOpen = true)}><Icon name="history" size={15} /></button>
      <button class="ghost icon" title={tr("Connexion rapide (Ctrl+K)")} onclick={() => (app.paletteOpen = true)}><Icon name="search" size={15} /></button>
      <button class="ghost icon" class:on={app.helpOpen} title={tr("Aide de cet écran (F1)")} onclick={() => (app.helpOpen = !app.helpOpen)}><span class="q">?</span></button>
      <button class="ghost icon" title={tr("Basculer le thème")} onclick={toggleTheme}><Icon name={app.prefs.theme === "dark" ? "sun" : "moon"} size={15} /></button>
    </div>

    <div class="content">
      <div class="view scroll" class:hidden={!homeShown} bind:this={homeScroller}>
        {#if app.page === "hosts"}<HostsPage />
        {:else if app.page === "mosaic"}<MosaicPage />
        {:else if app.page === "mass"}<MassPage />
        {:else if app.page === "network"}<NetworkPage />
        {:else if app.page === "tunnels"}<TunnelsPage />
        {:else if app.page === "status"}<StatusPage />
        {:else if app.page === "fleet"}<FleetPage />
        {:else if app.page === "audit"}<AuditPage />
        {:else if app.page === "vault"}<VaultPage />
        {:else if app.page === "knownHosts"}<KnownHostsPage />
        {:else if app.page === "settings"}<SettingsPage />
        {:else if app.page === "agent"}<AgentPage />{/if}
      </div>
      <!-- Les onglets restent montés quand ils sont masqués : les sessions ne sont pas coupées. -->
      {#each app.tabs.filter((x) => x.kind !== "home") as t (t.id)}
        <div class="view" class:hidden={app.active !== t.id}>
          {#if t.kind === "terminal"}
            <TerminalTab tab={t} visible={app.active === t.id} />
          {:else if t.kind === "live"}
            <LiveView hostId={t.hostId} visible={app.active === t.id} />
          {:else if t.kind === "rdp"}
            <RdpView hostId={t.hostId} visible={app.active === t.id} />
          {:else if t.kind === "sftp"}
            <SftpView hostId={t.hostId} proto={t.proto ?? "sftp"} visible={app.active === t.id} />
          {/if}
        </div>
      {/each}
    </div>
  </main>
</div>

<HelpPanel />
{#if app.csvOpen}<CsvImport />{/if}
{#if app.importToolsOpen}<ImportTools />{/if}
{#if app.adOpen}<AdImport />{/if}
{#if app.paletteOpen}<CommandPalette />{/if}
<ContextMenu />
<DialogHost />
<VarsDialog />
{#if termState.searchOpen}<SessionSearch />{/if}
{#if app.locked}<LockScreen />{/if}
<SecondFactorPrompt />
{#if fsHint}<div class="fshint">{tr("F11 pour quitter le plein écran")}</div>{/if}
{#if dnd.active}
  <div class="dragghost" class:none={dnd.over === null} style="left:{dnd.x + 14}px;top:{dnd.y + 10}px">{dnd.label}</div>
{/if}

<style>
  .newtab {
    padding: 5px;
    margin-left: 2px;
  }
  .fshint {
    position: fixed;
    top: 14px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 1000;
    padding: 6px 14px;
    border-radius: 8px;
    background: rgba(0, 0, 0, 0.75);
    color: #fff;
    font-size: 13px;
    pointer-events: none;
  }
  .q {
    display: inline-grid;
    place-items: center;
    width: 15px;
    height: 15px;
    border: 1.5px solid currentColor;
    border-radius: 50%;
    font-size: 10px;
    font-weight: 700;
    line-height: 1;
  }
  .prod {
    font-size: 9px;
    font-weight: 700;
    padding: 0 5px;
    border-radius: 6px;
    background: var(--danger);
    color: #fff;
  }
  .dragghost {
    position: fixed;
    z-index: 1000;
    pointer-events: none;
    padding: 3px 10px;
    border-radius: 6px;
    background: var(--accent);
    color: #fff;
    font-size: 12px;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.3);
    white-space: nowrap;
  }
  .dragghost.none {
    opacity: 0.6;
    background: var(--text-3);
  }
  .shell {
    display: flex;
    height: 100vh;
  }
  main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .tabs {
    display: flex;
    align-items: center;
    gap: 2px;
    padding: 6px 8px 0;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    height: 40px;
    flex: none;
    overflow-x: auto;
  }
  .tab {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 33px;
    padding: 0 6px 0 12px;
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: 8px 8px 0 0;
    color: var(--text-2);
    background: transparent;
    cursor: pointer;
    max-width: 220px;
  }
  .tab.home {
    padding: 0 12px;
  }
  .tab:hover {
    background: var(--bg-hover);
  }
  .tab.on {
    background: var(--bg);
    border-color: var(--border);
    color: var(--text);
  }
  .label {
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .x {
    padding: 4px;
    line-height: 0;
    border: none;
  }
  .content {
    flex: 1;
    position: relative;
    min-height: 0;
  }
  .view {
    position: absolute;
    inset: 0;
  }
  .view.scroll {
    overflow: auto;
  }
  .view.hidden {
    visibility: hidden;
    pointer-events: none;
  }
</style>
