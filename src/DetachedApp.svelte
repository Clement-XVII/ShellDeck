<script lang="ts">
  // Fenêtre « terminal détaché » : uniquement le ou les shells, plein écran avec F11.
  import { onMount } from "svelte";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import TerminalTab from "./lib/TerminalTab.svelte";
  import DialogHost from "./lib/DialogHost.svelte";
  import ContextMenu from "./lib/ContextMenu.svelte";
  import Icon from "./lib/Icon.svelte";
  import { api } from "./lib/api";
  import { t } from "./lib/i18n.svelte";
  import { app, keepSessions, refreshInventory, refreshShellProfiles, refreshVault } from "./lib/state.svelte";
  import { reattach, type TerminalTab as TTab } from "./lib/detach.svelte";

  const win = getCurrentWindow();
  let tab = $state<TTab | null>(null);
  let missing = $state(false);
  let fullscreen = $state(false);
  let hint = $state(false);
  let leaving = false;

  $effect(() => {
    document.documentElement.dataset.theme = app.prefs.theme;
  });

  async function toggleFullscreen() {
    fullscreen = !(await win.isFullscreen());
    await win.setFullscreen(fullscreen);
    if (fullscreen) {
      hint = true;
      setTimeout(() => (hint = false), 2500);
    }
  }

  // Activité signalée au minuteur de verrouillage du backend (au plus toutes les 20 s).
  let lastPing = 0;
  function activity() {
    const now = Date.now();
    if (now - lastPing < 20_000) return;
    lastPing = now;
    api.activityPing().catch(() => {});
  }

  // F11 intercepté avant xterm (phase de capture) : il ne part pas vers le serveur.
  function onKeyCapture(e: KeyboardEvent) {
    activity();
    if (e.key === "F11") {
      e.preventDefault();
      e.stopPropagation();
      toggleFullscreen();
    }
  }

  async function sendBack() {
    if (!tab) return;
    leaving = true;
    await reattach($state.snapshot(tab) as TTab);
    await win.destroy();
  }

  async function load() {
    await Promise.all([refreshInventory(), refreshVault(), refreshShellProfiles()]);
    const t = await api.detachTake<TTab>(win.label).catch(() => null);
    if (!t) {
      missing = true;
      return;
    }
    tab = { ...t, excluded: t.excluded ?? [], sessions: t.sessions ?? {} };
    win.setTitle(`${t.title} — ShellDeck`);
  }

  onMount(() => {
    load();
    window.addEventListener("keydown", onKeyCapture, true);
    window.addEventListener("mousedown", activity, true);
    const unlisten = listen("inventory-changed", () => refreshInventory());
    // Fermeture de la fenêtre = fermeture de ses sessions (comme fermer un onglet).
    const unclose = win.onCloseRequested(async () => {
      if (leaving || !tab) return;
      for (const id of Object.values(tab.sessions ?? {})) {
        if (!keepSessions.has(id)) await api.sessionClose(id).catch(() => {});
      }
    });
    return () => {
      window.removeEventListener("keydown", onKeyCapture, true);
      window.removeEventListener("mousedown", activity, true);
      unlisten.then((f) => f());
      unclose.then((f) => f());
    };
  });
</script>

<div class="win">
  {#if !fullscreen}
    <div class="bar">
      <Icon name="terminal" size={14} />
      <span class="title">{tab?.title ?? "ShellDeck"}</span>
      <span class="grow"></span>
      <button class="ghost small" title={t("Plein écran (F11)")} onclick={toggleFullscreen}><Icon name="fullscreen" size={13} /> {t("Plein écran")}</button>
      <button class="ghost small" title={t("Renvoyer ce terminal dans la fenêtre principale (la session continue)")} onclick={sendBack}>
        <Icon name="home" size={13} /> {t("Rattacher")}</button>
    </div>
  {/if}
  <div class="body" class:full={fullscreen}>
    {#if tab}
      <TerminalTab {tab} visible={true} detached />
    {:else if missing}
      <p class="muted lost">{t("Ce terminal n'est plus disponible (fenêtre rechargée ?). Fermez cette fenêtre.")}</p>
    {/if}
  </div>
  {#if hint}<div class="hint">{t("F11 pour quitter le plein écran")}</div>{/if}
</div>

<ContextMenu />
<DialogHost />

<style>
  .win {
    height: 100vh;
    display: flex;
    flex-direction: column;
    background: var(--bg);
  }
  .bar {
    height: 32px;
    flex: none;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 8px 0 12px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    color: var(--text-2);
  }
  .title {
    font-weight: 600;
    color: var(--text);
  }
  .body {
    flex: 1;
    position: relative;
    min-height: 0;
  }
  .lost {
    padding: 24px;
  }
  .hint {
    position: fixed;
    top: 14px;
    left: 50%;
    transform: translateX(-50%);
    padding: 6px 14px;
    border-radius: 6px;
    background: rgba(0, 0, 0, 0.75);
    color: #fff;
    font-size: 12px;
    pointer-events: none;
  }
</style>
