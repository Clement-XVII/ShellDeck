<script lang="ts">
  import Icon from "./Icon.svelte";
  import TerminalPane from "./TerminalPane.svelte";
  import { addPaneToGrid, closePane, GRID_MAX, isPanel, layoutRects, shells, splitPane, type Tab } from "./state.svelte";
  import HostTreePicker from "./HostTreePicker.svelte";
  import Panel from "./Panel.svelte";
  import { detachPane } from "./detach.svelte";
  import { t } from "./i18n.svelte";

  function trackSession(paneId: string, id: string | null) {
    tab.sessions ??= {};
    if (id) tab.sessions[paneId] = id;
    else delete tab.sessions[paneId];
  }

  let { tab, visible, detached = false }: { tab: Extract<Tab, { kind: "terminal" }>; visible: boolean; detached?: boolean } = $props();
  // Les panneaux sont rendus à plat et positionnés en % : un split ne démonte
  // jamais un terminal existant (la session reste ouverte).
  const rects = $derived(layoutRects(tab.root));
  const multi = $derived(rects.length > 1);
  const included = $derived(rects.filter((r) => !(tab.excluded ?? []).includes(r.id)).length);

  // Fonctions d'écriture de chaque panneau, pour la diffusion (frappe et collage).
  const writers = new Map<string, (d: string) => void>();
  function broadcastInput(d: string) {
    for (const [id, w] of writers) if (!(tab.excluded ?? []).includes(id)) w(d);
  }

  // Ajout d'un écran à la mosaïque ouverte.
  let adding = $state(false);
  let addFilter = $state("");
  const full = $derived(rects.length >= GRID_MAX);
  function addScreen(hostId: string) {
    if (addPaneToGrid(tab, hostId)) {
      adding = false;
      addFilter = "";
    }
  }

  function togglePane(id: string) {
    tab.excluded ??= [];
    if (!tab.broadcast) {
      tab.broadcast = true;
      return;
    }
    const i = tab.excluded.indexOf(id);
    if (i >= 0) tab.excluded.splice(i, 1);
    else tab.excluded.push(id);
  }
</script>

<div class="area">
  {#if multi}
    <div class="toolbar" class:on={tab.broadcast}>
      <button class="toggle" class:on={tab.broadcast} onclick={() => (tab.broadcast = !tab.broadcast)}>
        <Icon name="broadcast" size={14} /> {t("Frappe synchronisée :")} {tab.broadcast ? t("ACTIVÉE") : t("désactivée")}
      </button>
      {#if tab.broadcast}
        <span class="small" title={t("Clavier et collage envoyés aux panneaux inclus. Cliquez sur l'icône de diffusion d'un panneau pour l'exclure.")}>→ <strong>{included}/{rects.length}</strong></span>
        {#if (tab.excluded ?? []).length}
          <button class="ghost small" onclick={() => (tab.excluded = [])}>{t("Tout réintégrer")}</button>
        {/if}
      {/if}
      <span class="grow"></span>
      <button class="ghost small addbtn" class:on={adding} disabled={full} title={full ? t("Mosaïque pleine ({n} panneaux)", { n: GRID_MAX }) : t("Ajouter un écran à la mosaïque")}
        onclick={() => (adding = !adding)}><Icon name="plus" size={13} /> {t("Écran")}</button>
    </div>
    {#if adding}
      <div class="addpop card">
        <div class="row">
          <input class="grow" placeholder={t("Filtrer…")} bind:value={addFilter} />
          <button class="ghost icon" title={t("Fermer")} onclick={() => (adding = false)}><Icon name="close" size={12} /></button>
        </div>
        {#if shells.profiles.length}
          <div class="locals">
            {#each shells.profiles as sp (sp.id)}
              <button class="ghost small" onclick={() => addScreen("local:" + sp.id)}><Icon name="terminal" size={12} /> {sp.name}</button>
            {/each}
          </div>
        {/if}
        <div class="addlist">
          <HostTreePicker mode="pick" filter={addFilter} ontoggle={(ids) => ids[0] && addScreen(ids[0])} />
        </div>
      </div>
    {/if}
  {/if}
  <div class="panes" class:with-bar={multi}>
    {#each rects as r (r.id)}
      {@const isIn = !(tab.excluded ?? []).includes(r.id)}
      <div class="slot" style="left:{r.x}%;top:{r.y}%;width:{r.w}%;height:{r.h}%">
        {#if isPanel(r.hostId)}
          <Panel id={r.hostId} onclose={() => closePane(tab, r.id)} />
        {:else}
        <TerminalPane
          hostId={r.hostId}
          paneId={r.id}
          deferred={r.deferred}
          {visible}
          focused={tab.focusedPane === r.id}
          broadcast={tab.broadcast && isIn}
          tabBroadcast={tab.broadcast}
          onfocus={() => (tab.focusedPane = r.id)}
          onsplit={(d) => splitPane(tab, r.id, d)}
          onclose={() => closePane(tab, r.id)}
          onbroadcast={broadcastInput}
          ontogglebroadcast={() => togglePane(r.id)}
          register={(w) => (w ? writers.set(r.id, w) : writers.delete(r.id))}
          attachId={tab.sessions?.[r.id]}
          onsession={(id) => trackSession(r.id, id)}
          ondetach={detached && rects.length === 1 ? undefined : () => detachPane(tab, r.id)}
          broadcastCount={included}
        />
        {/if}
      </div>
    {/each}
  </div>
</div>

<style>
  .area {
    position: absolute;
    inset: 0;
  }
  .toolbar {
    height: 32px;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 0 10px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
  }
  .toolbar.on {
    background: rgba(227, 160, 8, 0.12);
    border-bottom-color: rgba(227, 160, 8, 0.4);
    color: var(--warn);
  }
  .grow {
    flex: 1;
  }
  .addbtn.on {
    background: var(--accent-soft);
  }
  .addpop {
    position: absolute;
    right: 8px;
    top: 34px;
    z-index: 20;
    width: min(380px, 90%);
    display: flex;
    flex-direction: column;
    gap: 6px;
    box-shadow: var(--shadow);
    color: var(--text);
  }
  .addlist {
    max-height: 50vh;
    overflow: auto;
  }
  .locals {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .toggle {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    font-size: 12px;
  }
  .toggle.on {
    background: var(--warn);
    border-color: var(--warn);
    color: #1b1f27;
    font-weight: 600;
  }
  .panes {
    position: absolute;
    inset: 0;
  }
  .panes.with-bar {
    top: 32px;
  }
  .slot {
    position: absolute;
    padding: 1px;
  }
</style>
