<script lang="ts">
  // Choix d'hôtes par dossiers repliables (mosaïque, ajout d'un écran).
  import Icon from "./Icon.svelte";
  import { hostIcon, app, folderPath, savePref } from "./state.svelte";
  import type { Folder, Host } from "./api";
  import { t } from "./i18n.svelte";

  let {
    selected = [],
    filter = "",
    mode = "check",
    full = false,
    ontoggle,
  }: {
    selected?: string[];
    filter?: string;
    /** « check » : cases à cocher (dossiers inclus) ; « pick » : un clic choisit l'hôte. */
    mode?: "check" | "pick";
    /** Plus de place : cases non cochées désactivées. */
    full?: boolean;
    ontoggle: (ids: string[], on: boolean) => void;
  } = $props();

  let open = $state<Record<string, boolean>>((() => {
    try {
      return JSON.parse(localStorage.getItem("shelldeck.pickerOpen") ?? "{}");
    } catch {
      return {};
    }
  })());
  function toggleOpen(id: string) {
    open[id] = !open[id];
    savePref("pickerOpen", $state.snapshot(open));
  }

  const q = $derived(filter.trim().toLowerCase());
  const usable = $derived(app.inventory.hosts.filter((h) => h.protocol !== "serial"));
  const match = (h: Host) => !q || (h.name + " " + h.address + " " + h.tags.join(" ") + " " + folderPath(h.folderId)).toLowerCase().includes(q);
  const byName = (a: { name: string }, b: { name: string }) => a.name.localeCompare(b.name);
  const byHost = (a: Host, b: Host) => (a.order ?? 1e9) - (b.order ?? 1e9) || a.name.localeCompare(b.name);

  /** Hôtes visibles d'un dossier et de ses sous-dossiers. */
  function deep(fid: string): Host[] {
    const out = usable.filter((h) => h.folderId === fid && match(h));
    for (const c of app.inventory.folders.filter((f) => f.parentId === fid)) out.push(...deep(c.id));
    return out;
  }
  const roots = $derived(app.inventory.folders.filter((f) => !f.parentId).sort(byName));
  const rootHosts = $derived(usable.filter((h) => !h.folderId && match(h)).sort(byHost));
</script>

{#snippet hostRow(h: Host, depth: number)}
  {@const on = selected.includes(h.id)}
  {#if mode === "check"}
    <label class="item" class:on class:full={!on && full} style="padding-left:{8 + depth * 16}px">
      <input type="checkbox" checked={on} disabled={!on && full} onchange={() => ontoggle([h.id], !on)} />
      <Icon name={hostIcon(h)} size={14} />
      <span class="name ellipsis">{h.name}</span>
      <span class="muted small mono ellipsis">{h.address}</span>
    </label>
  {:else}
    <button class="item pick" style="padding-left:{8 + depth * 16}px" onclick={() => ontoggle([h.id], true)}>
      <Icon name={hostIcon(h)} size={14} />
      <span class="name ellipsis">{h.name}</span>
      <span class="muted small mono ellipsis">{h.address}</span>
    </button>
  {/if}
{/snippet}

{#snippet folderRow(f: Folder, depth: number)}
  {@const all = deep(f.id)}
  {#if all.length}
    {@const isOpen = !!q || !!open[f.id]}
    {@const nOn = all.filter((h) => selected.includes(h.id)).length}
    <div class="frow" style="padding-left:{4 + depth * 16}px">
      <button class="ghost icon chev" onclick={() => toggleOpen(f.id)} title={isOpen ? t("Replier") : t("Déplier")}>
        <Icon name={isOpen ? "chevron-down" : "chevron-right"} size={12} /></button>
      {#if mode === "check"}
        <input type="checkbox" checked={nOn === all.length} indeterminate={nOn > 0 && nOn < all.length}
          title={t("Cocher / décocher tout le dossier")} onchange={() => ontoggle(all.map((h) => h.id), nOn < all.length)} />
      {/if}
      <button class="fname" onclick={() => toggleOpen(f.id)}><Icon name="folder" size={14} /> {f.name}
        <span class="muted small">{nOn ? `${nOn}/` : ""}{all.length}</span></button>
    </div>
    {#if isOpen}
      {#each app.inventory.folders.filter((c) => c.parentId === f.id).sort(byName) as c (c.id)}{@render folderRow(c, depth + 1)}{/each}
      {#each usable.filter((h) => h.folderId === f.id && match(h)).sort(byHost) as h (h.id)}{@render hostRow(h, depth + 1)}{/each}
    {/if}
  {/if}
{/snippet}

<div class="tree">
  {#each roots as f (f.id)}{@render folderRow(f, 0)}{/each}
  {#each rootHosts as h (h.id)}{@render hostRow(h, 0)}{/each}
  {#if !roots.some((f) => deep(f.id).length) && !rootHosts.length}<p class="muted small">{t("Aucune machine.")}</p>{/if}
</div>

<style>
  .tree {
    display: flex;
    flex-direction: column;
  }
  .frow {
    display: flex;
    align-items: center;
    gap: 4px;
    min-height: 28px;
  }
  .chev {
    padding: 2px;
  }
  .fname {
    display: flex;
    align-items: center;
    gap: 6px;
    background: none;
    border: none;
    padding: 2px 4px;
    font-weight: 600;
    color: var(--text-2);
    text-align: left;
  }
  .item {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 28px;
    padding-right: 8px;
    border-radius: 6px;
    cursor: pointer;
    min-width: 0;
  }
  .item.pick {
    background: none;
    border: none;
    width: 100%;
    text-align: left;
  }
  .item:hover {
    background: var(--bg-hover);
  }
  .item.on {
    background: var(--accent-soft);
  }
  .item.full {
    opacity: 0.5;
  }
  .name {
    font-weight: 600;
    flex: 0 1 auto;
  }
  .ellipsis {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
