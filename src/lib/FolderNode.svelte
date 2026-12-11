<script lang="ts">
  import FolderNode from "./FolderNode.svelte";
  import HostRow from "./HostRow.svelte";
  import Icon from "./Icon.svelte";
  import { app, compareHosts, savePref, goHome } from "./state.svelte";
  import { dropFolder, folderMenu, moveFolder } from "./actions.svelte";
  import { dnd, startDrag, wasDragging } from "./dnd.svelte";
  import type { Folder } from "./api";
  import { t } from "./i18n.svelte";

  let { folder, depth = 0 }: { folder: Folder; depth?: number } = $props();

  const children = $derived(
    app.inventory.folders.filter((f) => f.parentId === folder.id).sort((a, b) => a.name.localeCompare(b.name)),
  );
  const hosts = $derived(
    app.inventory.hosts.filter((h) => h.folderId === folder.id).sort(compareHosts),
  );
  const collapsed = $derived(!!app.collapsed[folder.id]);
  const over = $derived(dnd.active && dnd.over === folder.id);

  /** Vrai si `id` est ce dossier ou l'un de ses sous-dossiers (dépôt interdit). */
  function insideSelf(id: string): boolean {
    let cur: string | null = id;
    for (let i = 0; cur && i < 64; i++) {
      if (cur === folder.id) return true;
      cur = app.inventory.folders.find((f) => f.id === cur)?.parentId ?? null;
    }
    return false;
  }

  function toggle() {
    app.collapsed[folder.id] = !collapsed;
    savePref("collapsed", app.collapsed);
  }
</script>

<div
  class="folder"
  class:over
  class:active={app.folderFilter === folder.id}
  style="padding-left:{8 + depth * 14}px"
  role="treeitem"
  aria-selected={app.folderFilter === folder.id}
  aria-expanded={!collapsed}
  tabindex="-1"
  data-drop={folder.id}
  onpointerdown={(e) => startDrag(e, folder.name, (t) => moveFolder(folder.id, dropFolder(t)), (t) => { const f = dropFolder(t); return f === null || !insideSelf(f); })}
  onclick={() => { if (wasDragging()) return; app.folderFilter = folder.id; app.editing = null; app.page = "hosts"; goHome(); }}
  ondblclick={toggle}
  oncontextmenu={(e) => folderMenu(e, folder)}
  onkeydown={(e) => e.key === "Enter" && toggle()}
>
  <button class="ghost caret" onclick={(e) => { e.stopPropagation(); toggle(); }} aria-label={t("Déplier")}>
    <Icon name={collapsed ? "chevron-right" : "chevron-down"} size={12} />
  </button>
  <Icon name="folder" size={15} />
  <span class="name">{folder.name}</span>
  <span class="count">{hosts.length || ""}</span>
</div>
{#if !collapsed}
  {#each children as c (c.id)}
    <FolderNode folder={c} depth={depth + 1} />
  {/each}
  {#each hosts as h (h.id)}
    <HostRow host={h} depth={depth + 1} />
  {/each}
{/if}

<style>
  .folder {
    display: flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding-right: 8px;
    border-radius: 6px;
    color: var(--text-2);
    cursor: pointer;
  }
  .folder:hover {
    background: var(--bg-hover);
  }
  .folder.active {
    color: var(--text);
    background: var(--bg-3);
  }
  .folder.over {
    outline: 1px dashed var(--accent);
  }
  .caret {
    padding: 2px;
    line-height: 0;
    border: none;
  }
  .name {
    flex: 1;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .count {
    font-size: 11px;
    color: var(--text-3);
  }
</style>
