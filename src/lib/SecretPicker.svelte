<script lang="ts">
  // Liste déroulante compacte : dossiers du coffre et/ou mots de passe individuels associés à un hôte.
  import Icon from "./Icon.svelte";
  import { app } from "./state.svelte";
  import { t } from "./i18n.svelte";

  let {
    secretIds = $bindable(),
    folderIds = $bindable(),
  }: { secretIds: string[]; folderIds: string[] } = $props();

  let open = $state(false);
  let filter = $state("");
  let root: HTMLDivElement;

  const passwords = $derived(app.credentials.filter((c) => c.kind === "password"));
  const q = $derived(filter.trim().toLowerCase());
  const match = (s: string) => !q || s.toLowerCase().includes(q);
  const folders = $derived(app.vaultFolders.filter((f) => match(f.name) || passwords.some((p) => p.folderId === f.id && match(p.name))));
  const groups = $derived([
    ...app.vaultFolders.map((f) => ({ id: f.id, name: f.name, items: passwords.filter((p) => p.folderId === f.id) })),
    { id: "", name: t("Sans dossier"), items: passwords.filter((p) => !p.folderId || !app.vaultFolders.some((f) => f.id === p.folderId)) },
  ].map((g) => ({ ...g, items: g.items.filter((p) => match(p.name) || match(p.username ?? "") || match(g.name)) })).filter((g) => g.items.length));

  const summary = $derived.by(() => {
    const parts = [
      ...app.vaultFolders.filter((f) => folderIds.includes(f.id)).map((f) => `📁 ${f.name}`),
      ...passwords.filter((p) => secretIds.includes(p.id)).map((p) => p.name),
    ];
    if (!parts.length) return t("Aucun");
    return parts.length <= 3 ? parts.join(", ") : `${parts.slice(0, 2).join(", ")} +${parts.length - 2}`;
  });

  function toggle(list: string[], id: string): string[] {
    return list.includes(id) ? list.filter((x) => x !== id) : [...list, id];
  }

  function onWindowDown(e: PointerEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }
</script>

<svelte:window onpointerdown={onWindowDown} />

<div class="picker" bind:this={root}>
  <button type="button" class="trigger" onclick={() => (open = !open)} aria-expanded={open}>
    <Icon name="key" size={13} />
    <span class="sum">{summary}</span>
    <Icon name={open ? "chevron-down" : "chevron-right"} size={12} />
  </button>
  {#if open}
    <div class="pop card">
      <input placeholder={t("Filtrer (nom, utilisateur, dossier)…")} bind:value={filter} />
      <div class="scroll">
        {#if folders.length}
          <div class="head">{t("Dossiers entiers (tous leurs mots de passe)")}</div>
          {#each folders as f (f.id)}
            <label class="row item">
              <input type="checkbox" checked={folderIds.includes(f.id)} onchange={() => (folderIds = toggle(folderIds, f.id))} />
              <Icon name="folder" size={13} /> {f.name}
              <span class="muted small">{passwords.filter((p) => p.folderId === f.id).length}</span>
            </label>
          {/each}
        {/if}
        {#each groups as g (g.id)}
          <div class="head">{g.name}</div>
          {#each g.items as p (p.id)}
            {@const viaFolder = !!p.folderId && folderIds.includes(p.folderId)}
            <label class="row item" class:dim={viaFolder} title={viaFolder ? t("Déjà inclus par son dossier") : ""}>
              <input type="checkbox" checked={viaFolder || secretIds.includes(p.id)} disabled={viaFolder}
                onchange={() => (secretIds = toggle(secretIds, p.id))} />
              {p.name}{#if p.username}<span class="muted small">({p.username})</span>{/if}
            </label>
          {/each}
        {:else}
          <p class="muted small pad">{passwords.length ? t("Aucun résultat.") : t("Aucun mot de passe dans le coffre.")}</p>
        {/each}
      </div>
      <div class="foot">
        <button type="button" class="ghost small" onclick={() => { secretIds = []; folderIds = []; }}>{t("Tout décocher")}</button>
        <span class="grow"></span>
        <button type="button" class="small" onclick={() => (open = false)}>OK</button>
      </div>
    </div>
  {/if}
</div>

<style>
  .picker {
    position: relative;
  }
  .trigger {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    text-align: left;
  }
  .sum {
    flex: 1;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .pop {
    position: absolute;
    z-index: 50;
    top: calc(100% + 4px);
    left: 0;
    right: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
  }
  .scroll {
    max-height: 280px;
    overflow: auto;
  }
  .head {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-3);
    padding: 8px 4px 2px;
  }
  .item {
    gap: 7px;
    padding: 3px 4px;
    border-radius: 4px;
  }
  .item:hover {
    background: var(--bg-hover);
  }
  .item.dim {
    opacity: 0.6;
  }
  .pad {
    padding: 6px;
  }
  .foot {
    display: flex;
    align-items: center;
    border-top: 1px solid var(--border);
    padding-top: 6px;
  }
</style>
