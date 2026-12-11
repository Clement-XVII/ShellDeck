<script lang="ts">
  // Recherche dans toutes les sessions ouvertes (F18), Ctrl+Maj+K.
  import Icon from "./Icon.svelte";
  import { allTerms, revealPane, searchAll, termState, type SearchHit } from "./termreg.svelte";
  import { t } from "./i18n.svelte";

  let q = $state("");
  let input: HTMLInputElement | undefined = $state();
  let hits = $state<SearchHit[]>([]);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const count = allTerms().length;

  $effect(() => {
    input?.focus();
  });
  $effect(() => {
    const v = q;
    clearTimeout(timer);
    timer = setTimeout(() => (hits = searchAll(v)), 150);
  });

  function open(h: SearchHit) {
    termState.searchOpen = false;
    revealPane(h.paneId);
    const e = allTerms().find((x) => x.paneId === h.paneId);
    if (e) {
      e.term.scrollToLine(Math.max(0, h.line - 5));
      e.search.findNext(q.trim(), { caseSensitive: false });
    }
  }
  const groups = $derived.by(() => {
    const m = new Map<string, { title: string; list: SearchHit[] }>();
    for (const h of hits) {
      if (!m.has(h.paneId)) m.set(h.paneId, { title: h.title, list: [] });
      m.get(h.paneId)!.list.push(h);
    }
    return [...m.entries()];
  });
</script>

<div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (termState.searchOpen = false)}>
  <div class="box" role="dialog" aria-modal="true" aria-label={t("Rechercher dans toutes les sessions")}>
    <div class="input">
      <Icon name="search" />
      <input bind:this={input} bind:value={q} onkeydown={(e) => e.key === "Escape" && (termState.searchOpen = false)}
        placeholder={t("Rechercher dans toutes les sessions ouvertes…")} />
      <span class="muted small">{count} {t("terminal(aux)")}</span>
    </div>
    <div class="results">
      {#each groups as [id, g] (id)}
        <div class="group">{g.title} <span class="muted small">({g.list.length})</span></div>
        {#each g.list as h (h.line)}
          <button class="item mono" onclick={() => open(h)}><span class="muted">{h.line + 1}</span> {h.text}</button>
        {/each}
      {:else}
        <p class="muted empty">{q.trim() ? t("Aucun résultat.") : t("Tapez un texte : les tampons de tous les terminaux ouverts sont parcourus.")}</p>
      {/each}
    </div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.35);
    z-index: 60;
    display: flex;
    justify-content: center;
    padding-top: 10vh;
  }
  .box {
    width: min(820px, 94vw);
    max-height: 70vh;
    display: flex;
    flex-direction: column;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .input {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 14px;
    border-bottom: 1px solid var(--border);
    color: var(--text-3);
  }
  .input input {
    flex: 1;
    border: none;
    background: transparent;
    padding: 14px 0;
    font-size: 15px;
  }
  .results {
    overflow: auto;
    padding: 6px;
  }
  .group {
    font-weight: 600;
    padding: 8px 8px 2px;
  }
  .item {
    display: block;
    width: 100%;
    text-align: left;
    background: transparent;
    border: none;
    padding: 3px 10px;
    font-size: 12px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .item:hover {
    background: var(--accent-soft);
  }
  .empty {
    padding: 14px;
  }
</style>
