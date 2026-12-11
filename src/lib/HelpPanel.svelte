<script lang="ts">
  // Aide intégrée (F1) : fiche de l'écran affiché, autres fiches et recherche.
  import Icon from "./Icon.svelte";
  import { app } from "./state.svelte";
  import { currentHelpKey, helpBook, helpDoc, type HelpKey } from "./help";
  import { t } from "./i18n.svelte";

  let topic = $state<HelpKey | null>(null);
  let q = $state("");
  // À chaque ouverture : fiche de l'écran courant.
  $effect(() => {
    if (app.helpOpen) {
      topic = currentHelpKey();
      q = "";
    }
  });
  const doc = $derived(topic ? helpDoc(topic) : null);
  const entries = $derived(Object.entries(helpBook()) as [HelpKey, ReturnType<typeof helpDoc>][]);
  const results = $derived.by(() => {
    const s = q.trim().toLowerCase();
    if (!s) return [];
    return entries.filter(([, d]) =>
      [d.title, d.intro, ...d.sections.flatMap((x) => [x.title, ...x.items])].some((v) => v.toLowerCase().includes(s)),
    );
  });
</script>

{#if app.helpOpen}
  <aside class="help" aria-label={t("Aide")}>
    <div class="head">
      <Icon name="search" size={14} />
      <input class="grow" bind:value={q} placeholder={t("Rechercher dans l'aide…")} />
      <button class="ghost icon" title={t("Fermer (F1)")} onclick={() => (app.helpOpen = false)}><Icon name="close" size={14} /></button>
    </div>
    <div class="body">
      {#if q.trim()}
        {#each results as [k, d] (k)}
          <button class="ghost topic" onclick={() => { topic = k; q = ""; }}>{d.title}</button>
        {:else}
          <p class="muted">{t("Aucun résultat.")}</p>
        {/each}
      {:else if doc}
        <h2>{doc.title}</h2>
        <p class="intro">{doc.intro}</p>
        {#each doc.sections as s (s.title)}
          <h3>{s.title}</h3>
          <ul>{#each s.items as it, i (i)}<li>{it}</li>{/each}</ul>
        {/each}
        <h3 class="others">{t("Autres écrans")}</h3>
        <div class="list">
          {#each entries.filter(([k]) => k !== topic) as [k, d] (k)}
            <button class="ghost topic" onclick={() => (topic = k)}>{d.title}</button>
          {/each}
        </div>
      {/if}
    </div>
  </aside>
{/if}

<style>
  .help {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(420px, 92vw);
    background: var(--bg-2);
    border-left: 1px solid var(--border);
    box-shadow: var(--shadow);
    z-index: 90;
    display: flex;
    flex-direction: column;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
  }
  .body {
    overflow: auto;
    padding: 14px 16px 24px;
    user-select: text;
  }
  h2 {
    margin-bottom: 6px;
  }
  h3 {
    margin-top: 16px;
    font-size: 13px;
    color: var(--text-2);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .intro {
    margin: 0;
    color: var(--text-2);
  }
  ul {
    margin: 6px 0 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .list {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 6px;
  }
  .topic {
    text-align: left;
    padding: 3px 8px;
  }
</style>
