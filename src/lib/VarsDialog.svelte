<script lang="ts">
  // Saisie des variables typées d'un modèle, avec aperçu du script final (F13).
  import { app } from "./state.svelte";
  import { fillVars, varsReq } from "./tplvars.svelte";
  import { t } from "./i18n.svelte";

  const req = $derived(varsReq.current);
  let values = $state<Record<string, string>>({});
  let error = $state("");

  $effect(() => {
    if (req) {
      values = Object.fromEntries(req.vars.map((v) => [v.name, v.def || (v.type === "liste" ? (v.options[0] ?? "") : "")]));
      error = "";
    }
  });
  const preview = $derived(req ? fillVars(req.script, values) : "");

  function close(result: string | null) {
    const r = varsReq.current;
    varsReq.current = null;
    r?.resolve(result);
  }
  function ok() {
    if (!req) return;
    for (const v of req.vars) {
      const x = (values[v.name] ?? "").trim();
      if (!x) return (error = t("« {name} » est obligatoire.", { name: v.name }));
      if (v.type === "nombre" && !/^-?\d+([.,]\d+)?$/.test(x)) return (error = t("« {name} » doit être un nombre.", { name: v.name }));
    }
    close(preview);
  }
</script>

{#if req}
  <div class="backdrop" role="presentation">
    <div class="dialog card" role="dialog" aria-modal="true">
      <h2>{t("Paramètres du modèle")}</h2>
      <div class="form">
        {#each req.vars as v (v.name)}
          <label class="field">{v.name}{v.type !== "texte" ? ` (${t(v.type)})` : ""}
            {#if v.type === "liste"}
              <select bind:value={values[v.name]}>{#each v.options as o}<option value={o}>{o}</option>{/each}</select>
            {:else if v.type === "hôte"}
              <select bind:value={values[v.name]}>
                <option value="">{t("— choisir —")}</option>
                {#each app.inventory.hosts as h (h.id)}<option value={h.address}>{h.name} ({h.address})</option>{/each}
              </select>
            {:else}
              <input bind:value={values[v.name]} inputmode={v.type === "nombre" ? "decimal" : "text"} />
            {/if}
          </label>
        {/each}
      </div>
      <span class="small muted">{t("Aperçu du script qui sera exécuté :")}</span>
      <pre class="mono preview">{preview}</pre>
      {#if error}<p class="err small">{error}</p>{/if}
      <div class="row"><span class="grow"></span>
        <button class="ghost" onclick={() => close(null)}>{t("Annuler")}</button>
        <button class="primary" onclick={ok}>{t("Continuer")}</button></div>
    </div>
  </div>
{/if}

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
    z-index: 70;
  }
  .dialog {
    width: min(720px, 94vw);
    max-height: 90vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .form {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 10px;
  }
  .preview {
    max-height: 220px;
    overflow: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px;
    margin: 0;
    white-space: pre-wrap;
  }
  .err {
    color: var(--danger);
    margin: 0;
  }
</style>
