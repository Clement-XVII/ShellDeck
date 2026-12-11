<script lang="ts">
  import Icon from "./Icon.svelte";
  import { api, defaultSsh, errMsg, type CsvMapping, type CsvPreview, type ImportDefaults, type ImportReport, type MachineType } from "./api";
  import { app, folderPath, refreshInventory } from "./state.svelte";
  import { t } from "./i18n.svelte";

  let path = $state("");
  let token = "";
  let preview = $state<CsvPreview | null>(null);
  let mapping = $state<CsvMapping | null>(null);
  let error = $state("");
  let busy = $state(false);
  let report = $state<ImportReport | null>(null);
  let tagsText = $state("");
  let defaults: ImportDefaults = $state({
    folderId: app.folderFilter, protocol: "ssh", port: null, username: null, keyId: null, passwordId: null,
    machineType: "windows" as MachineType, tags: [], ssh: defaultSsh(), skipDuplicates: true,
  });

  const folders = $derived(
    app.inventory.folders.map((f) => ({ id: f.id, label: folderPath(f.id) })).sort((a, b) => a.label.localeCompare(b.label)),
  );
  const columns = $derived(
    preview
      ? preview.headers.map((h, i) => ({ i, label: mapping?.hasHeader ? `${i + 1}. ${h}` : t("Colonne {n} ({name})", { n: i + 1, name: h }) }))
      : [],
  );
  const dataRows = $derived(preview ? preview.rows.slice(mapping?.hasHeader ? 1 : 0, (mapping?.hasHeader ? 1 : 0) + 8) : []);

  async function pick() {
    const picked = await api.pickPath("open", t("Liste d'hôtes CSV"), undefined, [{ name: t("CSV / texte"), extensions: ["csv", "txt", "tsv"] }]);
    if (!picked) return;
    path = picked.path;
    token = picked.token;
    error = "";
    report = null;
    try {
      preview = await api.csvPreview(token);
      mapping = { ...preview.suggested };
    } catch (e) {
      error = errMsg(e);
      preview = null;
    }
  }

  async function doImport() {
    if (!preview || !mapping) return;
    busy = true;
    error = "";
    try {
      defaults.tags = tagsText.split(/[,;\s]+/).filter(Boolean);
      report = await api.csvImport(token, $state.snapshot(mapping) as CsvMapping, $state.snapshot(defaults) as ImportDefaults);
      await refreshInventory();
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  function optCol(v: string): number | null {
    return v === "" ? null : Number(v);
  }
</script>

<div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (app.csvOpen = false)}>
  <div class="modal card" role="dialog" aria-modal="true" aria-label={t("Import CSV")}>
    <div class="row head">
      <h2><Icon name="import" /> {t("Importer des hôtes depuis un CSV")}</h2>
      <span class="grow"></span>
      <button class="ghost icon" onclick={() => (app.csvOpen = false)}><Icon name="close" /></button>
    </div>

    <div class="row">
      <input class="grow mono" readonly value={path} placeholder={t("Choisissez un fichier (ex. liste Machines;Noms)…")} />
      <button class="primary" onclick={pick}>{t("Parcourir…")}</button>
    </div>
    {#if error}<p class="error">{error}</p>{/if}

    {#if preview && mapping}
      <p class="muted small">{t("{n} ligne(s) · séparateur « {delim} » · encodage {enc}", { n: preview.totalRows, delim: preview.delimiter, enc: preview.encoding })}</p>

      <div class="cols">
        <section>
          <h3>{t("Correspondance des colonnes")}</h3>
          <label class="row"><input type="checkbox" bind:checked={mapping.hasHeader} /> {t("La première ligne est un en-tête")}</label>
          <label class="field">{t("Adresse / nom DNS *")}
            <select bind:value={mapping.address}>{#each columns as c}<option value={c.i}>{c.label}</option>{/each}</select></label>
          {#each [["name", t("Nom affiché")], ["folder", t("Dossier (chemin A/B)")], ["tags", t("Tags")], ["port", t("Port")], ["username", t("Utilisateur")]] as [key, label]}
            <label class="field">{label}
              <select value={mapping[key as keyof CsvMapping] ?? ""}
                onchange={(e) => ((mapping as any)[key] = optCol((e.target as HTMLSelectElement).value))}>
                <option value="">{t("— Aucune —")}</option>
                {#each columns as c}<option value={c.i}>{c.label}</option>{/each}
              </select></label>
          {/each}
        </section>

        <section>
          <h3>{t("Valeurs par défaut (copiées dans chaque hôte)")}</h3>
          <label class="field">{t("Dossier de destination")}
            <select bind:value={defaults.folderId}>
              <option value={null}>{t("— Racine —")}</option>
              {#each folders as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
            </select></label>
          <div class="row">
            <label class="field grow">{t("Utilisateur")}<input bind:value={defaults.username} placeholder="DOMAINE\admin" /></label>
            <label class="field" style="width:90px">{t("Port")}<input type="number" value={defaults.port ?? ""}
              oninput={(e) => (defaults.port = optCol((e.target as HTMLInputElement).value))} placeholder="22" /></label>
          </div>
          <label class="field">{t("Type de machine")}
            <select bind:value={defaults.machineType}>
              <option value="windows">Windows</option><option value="linux">Linux</option><option value="cisco">Cisco</option>
              <option value="stormshield">Stormshield</option><option value="network">{t("Réseau")}</option><option value="unknown">{t("Générique")}</option>
            </select></label>
          {#if app.vault.unlocked}
            <label class="field">{t("Clé SSH")}
              <select bind:value={defaults.keyId}>
                <option value={null}>{t("— Aucune —")}</option>
                {#each app.credentials.filter((c) => c.kind === "sshKey") as k (k.id)}<option value={k.id}>{k.name}</option>{/each}
              </select></label>
          {:else}
            <p class="muted small"><Icon name="lock" size={12} /> {t("Déverrouillez le coffre pour associer une clé à l'import.")}</p>
          {/if}
          <label class="field">{t("Tags")}<input bind:value={tagsText} placeholder="parc, prod" /></label>
          <label class="row"><input type="checkbox" bind:checked={defaults.skipDuplicates} /> {t("Ignorer les hôtes déjà présents (même adresse:port)")}</label>
        </section>
      </div>

      <h3>{t("Aperçu")}</h3>
      <div class="preview">
        <table class="list">
          <thead><tr><th>{t("Adresse")}</th><th>{t("Nom")}</th><th>{t("Dossier")}</th><th>{t("Tags")}</th></tr></thead>
          <tbody>
            {#each dataRows as r}
              <tr>
                <td class="mono">{r[mapping.address] ?? ""}</td>
                <td>{mapping.name != null ? r[mapping.name] ?? "" : r[mapping.address] ?? ""}</td>
                <td class="muted">{mapping.folder != null ? r[mapping.folder] ?? "" : ""}</td>
                <td class="muted">{mapping.tags != null ? r[mapping.tags] ?? "" : ""}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      {#if report}
        <div class="report">
          <strong>{t("{n} hôte(s) importé(s)", { n: report.added })}</strong>{#if report.skipped}, {t("{n} doublon(s) ignoré(s)", { n: report.skipped })}{/if}.
          {#if report.errors.length}
            <ul class="error small">{#each report.errors.slice(0, 10) as e}<li>{e}</li>{/each}</ul>
          {/if}
        </div>
      {/if}

      <div class="row">
        <span class="grow"></span>
        <button onclick={() => (app.csvOpen = false)}>{t("Fermer")}</button>
        <button class="primary" disabled={busy} onclick={doImport}>{busy ? t("Import…") : t("Importer {n} ligne(s)", { n: preview.totalRows })}</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
    z-index: 50;
  }
  .modal {
    width: min(980px, 94vw);
    max-height: 90vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
    box-shadow: var(--shadow);
  }
  .head h2 {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .cols {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 18px;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .preview {
    max-height: 220px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .report {
    background: var(--accent-soft);
    padding: 10px 12px;
    border-radius: 8px;
  }
</style>
