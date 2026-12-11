<script lang="ts">
  // Mise à jour automatique : serveur HTTPS (manifeste latest.json), vérification et installation.
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, errMsg, Channel, type UpdateProgress } from "./api";
  import { app, savePref } from "./state.svelte";
  import { confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let current = $state("");
  let portable = $state(false);
  let busy = $state(false);
  let msg = $state("");
  let error = $state("");
  let pct = $state<number | null>(null);

  onMount(async () => {
    try {
      [current, portable] = await api.appVersion();
    } catch {
      /* hors application */
    }
  });
  $effect(() => {
    savePref("updateUrl", app.prefs.updateUrl);
    savePref("updateAuto", app.prefs.updateAuto);
  });

  async function check() {
    busy = true;
    msg = error = "";
    try {
      app.update = await api.updateCheck(app.prefs.updateUrl);
      msg = app.update ? "" : t("ShellDeck est à jour.");
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function install() {
    if (!app.update) return;
    if (!(await confirm(t("Mise à jour"), t("Installer la version {v} ? ShellDeck va se fermer (sessions ouvertes comprises) puis redémarrer.", { v: app.update.version }), false, t("Installer")))) return;
    busy = true;
    error = "";
    pct = 0;
    const ch = new Channel<UpdateProgress>();
    ch.onmessage = (p) => (pct = p.total ? Math.round((p.downloaded / p.total) * 100) : null);
    try {
      await api.updateInstall(app.prefs.updateUrl, ch);
    } catch (e) {
      error = errMsg(e);
      pct = null;
    } finally {
      busy = false;
    }
  }
</script>

<section class="card">
  <h3 title={t("Installeur signé par la clé ShellDeck : la signature est vérifiée avant installation.")}>{t("Mises à jour")}
    {#if current}<span class="muted small">· {current}</span>{/if}</h3>
  {#if portable}
    <p class="muted small">{t("Version portable : remplacez le dossier par la nouvelle version.")}</p>
  {:else}
    <label class="field" title={t("Adresse HTTPS du fichier latest.json publié avec chaque version.")}>{t("Serveur de mises à jour")}
      <input class="mono" bind:value={app.prefs.updateUrl} placeholder="https://serveur/shelldeck/latest.json" />
    </label>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.updateAuto} /> {t("Vérifier au démarrage")}</label>
    <div class="row">
      <button class="small-btn" disabled={busy || !app.prefs.updateUrl.trim()} onclick={check}><Icon name="refresh" size={13} /> {t("Vérifier")}</button>
      {#if app.update}
        <button class="small-btn primary" disabled={busy} onclick={install} title={app.update.notes ?? ""}>
          <Icon name="download" size={13} /> {t("Installer {v}", { v: app.update.version })}</button>
      {/if}
      {#if pct != null}<span class="muted small">{t("Téléchargement")} {pct} %</span>{/if}
      {#if msg}<span class="muted small">{msg}</span>{/if}
    </div>
    {#if error}<p class="error small">{error}</p>{/if}
  {/if}
</section>
