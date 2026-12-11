<script lang="ts">
  // Sauvegarde complète chiffrée (hôtes, dossiers, réglages, clés d'hôte, préférences, coffre en
  // option) et restauration, pour retrouver toute la configuration après une réinstallation.
  import Icon from "./Icon.svelte";
  import { api, errMsg, isCoreError, type BackupInspection } from "./api";
  import { app, applyUiPrefs, collectUiPrefs, refreshInventory, refreshVault } from "./state.svelte";
  import { alertBox, ask, confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  // Export
  let withVault = $state(true);
  let ePw = $state("");
  let ePw2 = $state("");
  let eBusy = $state(false);
  let eError = $state("");

  // Restauration
  let rPath = $state<string | null>(null);
  let rToken = "";
  let rNeedPw = $state(false);
  let rPw = $state("");
  let rInfo = $state<BackupInspection | null>(null);
  let rReplace = $state(false);
  let rApplySensitive = $state(false);
  let rAcceptUnauth = $state(false);
  let rBusy = $state(false);
  let rError = $state("");

  const today = () => new Date().toISOString().slice(0, 10);

  async function ensureUnlocked(): Promise<boolean> {
    if (!app.vault.exists || app.vault.unlocked) return true;
    return (await ask<boolean>({ kind: "unlock" })) === true;
  }

  async function doExport() {
    eError = "";
    const includeVault = withVault && app.vault.exists;
    if (ePw.length < 10) return (eError = t("Le mot de passe de la sauvegarde doit contenir au moins 10 caractères."));
    if (ePw !== ePw2) return (eError = t("Les deux mots de passe ne correspondent pas."));
    if (includeVault && !(await ensureUnlocked())) return;
    const picked = await api.pickPath("save", t("Exporter toute la configuration"), `shelldeck-sauvegarde-${today()}.json`, [
      { name: t("Sauvegarde ShellDeck"), extensions: ["json"] },
    ]);
    if (!picked) return;
    const path = picked.path;
    eBusy = true;
    try {
      const s = await api.backupExport(picked.token, collectUiPrefs(), ePw, includeVault);
      ePw = ePw2 = "";
      await alertBox(
        t("Sauvegarde créée"),
        t("{hosts} hôte(s), {folders} dossier(s), {known} clé(s) d'hôte", { hosts: s.hosts, folders: s.folders, known: s.knownHosts }) +
          (s.hasVault ? t(", coffre inclus") : t(", sans le coffre")) +
          t(".\n\nLe fichier est entièrement chiffré par le mot de passe choisi (indispensable pour restaurer).\n\n{path}\n\nConservez-le hors du poste (partage réseau, clé USB).", { path }),
      );
    } catch (e) {
      eError = errMsg(e);
    } finally {
      eBusy = false;
    }
  }

  function resetRestore() {
    rPath = null;
    rInfo = null;
    rNeedPw = false;
    rPw = "";
    rReplace = false;
    rApplySensitive = false;
    rAcceptUnauth = false;
  }

  async function pickBackup() {
    rError = "";
    const picked = await api.pickPath("open", t("Restaurer une sauvegarde ShellDeck"), undefined, [
      { name: t("Sauvegarde ShellDeck"), extensions: ["json"] },
    ]);
    if (!picked) return;
    resetRestore();
    rPath = picked.path;
    rToken = picked.token;
    await inspect();
  }

  async function inspect() {
    if (!rPath) return;
    rError = "";
    rBusy = true;
    try {
      rInfo = await api.backupInspect(rToken, rPw || null);
      rNeedPw = rInfo.summary.authenticated; // v2 : le mot de passe sert aussi à la restauration
    } catch (e) {
      rInfo = null;
      if (isCoreError(e) && e.message.includes("passwordRequired")) rNeedPw = true;
      else if (isCoreError(e) && e.kind === "badPassword") rError = t("Mot de passe incorrect, ou fichier modifié depuis son export.");
      else rError = errMsg(e);
    } finally {
      rBusy = false;
    }
  }

  async function doRestore() {
    if (!rPath || !rInfo) return;
    const s = rInfo.summary;
    rError = "";
    if (!s.authenticated && !rAcceptUnauth) return (rError = t("Cochez la case de confirmation pour restaurer une ancienne sauvegarde non protégée."));
    if (rReplace) {
      const ok = await confirm(
        t("Remplacer la configuration"),
        t("Les {hosts} hôte(s) et {folders} dossier(s) actuels seront remplacés par ceux de la sauvegarde. Continuer ?", { hosts: app.inventory.hosts.length, folders: app.inventory.folders.length }),
        true,
        t("Remplacer"),
      );
      if (!ok) return;
    }
    // v2 : le mot de passe de la sauvegarde protège aussi le coffre inclus. v1 : mot de passe du coffre seul.
    const pw = rPw || null;
    rBusy = true;
    try {
      let report;
      for (;;) {
        try {
          report = await api.backupRestore(rToken, pw, rReplace, rApplySensitive);
          break;
        } catch (e) {
          // Coffre déjà présent mais verrouillé : on le déverrouille puis on réessaie.
          if (isCoreError(e) && e.kind === "vaultLocked" && (await ensureUnlocked())) continue;
          throw e;
        }
      }
      applyUiPrefs(report.uiPrefs);
      await refreshInventory();
      await refreshVault();
      const vaultLine =
        report.credentials != null
          ? t("\n{n} entrée(s) ajoutée(s) au coffre.", { n: report.credentials })
          : s.hasVault
            ? t("\nCoffre non restauré (mot de passe non saisi).")
            : "";
      const changesLine = report.changes.length
        ? report.appliedSensitive
          ? t("\n{n} changement(s) sensible(s) appliqué(s).", { n: report.changes.length })
          : t("\n{n} changement(s) sensible(s) NON appliqué(s) : les valeurs actuelles ont été conservées.", { n: report.changes.length })
        : "";
      await alertBox(
        t("Restauration terminée"),
        t("{hosts} hôte(s), {folders} dossier(s), {known} clé(s) d'hôte ajoutée(s).", { hosts: report.hosts, folders: report.folders, known: report.knownHosts }) + vaultLine + changesLine,
      );
      resetRestore();
    } catch (e) {
      rError = isCoreError(e) && e.kind === "badPassword" ? t("Mot de passe incorrect : rien n'a été modifié.") : errMsg(e);
    } finally {
      rBusy = false;
    }
  }
</script>

<section class="card">
  <h3>{t("Sauvegarde et restauration")}</h3>
  <p class="muted small">
    {t("Un seul fichier, entièrement chiffré, contient tout : hôtes et dossiers avec leurs réglages, clés d'hôte connues, mosaïques, modèles, préférences, corrections du moniteur réseau et, en option, le coffre. Utile avant une réinstallation ou pour passer sur un autre poste.")}
  </p>

  <h4>{t("Exporter")}</h4>
  <div class="pw">
    <input type="password" placeholder={t("Mot de passe de la sauvegarde (≥ 10 car.)")} bind:value={ePw} autocomplete="new-password" />
    <input type="password" placeholder={t("Confirmation")} bind:value={ePw2} autocomplete="new-password" />
  </div>
  <label class="row">
    <input type="checkbox" bind:checked={withVault} disabled={!app.vault.exists} />
    {t("Inclure le coffre (clés SSH et mots de passe)")}
    {#if !app.vault.exists}<span class="muted small">{t("— aucun coffre")}</span>{/if}
  </label>
  <p class="muted small">{t("Ce mot de passe sera demandé à la restauration ; sans lui, le fichier est illisible. Toute modification du fichier est détectée.")}</p>
  {#if eError}<p class="err small">{eError}</p>{/if}
  <div><button class="primary" disabled={eBusy} onclick={doExport}><Icon name="download" size={14} /> {eBusy ? t("Export…") : t("Exporter toute la configuration…")}</button></div>

  <h4>{t("Restaurer")}</h4>
  <div><button disabled={rBusy} onclick={pickBackup}><Icon name="import" size={14} /> {t("Choisir une sauvegarde…")}</button></div>
  {#if rPath && !rInfo && rNeedPw}
    <div class="info">
      <div class="mono small">{rPath}</div>
      <label class="field">{t("Mot de passe de la sauvegarde")}
        <input type="password" bind:value={rPw} autocomplete="off" onkeydown={(e) => e.key === "Enter" && inspect()} /></label>
      {#if rError}<p class="err small">{rError}</p>{/if}
      <div class="actions">
        <button class="ghost" onclick={resetRestore}>{t("Annuler")}</button>
        <button class="primary" disabled={rBusy || !rPw} onclick={inspect}>{rBusy ? t("Déchiffrement…") : t("Ouvrir")}</button>
      </div>
    </div>
  {:else if rInfo && rPath}
    {@const s = rInfo.summary}
    <div class="info">
      <div class="mono small">{rPath}</div>
      <div class="small">
        {t("Créée le {d} (ShellDeck {v}) :", { d: new Date(s.created).toLocaleString(), v: s.appVersion })}
        <b>{s.hosts}</b> {t("hôte(s)")}, <b>{s.folders}</b> {t("dossier(s)")}, <b>{s.knownHosts}</b> {t("clé(s) d'hôte")}{s.hasVault ? ", " + t("coffre") : ""}{s.hasPrefs ? ", " + t("préférences") : ""}.
      </div>
      {#if !s.authenticated}
        <div class="warnbox small">
          <strong><Icon name="warning" size={12} /> {t("Ancienne sauvegarde (format 1) non protégée.")}</strong>
          {t("Hors coffre, son contenu n'est ni chiffré ni protégé contre la modification : quelqu'un a pu changer l'adresse d'un serveur pour intercepter vos identifiants. Ne la restaurez que si vous êtes certain de sa provenance.")}
          <label class="row"><input type="checkbox" bind:checked={rAcceptUnauth} /> {t("Je connais la provenance de ce fichier et je veux le restaurer")}</label>
        </div>
      {/if}
      {#if rInfo.changes.length}
        <div class="warnbox small">
          <strong>{t("{n} changement(s) sensible(s) sur des hôtes existants :", { n: rInfo.changes.length })}</strong>
          <ul>
            {#each rInfo.changes.slice(0, 12) as c}
              <li><b>{c.hostName}</b> — {c.field} : <span class="mono">{c.old || "—"}</span> → <span class="mono">{c.new || "—"}</span></li>
            {/each}
            {#if rInfo.changes.length > 12}<li>{t("… et {n} autre(s)", { n: rInfo.changes.length - 12 })}</li>{/if}
          </ul>
          <label class="row"><input type="checkbox" bind:checked={rApplySensitive} /> {t("Appliquer ces changements (sinon les valeurs actuelles sont conservées)")}</label>
        </div>
      {/if}
      <label class="row"><input type="radio" name="rmode" checked={!rReplace} onchange={() => (rReplace = false)} />
        {t("Fusionner : ajouter / mettre à jour, garder les hôtes actuels")}</label>
      <label class="row"><input type="radio" name="rmode" checked={rReplace} onchange={() => (rReplace = true)} />
        {t("Remplacer : la configuration actuelle est remplacée par la sauvegarde")}</label>
      {#if s.hasVault}
        {#if !s.authenticated}
          <input type="password" placeholder={t("Mot de passe du coffre de la sauvegarde (vide = ignorer le coffre)")} bind:value={rPw} autocomplete="off" />
        {/if}
        <p class="muted small">
          {#if app.vault.exists}
            {t("Les clés et mots de passe de la sauvegarde seront ajoutés à votre coffre actuel.")}
          {:else}
            {t("Aucun coffre sur ce poste : il sera recréé à l'identique et")} <b>{t("le mot de passe de la sauvegarde deviendra le mot de passe maître")}</b>.
          {/if}
        </p>
      {/if}
      {#if rError}<p class="err small">{rError}</p>{/if}
      <div class="actions">
        <button class="ghost" onclick={resetRestore}>{t("Annuler")}</button>
        <button class="primary" class:danger={rReplace} disabled={rBusy || (!s.authenticated && !rAcceptUnauth)} onclick={doRestore}>
          {rBusy ? t("Restauration…") : t("Restaurer")}</button>
      </div>
    </div>
  {:else if rError}
    <p class="err small">{rError}</p>
  {/if}
</section>

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  h4 {
    margin: 6px 0 0;
    font-size: 13px;
  }
  .pw {
    display: flex;
    gap: 8px;
  }
  .pw input {
    flex: 1;
  }
  .info {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--bg-3);
  }
  .warnbox {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: 6px;
    border: 1px solid rgba(227, 160, 8, 0.4);
    background: rgba(227, 160, 8, 0.1);
  }
  .warnbox ul {
    margin: 0;
    padding-left: 18px;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .err {
    color: var(--danger);
    margin: 0;
  }
</style>
