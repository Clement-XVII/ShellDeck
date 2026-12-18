<script lang="ts">
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import { SecondFactorCancelled, unlockVault } from "./unlock2fa.svelte";
  import Icon from "./Icon.svelte";
  import PasswordTools from "./PasswordTools.svelte";
  import { api, errMsg, type CredentialSummary, type VaultFolder } from "./api";
  import { app, refreshVault } from "./state.svelte";
  import { alertBox, confirm, prompt, secretPrompt } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let pw = $state("");
  let pw2 = $state("");
  let busy = $state(false);
  let error = $state("");

  // Formulaires d'ajout
  let mode = $state<null | "file" | "paste" | "generate" | "password">(null);
  let fName = $state("");
  let fPath = $state("");
  /** Jeton d’accès au fichier de clé choisi (S11). */
  let fToken = "";
  let fKey = $state("");
  let fPass = $state("");
  let fUser = $state("");
  let fComment = $state("");
  let formError = $state("");
  let lastGenerated: CredentialSummary | null = $state(null);

  function resetForm() {
    fName = fPath = fKey = fPass = fUser = fComment = formError = "";
  }

  async function create() {
    error = "";
    if (pw !== pw2) {
      error = t("Les deux mots de passe ne correspondent pas.");
      return;
    }
    busy = true;
    try {
      await api.vaultCreate(pw);
      pw = pw2 = "";
      await refreshVault();
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function unlock() {
    error = "";
    busy = true;
    try {
      await unlockVault(pw);
      pw = "";
      await refreshVault();
    } catch (e) {
      if (!(e instanceof SecondFactorCancelled)) error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function lock() {
    await api.vaultLock();
    await refreshVault();
  }

  async function pickKeyFile() {
    const picked = await api.pickPath("open", t("Clé privée SSH (id_ed25519, id_rsa…)"));
    if (picked) {
      fPath = picked.path;
      fToken = picked.token;
    }
  }

  async function submit() {
    formError = "";
    busy = true;
    try {
      if (mode === "file") await api.vaultImportKeyFile(fName, fToken, fPass || null);
      else if (mode === "paste") await api.vaultAddKey(fName, fKey, fPass || null);
      else if (mode === "generate") lastGenerated = await api.vaultGenerateKey(fName, fComment || "shelldeck");
      else if (mode === "password") await api.vaultAddPassword(fName, fUser || null, fPass);
      resetForm();
      mode = null;
      await refreshVault();
    } catch (e) {
      formError = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function rename(c: CredentialSummary) {
    const n = await prompt(t("Renommer"), t("Nom"), c.name);
    if (!n?.trim()) return;
    await api.vaultRename(c.id, n.trim());
    await refreshVault();
  }

  // ── Dossiers du coffre ──
  const groups = $derived([
    ...app.vaultFolders.map((f) => ({ folder: f as VaultFolder | null, items: app.credentials.filter((c) => c.folderId === f.id) })),
    {
      folder: null as VaultFolder | null,
      items: app.credentials.filter((c) => !c.folderId || !app.vaultFolders.some((f) => f.id === c.folderId)),
    },
  ]);
  let closedFolders = $state<Record<string, boolean>>({});

  async function newFolder() {
    const name = await prompt(t("Nouveau dossier du coffre"), t("Nom (par ex. le nom du serveur)"));
    if (!name?.trim()) return;
    try {
      await api.vaultFolderSave({ id: crypto.randomUUID(), name: name.trim() });
      await refreshVault();
    } catch (e) {
      await alertBox(t("Erreur"), errMsg(e));
    }
  }
  async function renameFolder(f: VaultFolder) {
    const name = await prompt(t("Renommer le dossier"), t("Nom"), f.name);
    if (!name?.trim() || name === f.name) return;
    await api.vaultFolderSave({ ...f, name: name.trim() });
    await refreshVault();
  }
  async function deleteFolder(f: VaultFolder) {
    const n = app.credentials.filter((c) => c.folderId === f.id).length;
    const ok = await confirm(
      t("Supprimer le dossier"),
      t("Supprimer le dossier « {name} » ?", { name: f.name }) + (n ? " " + t("Ses {n} entrée(s) sont conservées et remontent hors dossier.", { n }) : ""),
      true,
      t("Supprimer"),
    );
    if (!ok) return;
    await api.vaultFolderDelete(f.id);
    await refreshVault();
  }
  async function moveTo(c: CredentialSummary, folderId: string) {
    try {
      await api.vaultSetFolder(c.id, folderId || null);
      await refreshVault();
    } catch (e) {
      await alertBox(t("Déplacement impossible"), errMsg(e));
    }
  }
  /** Hôtes qui utilisent ce dossier (« Mots de passe à proposer en premier »). */
  function folderUsage(f: VaultFolder) {
    return app.inventory.hosts.filter((h) => (h.pasteFolderIds ?? []).includes(f.id)).length;
  }

  async function remove(c: CredentialSummary) {
    const used = app.inventory.hosts.filter((h) => h.keyId === c.id || h.passwordId === c.id).length;
    const ok = await confirm(
      t("Supprimer du coffre"),
      t("Supprimer définitivement « {name} » ?", { name: c.name }) + (used ? " " + t("{n} hôte(s) y font référence et ne pourront plus l'utiliser.", { n: used }) : "") +
        " " + t("Cette action est irréversible (pensez à l'export de sauvegarde)."),
      true,
      t("Supprimer"),
    );
    if (!ok) return;
    await api.vaultDelete(c.id);
    await refreshVault();
  }

  async function exportVault() {
    const picked = await api.pickPath("save", t("Exporter le coffre (chiffré)"), "shelldeck-coffre-sauvegarde.json", [{ name: "JSON", extensions: ["json"] }]);
    if (!picked) return;
    const path = picked.path;
    const p1 = await secretPrompt(t("Mot de passe de la sauvegarde"), t("Mot de passe dédié à cette sauvegarde (≥ 10 caractères)"));
    if (!p1) return;
    const p2 = await secretPrompt(t("Mot de passe de la sauvegarde"), t("Confirmez le mot de passe"));
    if (p1 !== p2) {
      await alertBox(t("Export annulé"), t("Les deux mots de passe ne correspondent pas."));
      return;
    }
    try {
      await api.vaultExport(picked.token, p1);
      await alertBox(t("Export réussi"), t("Sauvegarde chiffrée écrite dans {path}.", { path }));
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }

  async function restoreBackup() {
    const picked = await api.pickPath("open", t("Sauvegarde de coffre ShellDeck"), undefined, [{ name: "JSON", extensions: ["json"] }]);
    if (!picked) return;
    const pw = await secretPrompt(t("Restaurer une sauvegarde"), t("Mot de passe de la sauvegarde"));
    if (!pw) return;
    try {
      const n = await api.vaultImportBackup(picked.token, pw);
      await refreshVault();
      await alertBox(t("Restauration terminée"), t("{n} entrée(s) ajoutée(s) (les entrées déjà présentes sont conservées).", { n }));
    } catch (e) {
      await alertBox(t("Restauration impossible"), errMsg(e));
    }
  }

  async function changePassword() {
    const cur = await secretPrompt(t("Changer le mot de passe maître"), t("Mot de passe actuel"));
    if (!cur) return;
    const n = await secretPrompt(t("Changer le mot de passe maître"), t("Nouveau mot de passe (≥ 10 caractères)"));
    if (!n) return;
    if ((await secretPrompt(t("Changer le mot de passe maître"), t("Confirmez le nouveau mot de passe"))) !== n) {
      await alertBox(t("Annulé"), t("Les deux mots de passe ne correspondent pas."));
      return;
    }
    try {
      await api.vaultChangePassword(cur, n);
      await alertBox(t("Mot de passe changé"), t("Le coffre est maintenant protégé par le nouveau mot de passe."));
    } catch (e) {
      await alertBox(t("Échec"), errMsg(e));
    }
  }

  function usage(c: CredentialSummary) {
    return app.inventory.hosts.filter(
      (h) =>
        h.keyId === c.id ||
        h.passwordId === c.id ||
        (h.pasteSecretIds ?? []).includes(c.id) ||
        (!!c.folderId && (h.pasteFolderIds ?? []).includes(c.folderId)),
    ).length;
  }
</script>

<div class="page">
  {#if !app.vault.exists}
    <div class="card narrow">
      <h1><Icon name="lock" size={20} /> {t("Créer le coffre")}</h1>
      <p class="muted">{t("Le coffre chiffre vos clés privées SSH et mots de passe (Argon2id + XChaCha20-Poly1305). Le mot de passe maître n'est stocké nulle part : s'il est perdu, le contenu est irrécupérable.")}</p>
      <label class="field">{t("Mot de passe maître")}<input type="password" bind:value={pw} autocomplete="new-password" /></label>
      <label class="field">{t("Confirmation")}<input type="password" bind:value={pw2} autocomplete="new-password"
        onkeydown={(e) => e.key === "Enter" && create()} /></label>
      {#if error}<p class="error">{error}</p>{/if}
      <button class="primary" disabled={busy || pw.length < 10} onclick={create}>{busy ? t("Création…") : t("Créer le coffre")}</button>
    </div>
  {:else if !app.vault.unlocked}
    <div class="card narrow">
      <h1><Icon name="lock" size={20} /> {t("Coffre verrouillé")}</h1>
      <label class="field">{t("Mot de passe maître")}
        <!-- svelte-ignore a11y_autofocus -->
        <input type="password" bind:value={pw} autofocus onkeydown={(e) => e.key === "Enter" && unlock()} /></label>
      {#if error}<p class="error">{error}</p>{/if}
      <button class="primary" disabled={busy || !pw} onclick={unlock}>{busy ? t("Déchiffrement…") : t("Déverrouiller")}</button>
    </div>
  {:else}
    <div class="head">
      <div class="grow">
        <h1>{t("Coffre")}</h1>
        <span class="muted small">{t("{n} entrée(s) · verrouillage auto après {min} min d'inactivité", { n: app.credentials.length, min: app.prefs.autoLockMinutes })}</span>
      </div>
      <button onclick={changePassword}>{t("Mot de passe maître…")}</button>
      <button onclick={exportVault}><Icon name="download" size={14} /> {t("Exporter")}</button>
      <button onclick={restoreBackup}><Icon name="import" size={14} /> {t("Restaurer")}</button>
      <button onclick={lock}><Icon name="lock" size={14} /> {t("Verrouiller")}</button>
    </div>

    <div class="row add">
      <button class:primary={mode === "file"} onclick={() => { resetForm(); mode = "file"; }}><Icon name="import" size={14} /> {t("Importer un fichier de clé")}</button>
      <button class:primary={mode === "paste"} onclick={() => { resetForm(); mode = "paste"; }}><Icon name="key" size={14} /> {t("Coller une clé")}</button>
      <button class:primary={mode === "generate"} onclick={() => { resetForm(); mode = "generate"; }}><Icon name="plus" size={14} /> {t("Générer ed25519")}</button>
      <button class:primary={mode === "password"} onclick={() => { resetForm(); mode = "password"; }}><Icon name="lock" size={14} /> {t("Mot de passe")}</button>
      <span class="grow"></span>
      <button onclick={newFolder}><Icon name="folder-plus" size={14} /> {t("Nouveau dossier")}</button>
    </div>

    {#if mode}
      <div class="card form">
        <label class="field">{t("Nom")}<input bind:value={fName} placeholder={mode === "password" ? t("Admin local secours") : t("Clé admin parc (laisser vide = commentaire de la clé)")} /></label>
        {#if mode === "file"}
          <div class="row"><input class="grow mono" readonly value={fPath} placeholder={t("Choisissez le fichier de clé privée…")} /><button onclick={pickKeyFile}>{t("Parcourir…")}</button></div>
          <label class="field">{t("Passphrase (si la clé est protégée)")}<input type="password" bind:value={fPass} /></label>
        {:else if mode === "paste"}
          <label class="field">{t("Clé privée OpenSSH / PEM")}<textarea rows="7" bind:value={fKey} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
          <label class="field">{t("Passphrase (si la clé est protégée)")}<input type="password" bind:value={fPass} /></label>
        {:else if mode === "generate"}
          <label class="field">{t("Commentaire")}<input bind:value={fComment} placeholder="admin@poste-admin" /></label>
          <p class="muted small">{t("La clé privée est générée directement dans le coffre. Copiez ensuite la clé publique dans")}
            <code>administrators_authorized_keys</code> {t("des postes cibles.")}</p>
        {:else if mode === "password"}
          <label class="field">{t("Utilisateur (optionnel)")}<input bind:value={fUser} /></label>
          <label class="field">{t("Mot de passe")}<input type="password" bind:value={fPass} /></label>
        {/if}
        {#if formError}<p class="error">{formError}</p>{/if}
        <div class="row"><span class="grow"></span>
          <button onclick={() => (mode = null)}>{t("Annuler")}</button>
          <button class="primary" disabled={busy} onclick={submit}>{t("Ajouter au coffre")}</button>
        </div>
      </div>
    {/if}

    {#if lastGenerated?.publicKey}
      <div class="card generated">
        <div class="row"><strong>{t("Clé publique générée — « {name} »", { name: lastGenerated.name })}</strong><span class="grow"></span>
          <button onclick={() => writeText(lastGenerated?.publicKey ?? "")}><Icon name="copy" size={14} /> {t("Copier")}</button>
          <button class="ghost icon" onclick={() => (lastGenerated = null)}><Icon name="close" size={14} /></button></div>
        <pre class="mono">{lastGenerated.publicKey}</pre>
      </div>
    {/if}

    <table class="list card-table">
      <thead><tr><th>{t("Nom")}</th><th>{t("Type")}</th><th>{t("Empreinte / utilisateur")}</th><th>{t("Hôtes")}</th><th></th></tr></thead>
      {#each groups as g (g.folder?.id ?? "_root")}
        {@const fid = g.folder?.id ?? "_root"}
        {#if g.folder || (app.vaultFolders.length && g.items.length)}
          <tbody>
            <tr class="fhead">
              <td colspan="5">
                <button class="ghost small" onclick={() => (closedFolders[fid] = !closedFolders[fid])}>
                  <Icon name={closedFolders[fid] ? "chevron-right" : "chevron-down"} size={12} />
                  <Icon name="folder" size={14} /> <strong>{g.folder?.name ?? t("Sans dossier")}</strong>
                  <span class="muted">{g.items.length}</span>
                </button>
                {#if g.folder}
                  {@const fu = folderUsage(g.folder)}
                  {#if fu}<span class="muted small">· {t("proposé sur {n} hôte(s)", { n: fu })}</span>{/if}
                  <span class="factions">
                    <button class="ghost icon" title={t("Renommer le dossier")} onclick={() => renameFolder(g.folder!)}><Icon name="edit" size={13} /></button>
                    <button class="ghost icon danger" title={t("Supprimer le dossier (les entrées sont conservées)")} onclick={() => deleteFolder(g.folder!)}><Icon name="trash" size={13} /></button>
                  </span>
                {/if}
              </td>
            </tr>
          </tbody>
        {/if}
        {#if !closedFolders[fid]}
          <tbody>
            {#each g.items as c (c.id)}
              <tr>
                <td class:indent={app.vaultFolders.length > 0}><Icon name={c.kind === "sshKey" ? "key" : "lock"} size={14} /> {c.name}</td>
                <td class="muted">{c.kind === "sshKey" ? c.algorithm + (c.hasPassphrase ? " · passphrase" : "") : t("mot de passe")}</td>
                <td class="mono small">{#if c.kind === "sshKey"}{c.fingerprint}{:else}<PasswordTools id={c.id}><span class="grow">{c.username ?? ""}</span></PasswordTools>{/if}</td>
                <td class="muted">{usage(c)}</td>
                <td class="actions">
                  {#if app.vaultFolders.length}
                    <select class="move" title={t("Ranger dans un dossier")} value={c.folderId ?? ""}
                      onchange={(e) => moveTo(c, (e.target as HTMLSelectElement).value)}>
                      <option value="">{t("— Sans dossier —")}</option>
                      {#each app.vaultFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
                    </select>
                  {/if}
                  {#if c.publicKey}<button class="ghost icon" title={t("Copier la clé publique")} onclick={() => writeText(c.publicKey ?? "")}><Icon name="copy" size={14} /></button>{/if}
                  <button class="ghost icon" title={t("Renommer")} onclick={() => rename(c)}><Icon name="edit" size={14} /></button>
                  <button class="ghost icon danger" title={t("Supprimer")} onclick={() => remove(c)}><Icon name="trash" size={14} /></button>
                </td>
              </tr>
            {:else}
              {#if g.folder}
                <tr><td colspan="5" class="muted small indent">{t("Dossier vide : rangez-y des entrées avec la liste « Dossier » de chaque ligne.")}</td></tr>
              {/if}
            {/each}
          </tbody>
        {/if}
      {/each}
      {#if !app.credentials.length}
        <tbody><tr><td colspan="5" class="muted">{t("Coffre vide : importez votre clé")} <code>id_ed25519</code> {t("existante pour commencer.")}</td></tr></tbody>
      {/if}
    </table>
  {/if}
</div>

<style>
  .fhead td {
    background: var(--bg-3);
    padding: 2px 6px;
  }
  .fhead button {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .factions {
    float: right;
  }
  .indent {
    padding-left: 28px;
  }
  select.move {
    max-width: 150px;
    padding: 2px 4px;
    font-size: 12px;
  }
  .page {
    padding: 22px 26px;
    max-width: 1100px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .narrow {
    max-width: 460px;
    margin: 40px auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .narrow h1 {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .add {
    flex-wrap: wrap;
  }
  .form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .generated pre {
    white-space: pre-wrap;
    word-break: break-all;
    margin: 8px 0 0;
    font-size: 12px;
  }
  .card-table {
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }
  .actions {
    text-align: right;
    white-space: nowrap;
  }
  code {
    font-family: "Cascadia Mono", Consolas, monospace;
  }
</style>
