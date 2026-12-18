<script lang="ts">
  // Protection du déverrouillage : A2F exigée à l'ouverture du coffre, verrouillage au retrait de
  // la clé de sécurité FIDO2. Changer ces réglages exige le mot de passe maître (et un facteur,
  // sauf pour désactiver le verrouillage au retrait).
  import Icon from "./Icon.svelte";
  import { api, errMsg, factorsApi, isCoreError, keywatchApi, type FactorInfo, type FactorKind, type FactorResponse, type KeyPresence, type KeywatchStatus, type SecuritySettings } from "./api";
  import { t } from "./i18n.svelte";

  type Action = { what: "unlock2fa" | "keyLock"; enable: boolean };

  const KIND_LABEL: Record<FactorKind, string> = { totp: "Application TOTP", fido2: "Clé FIDO2", hello: "Windows Hello", backup: "Codes de secours" };

  let settings = $state<SecuritySettings | null>(null);
  let status = $state<KeywatchStatus | null>(null);
  let factors = $state<FactorInfo[]>([]);
  let vaultLocked = $state(false);
  let pending = $state<Action | null>(null);
  let master = $state("");
  let proofId = $state("");
  let code = $state("");
  let error = $state("");
  let busy = $state("");

  const keyLabel = (k: KeyPresence) =>
    `${k.product ?? t("Clé FIDO")} (${k.vid.toString(16).padStart(4, "0")}:${k.pid.toString(16).padStart(4, "0")}${k.serial ? `, ${k.serial}` : ""})`;

  const candidates = $derived(factors.filter((f) => !(f.kind === "backup" && f.remaining === 0)));
  const proof = $derived(candidates.find((f) => f.id === proofId) ?? null);
  /** Facteur exigé : toujours pour l'A2F au déverrouillage, à l'activation seulement pour la clé. */
  const needsProof = $derived(!!pending && (pending.what === "unlock2fa" || pending.enable) && candidates.length > 0);
  const canKeyLock = $derived(!!status?.enrolled?.length);

  async function refresh() {
    settings = await api.securityGet().catch(() => settings);
    status = await keywatchApi.status().catch(() => status);
    try {
      factors = await factorsApi.list();
      vaultLocked = false;
    } catch (e) {
      vaultLocked = isCoreError(e) && e.kind === "vaultLocked";
    }
  }

  // Présence des clés rafraîchie pendant que la carte est affichée.
  $effect(() => {
    refresh();
    const timer = setInterval(async () => {
      status = await keywatchApi.status().catch(() => status);
    }, 2000);
    return () => clearInterval(timer);
  });

  async function start(what: Action["what"], enable: boolean) {
    // Facteurs à jour (enrôlés depuis l'affichage de la carte).
    factors = await factorsApi.list().catch(() => factors);
    error = "";
    master = "";
    code = "";
    pending = { what, enable };
    proofId = (candidates.find((f) => f.strong) ?? candidates[0])?.id ?? "";
  }

  function cancel() {
    pending = null;
    master = "";
    code = "";
  }

  async function run() {
    if (!pending) return;
    if (!master) return (error = t("Saisissez le mot de passe maître."));
    let pf: FactorResponse | null = null;
    if (needsProof && proof) {
      if ((proof.kind === "totp" || proof.kind === "backup") && !code.trim()) return (error = t("Saisissez le code du facteur choisi."));
      pf = proof.kind === "totp" || proof.kind === "backup" ? { kind: proof.kind, code: code.trim() } : { kind: proof.kind, factorId: proof.id };
    }
    error = "";
    busy = proof?.kind === "fido2" && needsProof ? t("Touchez la clé de sécurité quand elle clignote…") : t("Vérification…");
    try {
      const { what, enable } = pending;
      settings = what === "unlock2fa" ? await keywatchApi.setUnlock2fa(enable, master, pf) : await keywatchApi.setKeyRemovalLock(enable, master, pf);
      cancel();
      await refresh();
    } catch (e) {
      error = isCoreError(e) && e.kind === "badPassword" ? t("Mot de passe maître incorrect.") : errMsg(e);
    } finally {
      busy = "";
    }
  }
</script>

<section class="card keysec">
  <h3 title={t("Contrôles supplémentaires à l'ouverture du coffre. Contrôle applicatif : le fichier du coffre reste protégé par le seul mot de passe maître.")}>
    <Icon name="lock" /> {t("Protection du déverrouillage")}
  </h3>
  {#if settings}
    <div class="row">
      <input type="checkbox" id="ks-2fa" checked={settings.require2faUnlock} disabled={!!pending || vaultLocked} onclick={(e) => { e.preventDefault(); start("unlock2fa", !settings!.require2faUnlock); }} />
      <label for="ks-2fa" class="grow" title={t("Après le mot de passe maître : code TOTP, clé FIDO2, Windows Hello ou code de secours. La CLI demande alors un code TOTP ou de secours et refuse le mot de passe mémorisé.")}>
        {t("Exiger un second facteur au déverrouillage du coffre")}
      </label>
    </div>
    <div class="row">
      <input type="checkbox" id="ks-key" checked={settings.lockOnKeyRemoval} disabled={!!pending || vaultLocked || (!settings.lockOnKeyRemoval && !canKeyLock)} onclick={(e) => { e.preventDefault(); start("keyLock", !settings!.lockOnKeyRemoval); }} />
      <label for="ks-key" class="grow" title={t("Retrait de la clé USB : coffre verrouillé, sessions fermées, tâches annulées, écran de verrouillage. Le retour de la clé ne déverrouille rien. Clés NFC / Bluetooth non surveillées.")}>
        {t("Verrouiller quand la clé de sécurité est retirée")}
      </label>
    </div>
    {#if !settings.lockOnKeyRemoval && status && status.enrolled && !status.enrolled.length}
      <p class="muted small">{t("Enrôlez d'abord une clé FIDO2 USB (ci-dessus) pour activer le verrouillage au retrait.")}</p>
    {/if}
    {#if status?.watched.length}
      <ul class="keys">
        {#each status.watched as w, i (i)}
          <li class="row small">
            <Icon name="key" size={14} />
            <span class="grow">{keyLabel(w.key)}</span>
            <span class={w.present ? "ok" : "warn"}>{w.present ? t("branchée") : t("absente")}</span>
          </li>
        {/each}
      </ul>
      {#if status.suspended}<p class="warn small">{t("Surveillance suspendue jusqu'au prochain verrouillage (déverrouillage de secours sans la clé).")}</p>{/if}
      {#if status.error}<p class="warn small">{t("Énumération des clés impossible : traitée comme un retrait.")}</p>{/if}
    {/if}
    {#if vaultLocked}<p class="muted small">{t("Déverrouillez le coffre pour modifier ces réglages.")}</p>{/if}

    {#if pending}
      <div class="panel">
        <h4>
          {pending.what === "unlock2fa"
            ? pending.enable ? t("Activer l'A2F au déverrouillage") : t("Désactiver l'A2F au déverrouillage")
            : pending.enable ? t("Activer le verrouillage au retrait de la clé") : t("Désactiver le verrouillage au retrait de la clé")}
        </h4>
        {#if pending.what === "unlock2fa" && pending.enable}
          <p class="muted small">{t("Gardez vos codes de secours hors du poste : ils restent le recours si le facteur est perdu.")}</p>
        {/if}
        <input type="password" placeholder={t("Mot de passe maître")} autocomplete="current-password" bind:value={master} onkeydown={(e) => e.key === "Enter" && run()} />
        {#if needsProof}
          <div class="row">
            <select class="grow" bind:value={proofId} title={t("Confirmation par un facteur déjà enrôlé")}>
              {#each candidates as c (c.id)}<option value={c.id}>{c.label} — {t(KIND_LABEL[c.kind])}</option>{/each}
            </select>
            {#if proof && (proof.kind === "totp" || proof.kind === "backup")}
              <input class="mono code" placeholder={proof.kind === "totp" ? "123456" : "XXXXX-XXXXX"} autocomplete="one-time-code" bind:value={code} onkeydown={(e) => e.key === "Enter" && run()} />
            {/if}
          </div>
        {/if}
        <div class="row">
          <span class="grow muted small">{busy}</span>
          <button onclick={cancel} disabled={!!busy}>{t("Annuler")}</button>
          <button class="primary" disabled={!!busy} onclick={run}>{t("Continuer")}</button>
        </div>
      </div>
    {/if}
  {/if}
  {#if error}<p class="error small">{error}</p>{/if}
</section>

<style>
  .keys {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .panel {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .panel h4 {
    margin: 0;
  }
  .code {
    width: 9em;
  }
  .ok {
    color: var(--ok);
  }
  .warn {
    color: var(--warn, #d29922);
  }
  p {
    margin: 0;
  }
</style>
