<script lang="ts">
  // Double authentification (A2F) : facteurs TOTP, clés FIDO2, Windows Hello, codes de secours.
  // Les secrets (secret TOTP, codes de secours) ne sont affichés qu'une fois, juste après leur
  // création. Le QR code est dessiné en <rect> SVG (jamais de HTML injecté).
  import Icon from "./Icon.svelte";
  import { errMsg, factorsApi, isCoreError, type FactorInfo, type FactorKind, type FactorResponse, type FactorsAvailability, type KeyPresence, type TotpEnrollment } from "./api";
  import { ask } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";

  type Action = "totp" | "fido2" | "hello" | "backup" | "remove";

  let factors = $state<FactorInfo[]>([]);
  let avail = $state<FactorsAvailability | null>(null);
  let vaultLocked = $state(false);
  let error = $state("");
  let busy = $state("");

  // Action en attente d'autorisation (mot de passe maître + facteur existant).
  let pending = $state<{ action: Action; target?: FactorInfo } | null>(null);
  let label = $state("");
  let master = $state("");
  let proofId = $state("");
  let proofCode = $state("");
  /** Clé FIDO2 : « PIN de la clé exigé » (vérification de l'utilisateur), activé par défaut. */
  let requireUv = $state(true);

  // Résultats montrés une seule fois.
  let enrollment = $state<TotpEnrollment | null>(null);
  let totpCode = $state("");
  let backupCodes = $state<string[] | null>(null);
  let bindFor = $state<FactorInfo | null>(null);
  let bindIdx = $state(0);

  const ICONS: Record<FactorKind, string> = { totp: "phone", fido2: "key", hello: "user", backup: "shield" };
  const KIND_LABEL: Record<FactorKind, string> = { totp: "Application TOTP", fido2: "Clé FIDO2", hello: "Windows Hello", backup: "Codes de secours" };

  const keyLabel = (k: KeyPresence) =>
    `${k.product ?? t("Clé FIDO")} (${k.vid.toString(16).padStart(4, "0")}:${k.pid.toString(16).padStart(4, "0")}${k.serial ? `, ${k.serial}` : ""})`;

  /** Facteurs pouvant confirmer l'action (le facteur retiré ne confirme pas son propre retrait). */
  const candidates = $derived(factors.filter((f) => f.id !== pending?.target?.id && !(f.kind === "backup" && f.remaining === 0)));
  const proof = $derived(candidates.find((f) => f.id === proofId) ?? null);
  const realFactors = $derived(factors.filter((f) => f.kind !== "backup"));
  const hasBackup = $derived(factors.some((f) => f.kind === "backup"));

  async function refresh() {
    error = "";
    try {
      factors = await factorsApi.list();
      vaultLocked = false;
    } catch (e) {
      if (isCoreError(e) && e.kind === "vaultLocked") vaultLocked = true;
      else error = errMsg(e);
    }
    avail = await factorsApi.availability().catch(() => null);
  }
  refresh();

  async function unlock() {
    if ((await ask<boolean>({ kind: "unlock" })) === true) await refresh();
  }

  function start(action: Action, target?: FactorInfo) {
    error = "";
    enrollment = null;
    backupCodes = null;
    bindFor = null;
    pending = { action, target };
    label = "";
    master = "";
    proofCode = "";
    requireUv = avail?.fido2Uv ?? false;
    const strong = factors.find((f) => f.strong && f.id !== target?.id);
    proofId = (strong ?? factors.find((f) => f.id !== target?.id))?.id ?? "";
  }

  function cancel() {
    pending = null;
    master = "";
    proofCode = "";
  }

  function buildProof(): FactorResponse | null {
    if (!candidates.length || !proof) return null;
    if (proof.kind === "totp" || proof.kind === "backup") return { kind: proof.kind, code: proofCode.trim() };
    return { kind: proof.kind, factorId: proof.id };
  }

  function dialogHint(action: Action): string {
    const p = proof && candidates.length ? proof.kind : null;
    if (action === "fido2" || p === "fido2") return t("Touchez la clé de sécurité quand elle clignote…");
    if (action === "hello" || p === "hello") return t("Confirmez avec Windows Hello…");
    return t("Vérification…");
  }

  async function run() {
    if (!pending) return;
    const { action, target } = pending;
    if (!master) return (error = t("Saisissez le mot de passe maître."));
    if (candidates.length && proof && (proof.kind === "totp" || proof.kind === "backup") && !proofCode.trim())
      return (error = t("Saisissez le code du facteur choisi."));
    error = "";
    busy = dialogHint(action);
    const pf = buildProof();
    try {
      if (action === "totp") {
        enrollment = await factorsApi.totpBegin(label, master, pf);
        totpCode = "";
      } else if (action === "backup") {
        backupCodes = await factorsApi.backupGenerate(master, pf);
      } else if (action === "fido2") {
        const info = await factorsApi.fido2Enroll(label, master, pf, !!avail?.fido2Uv && requireUv);
        await refresh();
        if (!info.device && (avail?.devices.length ?? 0) > 1) {
          bindFor = info;
          bindIdx = 0;
        }
      } else if (action === "hello") {
        await factorsApi.helloEnroll(label, master, pf);
      } else if (action === "remove" && target) {
        await factorsApi.remove(target.id, master, pf);
      }
      pending = null;
      master = "";
      proofCode = "";
      await refresh();
    } catch (e) {
      error = isCoreError(e) && e.kind === "badPassword" ? t("Mot de passe maître incorrect.") : errMsg(e);
    } finally {
      busy = "";
    }
  }

  async function confirmTotp() {
    if (!enrollment) return;
    error = "";
    try {
      await factorsApi.totpConfirm(enrollment.id, totpCode.trim());
      enrollment = null;
      totpCode = "";
      await refresh();
    } catch (e) {
      error = errMsg(e);
    }
  }

  async function bind() {
    if (!bindFor || !avail) return;
    error = "";
    try {
      await factorsApi.fido2Bind(bindFor.id, avail.devices[bindIdx]);
      bindFor = null;
      await refresh();
    } catch (e) {
      error = errMsg(e);
    }
  }

  /** Rectangles du QR : un par suite de modules sombres d'une ligne (marge de 4 modules). */
  function qrRuns(m: boolean[][]): { x: number; y: number; w: number }[] {
    const out: { x: number; y: number; w: number }[] = [];
    m.forEach((row, y) => {
      let x = 0;
      while (x < row.length) {
        if (!row[x]) {
          x++;
          continue;
        }
        const s = x;
        while (x < row.length && row[x]) x++;
        out.push({ x: s + 4, y: y + 4, w: x - s });
      }
    });
    return out;
  }

  const fmt = (iso: string) => new Date(iso).toLocaleDateString();
  const actionTitle = (a: Action) =>
    a === "totp" ? t("Ajouter une application TOTP") : a === "fido2" ? t("Ajouter une clé FIDO2") : a === "hello" ? t("Ajouter Windows Hello") : a === "backup" ? t("Générer des codes de secours") : t("Retirer un facteur");
</script>

<section class="card factors">
  <h3 title={t("Deuxième preuve d'identité exigée pour les actions sensibles (pont agent, politique). FIDO2 et Windows Hello sont des facteurs forts.")}>
    <Icon name="shield" /> {t("Double authentification")}
  </h3>

  {#if vaultLocked}
    <div class="row">
      <span class="muted small grow">{t("Déverrouillez le coffre pour gérer la double authentification.")}</span>
      <button class="small-btn" onclick={unlock}><Icon name="unlock" size={14} /> {t("Déverrouiller")}</button>
    </div>
  {:else}
    {#if factors.length}
      <ul class="list">
        {#each factors as f (f.id)}
          <li class="row">
            <Icon name={ICONS[f.kind]} size={16} />
            <span class="grow" title={t(KIND_LABEL[f.kind]) + " · " + fmt(f.created) + (f.device ? " · " + keyLabel(f.device) : "")}>
              {f.label}
              {#if f.kind === "backup"}<span class="muted small">{t("{n} restant(s)", { n: f.remaining ?? 0 })}</span>{/if}
              {#if f.kind === "fido2" && !f.device}<span class="muted small" title={t("Clé USB non identifiée : le verrouillage au retrait ne peut pas la surveiller.")}>⚠</span>{/if}
              {#if f.kind === "fido2" && f.userVerification}<span class="muted small uv" title={t("Le PIN de la clé est exigé à chaque vérification")}>{t("PIN")}</span>{/if}
            </span>
            {#if f.strong}
              <span class="tag strong" title={t("Preuve signée par un matériel (FIDO2, Windows Hello)")}>{t("fort")}</span>
            {:else}
              <span class="tag" title={t("Code à saisir : protège d'une session volée, pas d'un poste compromis")}>{t("code")}</span>
            {/if}
            <button class="ghost icon danger" title={t("Retirer")} disabled={!!busy} onclick={() => start("remove", f)}><Icon name="trash" size={14} /></button>
          </li>
        {/each}
      </ul>
    {:else}
      <p class="muted small">{t("Aucun facteur enrôlé.")}</p>
    {/if}
    {#if realFactors.length < 2}
      <p class="warn small">{t("⚠ Enrôlez au moins deux facteurs (dont un fort si possible) et générez des codes de secours : un facteur perdu ne doit pas vous bloquer.")}</p>
    {:else if !hasBackup}
      <p class="muted small">{t("Conseil : générez des codes de secours.")}</p>
    {/if}
    {#if avail?.lockedUntil}
      <p class="warn small">{t("Trop de codes faux : codes refusés jusqu'à {h}.", { h: new Date(avail.lockedUntil).toLocaleTimeString() })}</p>
    {/if}

    <div class="row wrap">
      <button class="small-btn" disabled={!!busy} title={t("Code à 6 chiffres d'une application (Aegis, FreeOTP, Google Authenticator…)")} onclick={() => start("totp")}><Icon name="phone" size={14} /> {t("Application TOTP")}</button>
      <button class="small-btn" disabled={!!busy || !avail?.fido2} title={avail?.fido2 ? t("Clé de sécurité USB (YubiKey, SoloKey, Titan…) : toucher la clé") : t("Clés FIDO2 non prises en charge sur ce système")} onclick={() => start("fido2")}><Icon name="key" size={14} /> {t("Clé FIDO2")}</button>
      {#if avail?.hello}
        <button class="small-btn" disabled={!!busy} title={t("Empreinte, visage ou PIN selon le poste : le PIN Windows Hello reste toujours accepté.")} onclick={() => start("hello")}><Icon name="user" size={14} /> {t("Windows Hello")}</button>
      {/if}
      <button class="small-btn" disabled={!!busy} title={t("10 codes à usage unique, en cas de perte d'un facteur. Remplace les codes précédents.")} onclick={() => start("backup")}><Icon name="shield" size={14} /> {t("Codes de secours")}</button>
    </div>

    {#if pending}
      <div class="panel">
        <h4>{actionTitle(pending.action)}{pending.target ? ` — ${pending.target.label}` : ""}</h4>
        {#if pending.action === "totp" || pending.action === "fido2" || pending.action === "hello"}
          <input placeholder={t("Nom (facultatif)")} maxlength="60" bind:value={label} />
        {/if}
        {#if pending.action === "fido2"}
          <label class="uvopt" title={avail?.fido2Uv ? t("La clé demande son PIN (ou son empreinte) en plus du toucher : un vol de la clé seule ne suffit plus.") : t("Indisponible sur ce système : les clés sont utilisées en U2F, sans vérification du PIN.")}>
            <input type="checkbox" bind:checked={requireUv} disabled={!avail?.fido2Uv} />
            {t("PIN de la clé exigé")}
            {#if !avail?.fido2Uv}<span class="muted small">{t("(indisponible sous Linux : U2F sans PIN)")}</span>{/if}
          </label>
        {/if}
        {#if pending.action === "hello"}<p class="muted small">{t("Le dialogue Windows Hello peut proposer le PIN à la place de la biométrie.")}</p>{/if}
        <input type="password" placeholder={t("Mot de passe maître")} autocomplete="current-password" bind:value={master} onkeydown={(e) => e.key === "Enter" && run()} />
        {#if candidates.length}
          <div class="row">
            <select class="grow" bind:value={proofId} title={t("Confirmation par un facteur déjà enrôlé")}>
              {#each candidates as c (c.id)}<option value={c.id}>{c.label} — {t(KIND_LABEL[c.kind])}</option>{/each}
            </select>
            {#if proof && (proof.kind === "totp" || proof.kind === "backup")}
              <input class="mono code" placeholder={proof.kind === "totp" ? "123456" : "XXXXX-XXXXX"} autocomplete="one-time-code" bind:value={proofCode} onkeydown={(e) => e.key === "Enter" && run()} />
            {/if}
          </div>
        {/if}
        <div class="row">
          <span class="grow muted small">{busy}</span>
          <button onclick={cancel} disabled={!!busy}>{t("Annuler")}</button>
          <button class={pending.action === "remove" ? "danger solid" : "primary"} disabled={!!busy} onclick={run}>
            {pending.action === "remove" ? t("Retirer") : t("Continuer")}
          </button>
        </div>
      </div>
    {/if}

    {#if enrollment}
      <div class="panel totp">
        <h4>{t("Scannez ce QR code avec l'application, puis saisissez le premier code")}</h4>
        <div class="row top">
          <svg class="qr" viewBox="0 0 {enrollment.qr.length + 8} {enrollment.qr.length + 8}" shape-rendering="crispEdges" role="img" aria-label={t("QR code TOTP")}>
            <rect x="0" y="0" width={enrollment.qr.length + 8} height={enrollment.qr.length + 8} fill="#fff" />
            {#each qrRuns(enrollment.qr) as r, i (i)}<rect x={r.x} y={r.y} width={r.w} height="1" fill="#000" />{/each}
          </svg>
          <div class="col grow">
            <span class="muted small">{t("Ou saisissez ce secret :")}</span>
            <div class="row">
              <code class="mono secret grow">{enrollment.secretBase32.replace(/(.{4})/g, "$1 ").trim()}</code>
              <button class="ghost icon" title={t("Copier le secret")} onclick={() => enrollment && writeText(enrollment.secretBase32)}><Icon name="copy" size={14} /></button>
            </div>
            <p class="muted small">{t("Affiché une seule fois. SHA-1, 6 chiffres, 30 s.")}</p>
            <div class="row">
              <input class="mono code" placeholder="123456" inputmode="numeric" autocomplete="one-time-code" bind:value={totpCode} onkeydown={(e) => e.key === "Enter" && confirmTotp()} />
              <button class="primary" disabled={totpCode.replace(/\s/g, "").length !== 6} onclick={confirmTotp}><Icon name="check" size={14} /> {t("Confirmer")}</button>
              <button class="ghost" onclick={() => (enrollment = null)}>{t("Annuler")}</button>
            </div>
          </div>
        </div>
      </div>
    {/if}

    {#if backupCodes}
      <div class="panel">
        <h4>{t("Codes de secours")}</h4>
        <p class="warn small">{t("Notez-les maintenant et rangez-les hors du poste : ils ne seront plus affichés. Chaque code ne sert qu'une fois.")}</p>
        <div class="codes mono">{#each backupCodes as c (c)}<span>{c}</span>{/each}</div>
        <div class="row">
          <span class="grow"></span>
          <button onclick={() => backupCodes && writeText(backupCodes.join("\n"))}><Icon name="copy" size={14} /> {t("Copier")}</button>
          <button class="primary" onclick={() => (backupCodes = null)}>{t("J'ai noté ces codes")}</button>
        </div>
      </div>
    {/if}

    {#if bindFor && avail}
      <div class="panel">
        <h4>{t("Quelle clé branchée vient d'être enrôlée ?")}</h4>
        <p class="muted small">{t("Plusieurs clés sont branchées : choisissez celle à surveiller pour le verrouillage au retrait.")}</p>
        <div class="row">
          <select class="grow" bind:value={bindIdx}>
            {#each avail.devices as d, i (i)}<option value={i}>{keyLabel(d)}</option>{/each}
          </select>
          <button onclick={() => (bindFor = null)}>{t("Plus tard")}</button>
          <button class="primary" onclick={bind}>{t("Associer")}</button>
        </div>
      </div>
    {/if}
  {/if}
  {#if error}<p class="error small">{error}</p>{/if}
</section>

<style>
  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .wrap {
    flex-wrap: wrap;
  }
  .top {
    align-items: flex-start;
  }
  .col {
    display: flex;
    flex-direction: column;
    gap: 6px;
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
  .qr {
    width: 168px;
    height: 168px;
    flex: none;
    border-radius: 4px;
  }
  .secret {
    word-break: break-all;
    user-select: all;
  }
  .code {
    width: 9em;
  }
  .codes {
    display: grid;
    grid-template-columns: repeat(2, max-content);
    gap: 4px 24px;
    user-select: all;
  }
  .tag.strong {
    color: var(--ok);
    border-color: var(--ok);
  }
  .warn {
    color: var(--warn, #d29922);
  }
</style>
