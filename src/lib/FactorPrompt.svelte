<script lang="ts" module>
  import type { FactorResponse } from "./api";
  /** Autorisation saisie : mot de passe maître (vide si non demandé) et preuve du second facteur. */
  export interface FactorAuth {
    masterPassword: string;
    factorResponse: FactorResponse;
  }
</script>

<script lang="ts">
  // Invite de double authentification réutilisable : mot de passe maître (si exigé), choix du
  // facteur enrôlé, code TOTP / de secours, ou dialogue système (FIDO2, Windows Hello) déclenché
  // côté Rust. L'appelant exécute l'action dans `onconfirm` ; une erreur laisse l'invite ouverte.
  import Icon from "./Icon.svelte";
  import { errMsg, factorsApi, isCoreError, type FactorInfo, type FactorKind } from "./api";
  import { ask } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";
  import { app, goHome } from "./state.svelte";

  let {
    title,
    detail = "",
    needMaster = true,
    strong = false,
    confirmLabel = "",
    onconfirm,
    oncancel,
  }: {
    title: string;
    detail?: string;
    needMaster?: boolean;
    /** Facteur fort exigé quand il en existe un (FIDO2, Windows Hello). */
    strong?: boolean;
    confirmLabel?: string;
    onconfirm: (auth: FactorAuth) => Promise<void>;
    oncancel: () => void;
  } = $props();

  const ICONS: Record<FactorKind, string> = { totp: "phone", fido2: "key", hello: "user", backup: "shield" };

  let factors = $state<FactorInfo[] | null>(null);
  let locked = $state(false);
  let master = $state("");
  let factorId = $state("");
  let code = $state("");
  let error = $state("");
  let busy = $state("");

  const usable = $derived((factors ?? []).filter((f) => !(f.kind === "backup" && f.remaining === 0)));
  const hasStrong = $derived(usable.some((f) => f.strong));
  /** Facteur fort exigé et disponible : seuls les facteurs forts sont proposés. */
  const strongOnly = $derived(strong && hasStrong);
  const selectable = (f: FactorInfo) => !strongOnly || f.strong;
  const factor = $derived(usable.find((f) => f.id === factorId && selectable(f)) ?? null);
  const needsCode = $derived(factor?.kind === "totp" || factor?.kind === "backup");

  function kindLabel(k: FactorKind): string {
    switch (k) {
      case "totp": return t("Application TOTP");
      case "fido2": return t("Clé FIDO2");
      case "hello": return t("Windows Hello");
      default: return t("Codes de secours");
    }
  }

  async function load() {
    error = "";
    try {
      factors = await factorsApi.list();
      locked = false;
    } catch (e) {
      factors = [];
      if (isCoreError(e) && e.kind === "vaultLocked") locked = true;
      else error = errMsg(e);
    }
    const first = usable.find((f) => f.strong) ?? usable.find((f) => f.kind !== "backup") ?? usable[0];
    factorId = first?.id ?? "";
  }
  load();

  async function unlock() {
    if ((await ask<boolean>({ kind: "unlock" })) === true) await load();
  }

  function goSettings() {
    app.page = "settings";
    goHome();
    app.editing = null;
    oncancel();
  }

  async function submit() {
    if (busy || !factor) return;
    if (needMaster && !master) return (error = t("Saisissez le mot de passe maître."));
    if (needsCode && !code.trim()) return (error = t("Saisissez le code du facteur choisi."));
    const factorResponse =
      factor.kind === "totp" || factor.kind === "backup"
        ? { kind: factor.kind, code: code.replace(/\s+/g, "") }
        : { kind: factor.kind, factorId: factor.id };
    error = "";
    busy = factor.kind === "fido2" ? t("Touchez la clé de sécurité quand elle clignote…") : factor.kind === "hello" ? t("Confirmez avec Windows Hello…") : t("Vérification…");
    try {
      await onconfirm({ masterPassword: master, factorResponse } as FactorAuth);
      master = "";
      code = "";
    } catch (e) {
      error = isCoreError(e) && e.kind === "badPassword" ? t("Mot de passe maître incorrect.") : errMsg(e);
      code = "";
    } finally {
      busy = "";
    }
  }

  function autofocus(n: HTMLElement, on = true) {
    if (on) requestAnimationFrame(() => n.focus());
  }
  function onkey(e: KeyboardEvent) {
    if (e.key === "Escape" && !busy) oncancel();
  }
</script>

<svelte:window onkeydown={onkey} />

<div class="backdrop">
  <div class="dialog card fprompt" role="alertdialog" aria-modal="true" aria-labelledby="fp-title">
    <h2 id="fp-title"><Icon name="shield" /> <span class="ttl">{title}</span></h2>
    {#if detail}<p class="muted small">{detail}</p>{/if}

    {#if factors === null}
      <p class="muted small">{t("Chargement…")}</p>
    {:else if locked}
      <p class="warn small"><Icon name="lock" size={13} /> {t("Coffre verrouillé : déverrouillez-le d'abord.")}</p>
      <div class="row end">
        <button onclick={oncancel}>{t("Annuler")}</button>
        <button class="primary" onclick={unlock}><Icon name="unlock" size={14} /> {t("Déverrouiller")}</button>
      </div>
    {:else if !usable.length}
      <p class="warn small">{t("Aucun second facteur enrôlé : la double authentification est obligatoire pour cette action.")}</p>
      <div class="row end">
        <button onclick={oncancel}>{t("Annuler")}</button>
        <button class="primary" onclick={goSettings}><Icon name="settings" size={14} /> {t("Enrôler un facteur")}</button>
      </div>
    {:else}
      {#if needMaster}
        <label class="field">
          {t("Mot de passe maître")}
          <input type="password" autocomplete="off" bind:value={master} use:autofocus disabled={!!busy}
            onkeydown={(e) => e.key === "Enter" && submit()} />
        </label>
      {/if}
      {#if strong && !hasStrong}
        <p class="warn small"><Icon name="warning" size={13} /> {t("Aucun facteur fort (clé FIDO2, Windows Hello) : protection par TOTP seul.")}</p>
      {/if}
      <div class="factors" role="radiogroup" aria-label={t("Facteur")}>
        {#each usable as f (f.id)}
          {@const ok = selectable(f)}
          <button type="button" role="radio" aria-checked={factorId === f.id} class="fac" class:on={factorId === f.id}
            disabled={!ok || !!busy} onclick={() => (factorId = f.id)}
            title={ok ? kindLabel(f.kind) : t("Facteur fort exigé pour cette action")}>
            <Icon name={ICONS[f.kind]} size={14} />
            <span class="lbl">{f.label || kindLabel(f.kind)}</span>
            {#if f.strong}<span class="tag strong">{t("fort")}</span>{/if}
          </button>
        {/each}
      </div>
      {#if needsCode}
        <input class="mono code" placeholder={factor?.kind === "totp" ? "123456" : "XXXXX-XXXXX"} autocomplete="one-time-code"
          aria-label={t("Code")} bind:value={code} use:autofocus={!needMaster} disabled={!!busy}
          onkeydown={(e) => e.key === "Enter" && submit()} />
      {:else if factor}
        <p class="muted small"><Icon name={ICONS[factor.kind]} size={13} />
          {factor.kind === "fido2" ? t("La clé de sécurité sera demandée à la validation.") : t("Windows Hello sera demandé à la validation.")}</p>
      {/if}
      {#if error}<p class="error small">{error}</p>{/if}
      <div class="row end">
        {#if busy}<span class="grow muted small busy">{busy}</span>{/if}
        <button onclick={oncancel} disabled={!!busy}>{t("Annuler")}</button>
        <button class="primary" onclick={submit} disabled={!!busy || !factor}>
          <Icon name={factor?.kind === "fido2" ? "key" : factor?.kind === "hello" ? "user" : "check"} size={14} />
          {confirmLabel || t("Valider")}
        </button>
      </div>
    {/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 550;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
  }
  .dialog {
    width: min(440px, calc(100vw - 32px));
    display: flex;
    flex-direction: column;
    gap: 10px;
    box-shadow: var(--shadow);
  }
  h2 {
    display: flex;
    gap: 8px;
    align-items: center;
    min-width: 0;
  }
  .ttl {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  p {
    margin: 0;
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .warn {
    color: var(--warn);
  }
  .end {
    justify-content: flex-end;
  }
  .busy {
    min-width: 0;
  }
  .factors {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .fac {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 100%;
    padding: 5px 9px;
  }
  .fac.on {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .fac .lbl {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tag.strong {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
    margin: 0;
  }
  .code {
    letter-spacing: 0.12em;
  }
</style>
