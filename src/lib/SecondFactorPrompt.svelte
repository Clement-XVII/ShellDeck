<script lang="ts">
  // Second facteur du déverrouillage du coffre : le coffre reste verrouillé côté backend tant que
  // la preuve n'est pas vérifiée. Codes de secours toujours acceptés (recours en cas de perte).
  import Icon from "./Icon.svelte";
  import { errMsg, keywatchApi, type FactorKind, type FactorResponse } from "./api";
  import { t } from "./i18n.svelte";
  import { secondFactor, secondFactorAbort, secondFactorCancel, secondFactorDone } from "./unlock2fa.svelte";

  const KIND_LABEL: Record<FactorKind, string> = { totp: "Application TOTP", fido2: "Clé FIDO2", hello: "Windows Hello", backup: "Codes de secours" };

  const p = $derived(secondFactor.prompt);
  let factorId = $state("");
  let code = $state("");
  let error = $state("");
  let busy = $state("");
  let remaining = $state(0);

  // Choix par défaut à chaque nouvelle invite : facteur fort, sinon le premier.
  $effect(() => {
    if (!p) return;
    factorId = (p.factors.find((f) => f.strong) ?? p.factors[0])?.id ?? "";
    code = "";
    error = "";
    remaining = p.expiresInSecs;
    const timer = setInterval(() => {
      remaining = Math.max(0, remaining - 1);
      if (remaining === 0) {
        clearInterval(timer);
        secondFactorAbort(new Error(t("Délai dépassé : ressaisissez le mot de passe maître.")));
      }
    }, 1000);
    return () => clearInterval(timer);
  });

  const factor = $derived(p?.factors.find((f) => f.id === factorId) ?? null);
  const needsCode = $derived(factor?.kind === "totp" || factor?.kind === "backup");

  async function submit() {
    if (!factor || busy) return;
    if (needsCode && !code.trim()) return (error = t("Saisissez le code du facteur choisi."));
    const response: FactorResponse =
      factor.kind === "totp" || factor.kind === "backup" ? { kind: factor.kind, code: code.trim() } : { kind: factor.kind, factorId: factor.id };
    error = "";
    busy = factor.kind === "fido2" ? t("Touchez la clé de sécurité quand elle clignote…") : factor.kind === "hello" ? t("Confirmez avec Windows Hello…") : t("Vérification…");
    try {
      await keywatchApi.unlockSecondFactor(response);
      code = "";
      secondFactorDone();
    } catch (e) {
      const msg = errMsg(e);
      // Attente abandonnée côté backend (expirée, trop d'échecs) : retour au mot de passe.
      if (/ressaisissez le mot de passe maître|expirée/i.test(msg)) secondFactorAbort(e);
      else error = msg;
    } finally {
      busy = "";
    }
  }

  function autofocus(n: HTMLElement) {
    requestAnimationFrame(() => n.focus());
  }
</script>

{#if p}
  <div class="backdrop">
    <div class="dialog card" role="alertdialog" aria-modal="true" aria-labelledby="sf-title">
      <h2 id="sf-title"><Icon name="shield" /> {t("Second facteur requis")}</h2>
      {#if p.keyAbsent}
        <p class="warn small">{t("Clé de sécurité absente : insérez-la puis recommencez, ou saisissez un code de secours (déverrouillage de secours, journalisé).")}</p>
      {:else}
        <p class="muted small">{t("Mot de passe accepté. Confirmez avec un second facteur pour ouvrir le coffre.")}</p>
      {/if}
      {#if p.lockedUntil}
        <p class="warn small">{t("Trop de codes faux : codes refusés jusqu'à {h}.", { h: new Date(p.lockedUntil).toLocaleTimeString() })}</p>
      {/if}
      <select bind:value={factorId} disabled={!!busy || p.factors.length < 2} aria-label={t("Facteur")}>
        {#each p.factors as f (f.id)}<option value={f.id}>{f.label} — {t(KIND_LABEL[f.kind])}</option>{/each}
      </select>
      {#if needsCode}
        <input class="mono" placeholder={factor?.kind === "totp" ? "123456" : "XXXXX-XXXXX"} autocomplete="one-time-code" bind:value={code} use:autofocus onkeydown={(e) => e.key === "Enter" && submit()} />
      {/if}
      {#if error}<p class="error small">{error}</p>{/if}
      <div class="row">
        <span class="grow muted small">{busy || t("{n} s restantes", { n: remaining })}</span>
        <button onclick={secondFactorCancel} disabled={!!busy}>{t("Annuler")}</button>
        <button class="primary" onclick={submit} disabled={!!busy || !factor}>{t("Déverrouiller")}</button>
      </div>
      <p class="muted small">{t("Facteur perdu ? Un code de secours fonctionne toujours.")}</p>
    </div>
  </div>
{/if}

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 600;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
  }
  .dialog {
    width: 420px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  h2 {
    margin: 0;
    display: flex;
    gap: 8px;
    align-items: center;
  }
  p {
    margin: 0;
  }
  .warn {
    color: var(--warn, #d29922);
  }
</style>
