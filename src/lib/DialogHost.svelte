<script lang="ts">
  import Icon from "./Icon.svelte";
  import { SecondFactorCancelled, unlockVault } from "./unlock2fa.svelte";
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import { api, errMsg } from "./api";
  import { refreshVault } from "./state.svelte";
  import { answer, dialogs } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  const d = $derived(dialogs.queue[0]);
  let text = $state("");
  let error = $state("");
  let busy = $state(false);
  let confirmText = $state("");
  let lapsShown = $state(false);

  $effect(() => {
    if (d) {
      text = d.kind === "prompt" ? (d.value ?? "") : "";
      error = "";
      confirmText = "";
      lapsShown = false;
    }
  });
  // Fenêtre LAPS : fermeture automatique après 60 s (le mot de passe ne reste pas affiché).
  $effect(() => {
    if (d?.kind !== "laps") return;
    const id = d.id;
    const timer = setTimeout(() => answer(id, undefined), 60_000);
    return () => clearTimeout(timer);
  });
  const fmtDate = (s: string | null) => (s ? new Date(s).toLocaleString() : "");

  async function unlock() {
    busy = true;
    error = "";
    try {
      await unlockVault(text);
      text = "";
      await refreshVault();
      answer(d!.id, true);
    } catch (e) {
      if (!(e instanceof SecondFactorCancelled)) error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  function autofocus(node: HTMLElement) {
    requestAnimationFrame(() => node.focus());
  }
</script>

{#if d}
  <div class="backdrop">
    <div class="dialog card" class:danger={d.kind === "hostKeyChanged"} role="alertdialog" aria-modal="true">
      {#if d.kind === "hostKeyUnknown"}
        <h2><Icon name="shield" /> {t("Hôte inconnu : {host}", { host: d.host })}</h2>
        {#if d.detail.algorithm === "rdp-tls"}
          <p>{t("Première connexion au bureau à distance")} <span class="mono">{d.detail.host}</span>. {t("Empreinte de la clé du certificat du serveur : acceptez-la si vous faites confiance à ce réseau (elle sera vérifiée aux connexions suivantes).")}</p>
        {:else}
          <p>{t("Première connexion à")} <span class="mono">{d.detail.host}</span>. {t("Vérifiez que l'empreinte ci-dessous est bien celle du serveur avant de l'accepter (sur le poste :")} <span class="mono">ssh-keygen -lf __PROGRAMDATA__\ssh\ssh_host_ed25519_key.pub</span>).</p>
        {/if}
        <div class="fp mono">{d.detail.algorithm}<br /><strong>{d.detail.fingerprint}</strong></div>
        <div class="row"><span class="grow"></span>
          <button onclick={() => answer(d.id, false)}>{t("Annuler")}</button>
          <button class="primary" use:autofocus onclick={() => answer(d.id, true)}>{t("Faire confiance et se connecter")}</button></div>
      {:else if d.kind === "hostKeyChanged"}
        <h2 class="error"><Icon name="warning" /> {t("LA CLÉ D'HÔTE A CHANGÉ — {host}", { host: d.host })}</h2>
        <p>{t("La clé présentée par")} <span class="mono">{d.detail.host}</span> {t("ne correspond pas à celle enregistrée. Il peut s'agir d'une réinstallation du serveur…")} <strong>{t("ou d'une attaque de type « homme du milieu »")}</strong>. {t("La connexion a été bloquée.")}</p>
        <div class="fp mono">{t("Enregistrée :")} {d.detail.oldFingerprint}<br />{t("Présentée :")} <strong>{d.detail.newFingerprint}</strong> ({d.detail.algorithm})</div>
        <p class="small muted">{t("Pour remplacer la clé, tapez")} <strong>{t("REMPLACER")}</strong> {t("après avoir vérifié la nouvelle empreinte auprès du serveur.")}</p>
        <input bind:value={confirmText} placeholder={t("REMPLACER")} />
        <div class="row"><span class="grow"></span>
          <button class="primary" use:autofocus onclick={() => answer(d.id, false)}>{t("Ne pas se connecter")}</button>
          <button class="danger solid" disabled={confirmText !== t("REMPLACER")} onclick={() => answer(d.id, true)}>{t("Oublier l'ancienne clé")}</button></div>
      {:else if d.kind === "password"}
        <h2><Icon name="lock" /> {t(d.title)}</h2>
        <p class="muted">{t(d.message)}</p>
        <input type="password" bind:value={text} use:autofocus onkeydown={(e) => e.key === "Enter" && answer(d.id, text)} />
        <div class="row"><span class="grow"></span>
          <button onclick={() => answer(d.id, null)}>{t("Annuler")}</button>
          <button class="primary" onclick={() => answer(d.id, text)}>{t("Se connecter")}</button></div>
      {:else if d.kind === "unlock"}
        <h2><Icon name="lock" /> {t("Déverrouiller le coffre")}</h2>
        <p class="muted">{t("Cet hôte utilise un identifiant stocké dans le coffre.")}</p>
        <input type="password" bind:value={text} use:autofocus placeholder={t("Mot de passe maître")} onkeydown={(e) => e.key === "Enter" && unlock()} />
        {#if error}<p class="error">{error}</p>{/if}
        <div class="row"><span class="grow"></span>
          <button onclick={() => answer(d.id, false)}>{t("Annuler")}</button>
          <button class="primary" disabled={busy} onclick={unlock}>{busy ? t("Déchiffrement…") : t("Déverrouiller")}</button></div>
      {:else if d.kind === "confirm"}
        <h2>{t(d.title)}</h2>
        <p>{t(d.message)}</p>
        <div class="row"><span class="grow"></span>
          <button use:autofocus onclick={() => answer(d.id, false)}>{t("Annuler")}</button>
          <button class={d.danger ? "danger solid" : "primary"} onclick={() => answer(d.id, true)}>{t(d.ok ?? "Confirmer")}</button></div>
      {:else if d.kind === "prompt"}
        <h2>{t(d.title)}</h2>
        <label class="field">{t(d.label)}
          <input type={d.secret ? "password" : "text"} bind:value={text} use:autofocus
            onkeydown={(e) => e.key === "Enter" && answer(d.id, text)} /></label>
        <div class="row"><span class="grow"></span>
          <button onclick={() => answer(d.id, null)}>{t("Annuler")}</button>
          <button class="primary" onclick={() => answer(d.id, text)}>OK</button></div>
      {:else if d.kind === "laps"}
        <h2><Icon name="key" /> LAPS — {d.host}</h2>
        <div class="fp mono laps">
          <span class="muted" title={d.data.source}>{d.data.account || t("Administrateur")}</span>
          <span class="grow">{lapsShown ? d.data.password : "••••••••••••"}</span>
          <button class="ghost icon" title={lapsShown ? t("Masquer") : t("Afficher")} onclick={() => (lapsShown = !lapsShown)}><Icon name={lapsShown ? "eye-off" : "eye"} size={14} /></button>
          <button class="ghost icon" title={t("Copier le mot de passe")} onclick={() => writeText(d.data.password)}><Icon name="copy" size={14} /></button>
        </div>
        <p class="small muted">{d.data.source}{d.data.expires ? ` · ${t("expire le {d}", { d: fmtDate(d.data.expires) })}` : ""} · {t("fermeture automatique dans 60 s")}</p>
        <div class="row"><span class="grow"></span><button class="primary" use:autofocus onclick={() => answer(d.id, undefined)}>{t("Fermer")}</button></div>
      {:else if d.kind === "alert"}
        <h2>{t(d.title)}</h2>
        <p class="msg">{t(d.message)}</p>
        <div class="row"><span class="grow"></span><button class="primary" use:autofocus onclick={() => answer(d.id, undefined)}>OK</button></div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
    display: grid;
    place-items: center;
    z-index: 100;
  }
  .dialog {
    width: min(560px, 92vw);
    display: flex;
    flex-direction: column;
    gap: 12px;
    box-shadow: var(--shadow);
  }
  .dialog.danger {
    border: 2px solid var(--danger);
  }
  h2 {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  p {
    margin: 0;
    user-select: text;
  }
  .fp {
    background: var(--bg-3);
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 12px;
    word-break: break-all;
  }
  .laps {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 14px;
  }
  .msg {
    white-space: pre-wrap;
  }
</style>
