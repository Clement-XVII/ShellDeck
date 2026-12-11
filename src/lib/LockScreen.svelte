<script lang="ts">
  // Verrouillage de l'interface après inactivité : seul le mot de passe maître la rouvre.
  import Icon from "./Icon.svelte";
  import { api, errMsg } from "./api";
  import { app, refreshVault } from "./state.svelte";
  import { t } from "./i18n.svelte";

  let pw = $state("");
  let error = $state("");
  let busy = $state(false);

  async function unlock() {
    busy = true;
    error = "";
    try {
      await api.vaultUnlock(pw);
      pw = "";
      await refreshVault();
      app.locked = false;
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  function autofocus(n: HTMLElement) {
    requestAnimationFrame(() => n.focus());
  }
</script>

<div class="lock">
  <div class="box card">
    <Icon name="lock" size={36} />
    <h1>{t("ShellDeck verrouillé")}</h1>
    <p class="muted small">{t("Verrouillage automatique après inactivité. Les sessions ouvertes restent actives en arrière-plan.")}</p>
    <input type="password" placeholder={t("Mot de passe maître")} bind:value={pw} use:autofocus onkeydown={(e) => e.key === "Enter" && unlock()} />
    {#if error}<p class="error small">{error}</p>{/if}
    <button class="primary" disabled={busy || !pw} onclick={unlock}>{busy ? t("Déchiffrement…") : t("Déverrouiller")}</button>
  </div>
</div>

<style>
  .lock {
    position: fixed;
    inset: 0;
    z-index: 500;
    background: var(--bg);
    display: grid;
    place-items: center;
  }
  .box {
    width: 380px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    text-align: center;
    color: var(--accent);
  }
  .box h1 {
    color: var(--text);
  }
  .box input,
  .box button {
    width: 100%;
  }
  p {
    margin: 0;
  }
</style>
