<script lang="ts">
  // Afficher / modifier un mot de passe du coffre (affichage masqué automatiquement après 20 s).
  import { onDestroy } from "svelte";
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import Icon from "./Icon.svelte";
  import { api, errMsg } from "./api";
  import { app, refreshVault } from "./state.svelte";
  import { alertBox, secretPrompt } from "./dialogs.svelte";
  import { isCoreError } from "./api";
  import { t } from "./i18n.svelte";

  import type { Snippet } from "svelte";
  let { id, children }: { id: string | null; children?: Snippet } = $props();

  const cred = $derived(id ? app.credentials.find((c) => c.id === id && c.kind === "password") : undefined);
  let shown = $state<string | null>(null);
  let editing = $state(false);
  let user = $state("");
  let pw = $state("");
  let pwVisible = $state(false);
  let timer: ReturnType<typeof setTimeout> | null = null;

  function hide() {
    shown = null;
    if (timer) clearTimeout(timer);
    timer = null;
  }
  onDestroy(hide);
  // Changement d'entrée : rien ne reste affiché.
  $effect(() => {
    id;
    hide();
    editing = false;
  });

  async function toggle() {
    if (shown != null) return hide();
    try {
      let master: string | null = null;
      for (;;) {
        try {
          shown = await api.vaultRevealPassword(id!, master);
          break;
        } catch (e) {
          // Ressaisie du mot de passe maître (valable 2 min), nouvelle demande si erroné.
          if (!isCoreError(e) || (e.kind !== "reauthRequired" && e.kind !== "badPassword")) throw e;
          master = await secretPrompt(t("Mot de passe maître"), e.kind === "badPassword" ? t("Mot de passe incorrect, recommencez :") : t("Confirmez votre identité pour afficher ce mot de passe :"));
          if (master == null) return;
        }
      }
      timer = setTimeout(hide, 20_000);
    } catch (e) {
      await alertBox(t("Affichage impossible"), errMsg(e));
    }
  }
  function startEdit() {
    user = cred?.username ?? "";
    pw = "";
    pwVisible = false;
    editing = true;
  }
  async function save() {
    try {
      await api.vaultUpdatePassword(id!, user.trim() || null, pw || null);
      editing = false;
      pw = "";
      hide();
      await refreshVault();
    } catch (e) {
      await alertBox(t("Modification impossible"), errMsg(e));
    }
  }
</script>

<div class="pt">
{@render children?.()}
{#if cred}
  <span class="tools">
    <button class="ghost icon" title={shown != null ? t("Masquer") : t("Afficher le mot de passe (journalisé)")} onclick={toggle}><Icon name={shown != null ? "eye-off" : "eye"} size={14} /></button>
    <button class="ghost icon" title={t("Modifier l'utilisateur ou le mot de passe")} onclick={startEdit}><Icon name="edit" size={14} /></button>
  </span>
  {#if shown != null}
    <span class="reveal mono">
      <span class="grow">{shown}</span>
      <button class="ghost icon" title={t("Copier")} onclick={() => writeText(shown ?? "")}><Icon name="copy" size={12} /></button>
    </span>
  {/if}
  {#if editing}
    <span class="edit">
      <input placeholder={t("Utilisateur")} bind:value={user} />
      <span class="row">
        <input class="grow" type={pwVisible ? "text" : "password"} placeholder={t("Nouveau mot de passe (vide = inchangé)")} bind:value={pw} autocomplete="new-password" />
        <button class="ghost icon" title={pwVisible ? t("Masquer") : t("Afficher")} onclick={() => (pwVisible = !pwVisible)}><Icon name={pwVisible ? "eye-off" : "eye"} size={14} /></button>
      </span>
      <span class="row">
        <span class="grow"></span>
        <button class="ghost small" onclick={() => (editing = false)}>{t("Annuler")}</button>
        <button class="primary small" onclick={save}>{t("Enregistrer")}</button>
      </span>
    </span>
  {/if}
{/if}
</div>

<style>
  .pt {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .pt > :global(select) {
    flex: 1;
    min-width: 0;
  }
  .reveal,
  .edit {
    flex-basis: 100%;
  }
  .tools {
    display: inline-flex;
    gap: 2px;
  }
  .reveal {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    border-radius: 6px;
    background: var(--bg-3);
    user-select: text;
    word-break: break-all;
  }
  .edit {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }
</style>
