<script lang="ts">
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, errMsg, type KnownHostEntry } from "./api";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let entries: KnownHostEntry[] = $state([]);
  let filter = $state("");
  let picked = $state<string[]>([]);
  const shown = $derived(entries.filter((e) => e.host.includes(filter.toLowerCase())));
  const allShownPicked = $derived(shown.length > 0 && shown.every((e) => picked.includes(e.host)));

  async function load() {
    entries = await api.knownHostsList();
    picked = picked.filter((h) => entries.some((e) => e.host === h));
  }
  function togglePick(host: string) {
    picked = picked.includes(host) ? picked.filter((h) => h !== host) : [...picked, host];
  }
  function toggleAll() {
    const hosts = shown.map((e) => e.host);
    picked = allShownPicked ? picked.filter((h) => !hosts.includes(h)) : [...new Set([...picked, ...hosts])];
  }
  async function remove(hosts: string[]) {
    if (!hosts.length) return;
    const ok = await confirm(
      t("Oublier les clés d'hôte"),
      hosts.length === 1
        ? t("Oublier la clé de {host} ? L'empreinte devra être acceptée à nouveau à la prochaine connexion.", { host: hosts[0] })
        : t("Oublier {n} clés d'hôte ? Leurs empreintes devront être acceptées à nouveau.", { n: hosts.length }),
      true,
      t("Oublier"),
    );
    if (!ok) return;
    try {
      await api.knownHostsRemoveMany(hosts);
      picked = picked.filter((h) => !hosts.includes(h));
    } catch (e) {
      await alertBox(t("Suppression impossible"), errMsg(e));
    }
    await load();
  }
  onMount(load);
</script>

<div class="page">
  <div class="head">
    <div class="grow">
      <h1 title={t("Toute clé différente de celle enregistrée bloque la connexion (protection contre l'interception).")}>{t("Clés d'hôte connues")}</h1>
    </div>
    {#if picked.length}
      <button class="danger" onclick={() => remove(picked)}><Icon name="trash" size={14} /> {t("Oublier")} ({picked.length})</button>
    {/if}
    <input placeholder={t("Filtrer…")} bind:value={filter} />
    <button class="ghost icon" title={t("Actualiser")} onclick={load}><Icon name="refresh" /></button>
  </div>
  <table class="list card-table">
    <thead><tr>
      <th class="chk"><input type="checkbox" title={t("Tout cocher (liste filtrée)")} checked={allShownPicked} onchange={toggleAll} /></th>
      <th>{t("Hôte:port")}</th><th>{t("Algorithme")}</th><th>{t("Empreinte SHA-256")}</th><th>{t("Ajoutée")}</th><th></th></tr></thead>
    <tbody>
      {#each shown as e (e.host)}
        <tr class:picked={picked.includes(e.host)}>
          <td class="chk"><input type="checkbox" checked={picked.includes(e.host)} onchange={() => togglePick(e.host)} /></td>
          <td class="mono">{e.host}</td>
          <td class="muted">{e.algorithm}</td>
          <td class="mono small">{e.fingerprint}</td>
          <td class="muted small">{new Date(e.added).toLocaleString("fr-FR")}</td>
          <td><button class="ghost icon danger" title={t("Oublier")} onclick={() => remove([e.host])}><Icon name="trash" size={14} /></button></td>
        </tr>
      {:else}
        <tr><td colspan="6" class="muted">{t("Aucune clé enregistrée.")}</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .page {
    padding: 22px 26px;
    max-width: 1100px;
    margin: 0 auto;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-bottom: 16px;
  }
  .card-table {
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }
  .chk {
    width: 28px;
  }
  tr.picked {
    background: var(--accent-soft);
  }
</style>
