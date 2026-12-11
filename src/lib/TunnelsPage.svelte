<script lang="ts">
  // Tunnels SSH nommés, démarrés et arrêtés indépendamment des sessions (écoute sur 127.0.0.1).
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, errMsg, type TunnelInfo } from "./api";
  import { app, savePref } from "./state.svelte";
  import { alertBox } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  type Saved = { name: string; viaHostId: string; destHost: string; destPort: number; localPort: number | null };
  const loadSaved = (): Saved[] => {
    try {
      return JSON.parse(localStorage.getItem("shelldeck.tunnels") ?? "[]");
    } catch {
      return [];
    }
  };

  let active = $state<TunnelInfo[]>([]);
  let saved = $state<Saved[]>(loadSaved());
  let form = $state<Saved>({ name: "", viaHostId: "", destHost: "127.0.0.1", destPort: 443, localPort: null });
  let busy = $state(false);
  const sshHosts = $derived(app.inventory.hosts.filter((h) => h.protocol === "ssh").sort((a, b) => a.name.localeCompare(b.name)));

  async function refresh() {
    active = await api.tunnelList().catch(() => []);
  }
  onMount(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  });

  async function start(s: Saved) {
    if (!s.viaHostId || !s.destPort) return;
    busy = true;
    try {
      const tn = await api.tunnelStart(s.viaHostId, s.destHost, s.destPort, s.localPort || null, s.name || null);
      await refresh();
      await alertBox(t("Tunnel ouvert"), t("127.0.0.1:{lp} → {dh}:{dp} (via {via})", { lp: tn.localPort, dh: tn.destHost, dp: tn.destPort, via: tn.viaName }));
    } catch (e) {
      await alertBox(t("Tunnel impossible"), errMsg(e));
    } finally {
      busy = false;
    }
  }
  function persist() {
    try {
      localStorage.setItem("shelldeck.tunnels", JSON.stringify(saved));
    } catch {
      /* préférences indisponibles */
    }
    savePref("tunnelsSaved", saved);
  }
  function saveForm() {
    if (!form.viaHostId || !form.destPort) return;
    const name = form.name.trim() || `${form.destHost}:${form.destPort}`;
    saved = [...saved.filter((x) => x.name !== name), { ...$state.snapshot(form), name }];
    persist();
  }
  function remove(name: string) {
    saved = saved.filter((x) => x.name !== name);
    persist();
  }
  const hostName = (id: string) => app.inventory.hosts.find((h) => h.id === id)?.name ?? "?";
</script>

<div class="page">
  <h1>{t("Tunnels")}</h1>
  <p class="muted small">{t("Tunnels SSH locaux (-L) indépendants des terminaux : accès à l'interface web d'un équipement, à une base de données ou au Bureau à distance derrière un serveur de rebond. L'écoute est limitée à cet ordinateur (127.0.0.1).")}</p>

  <section class="card">
    <h3>{t("Tunnels actifs ({n})", { n: active.length })}</h3>
    {#each active as tn (tn.id)}
      <div class="trow">
        <Icon name="split-h" size={14} />
        <strong>{tn.name}</strong>
        <span class="mono small">127.0.0.1:{tn.localPort} → {tn.destHost}:{tn.destPort}</span>
        <span class="muted small">{t("via {name}", { name: tn.viaName })}</span>
        <span class="grow"></span>
        <button class="ghost small" onclick={() => navigator.clipboard?.writeText(`127.0.0.1:${tn.localPort}`)}>{t("Copier l'adresse")}</button>
        <button class="ghost small danger" onclick={async () => { await api.tunnelStop(tn.id); refresh(); }}><Icon name="stop" size={12} /> {t("Arrêter")}</button>
      </div>
    {:else}
      <p class="muted small">{t("Aucun tunnel actif.")}</p>
    {/each}
  </section>

  <section class="card">
    <h3>{t("Nouveau tunnel")}</h3>
    <div class="grid">
      <label class="field">{t("Nom")}<input bind:value={form.name} placeholder={t("Interface web du switch cœur")} /></label>
      <label class="field">{t("Serveur SSH (rebond)")}
        <select bind:value={form.viaHostId}>
          <option value="">{t("— choisir —")}</option>
          {#each sshHosts as h (h.id)}<option value={h.id}>{h.name} ({h.address})</option>{/each}
        </select></label>
      <label class="field">{t("Destination (vue du serveur)")}<input class="mono" bind:value={form.destHost} placeholder="192.168.10.1" /></label>
      <label class="field">{t("Port de destination")}<input type="number" min="1" max="65535" bind:value={form.destPort} /></label>
      <label class="field">{t("Port local (vide = automatique)")}<input type="number" min="1" max="65535" value={form.localPort ?? ""}
        oninput={(e) => (form.localPort = Number((e.target as HTMLInputElement).value) || null)} /></label>
    </div>
    <div class="row">
      <span class="grow"></span>
      <button disabled={!form.viaHostId || !form.destPort} onclick={saveForm}>{t("Enregistrer")}</button>
      <button class="primary" disabled={busy || !form.viaHostId || !form.destPort} onclick={() => start(form)}><Icon name="play" size={14} /> {t("Démarrer")}</button>
    </div>
  </section>

  {#if saved.length}
    <section class="card">
      <h3>{t("Tunnels enregistrés")}</h3>
      {#each saved as s (s.name)}
        <div class="trow">
          <strong>{s.name}</strong>
          <span class="mono small">{s.localPort ? `127.0.0.1:${s.localPort}` : t("port auto")} → {s.destHost}:{s.destPort}</span>
          <span class="muted small">{t("via {name}", { name: hostName(s.viaHostId) })}</span>
          <span class="grow"></span>
          <button class="ghost small" disabled={busy} onclick={() => start(s)}><Icon name="play" size={12} /> {t("Démarrer")}</button>
          <button class="ghost icon danger" title={t("Supprimer")} onclick={() => remove(s.name)}><Icon name="trash" size={13} /></button>
        </div>
      {/each}
    </section>
  {/if}
</div>

<style>
  .page {
    padding: 22px 26px;
    max-width: 980px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
    gap: 10px;
  }
  .trow {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 4px;
    border-bottom: 1px solid var(--border);
  }
</style>
