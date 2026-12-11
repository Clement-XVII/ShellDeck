<script lang="ts">
  // Parc (F9) : informations collectées sur les postes (système, matériel, sécurité), triables.
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, errMsg, isRemoteExec, type Facts } from "./api";
  import { app, hostById } from "./state.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { mass, startJob } from "./mass.svelte";
  import { t } from "./i18n.svelte";

  let facts = $state<Record<string, Facts>>({});
  let sortKey = $state<"name" | "os" | "uptime" | "free" | "collected">("name");
  let filter = $state("");
  let open = $state<string | null>(null);

  async function load() {
    facts = await api.factsList().catch(() => ({}));
  }
  onMount(load);
  // Recharge à la fin d'une collecte.
  $effect(() => {
    const running = mass.jobs.some((j) => j.kind === "collect" && j.running);
    if (!running) load();
  });

  const minFree = (f: Facts) => Math.min(...f.disks.map((d) => (d.sizeGb ? (d.freeGb * 100) / d.sizeGb : 100)), 100);
  const rows = $derived(
    Object.entries(facts)
      .map(([id, f]) => ({ id, f, h: hostById(id) }))
      .filter((r) => r.h && (r.h.name + " " + r.f.os + " " + r.f.model + " " + r.f.serial + " " + r.f.loggedUser).toLowerCase().includes(filter.toLowerCase()))
      .sort((a, b) =>
        sortKey === "os" ? a.f.os.localeCompare(b.f.os)
        : sortKey === "uptime" ? (b.f.uptimeHours ?? 0) - (a.f.uptimeHours ?? 0)
        : sortKey === "free" ? minFree(a.f) - minFree(b.f)
        : sortKey === "collected" ? (a.f.collectedAt ?? "").localeCompare(b.f.collectedAt ?? "")
        : a.h!.name.localeCompare(b.h!.name),
      ),
  );
  const notCollected = $derived(app.inventory.hosts.filter((h) => isRemoteExec(h) && !facts[h.id]).length);

  async function collect(ids: string[]) {
    if (!ids.length) return;
    if (!(await confirm(t("Collecte d'inventaire"), t("Collecter les informations de {n} hôte(s) (système, matériel, disques, BitLocker, antivirus…) ?", { n: ids.length }), false, t("Collecter")))) return;
    if (!app.vault.unlocked) {
      /* les identifiants seront demandés si nécessaire */
    }
    await startJob(t("Collecte d'inventaire"), ids, { kind: "collect" }, false);
    app.page = "mass";
  }
  async function exportCsv() {
    const p = await api.pickPath("save", t("Exporter l'inventaire du parc"), "parc.csv", [{ name: "CSV", extensions: ["csv"] }]);
    if (!p) return;
    try {
      await api.factsExport(p.token);
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }
  const fmt = (d: string | null) => (d ? new Date(d).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }) : "");
  const days = (h: number | null) => (h == null ? "" : h < 48 ? t("{n} h", { n: h }) : t("{n} j", { n: Math.round(h / 24) }));
</script>

<div class="page">
  <div class="head">
    <div class="grow">
      <h1>{t("Parc")}</h1>
      <span class="muted small">{t("Informations collectées sur les postes par SSH (PowerShell sous Windows, commandes de base sous Linux).")}</span>
    </div>
    <button onclick={exportCsv}><Icon name="download" size={14} /> CSV</button>
    <button onclick={() => collect(app.selection.length ? app.selection : app.inventory.hosts.filter((h) => isRemoteExec(h)).map((h) => h.id))}>
      <Icon name="refresh" size={14} /> {app.selection.length ? t("Collecter la sélection ({n})", { n: app.selection.length }) : t("Collecter tout le parc")}</button>
    {#if notCollected}
      <button class="primary" onclick={() => collect(app.inventory.hosts.filter((h) => isRemoteExec(h) && !facts[h.id]).map((h) => h.id))}>
        {t("Collecter les {n} manquant(s)", { n: notCollected })}</button>
    {/if}
  </div>
  <input placeholder={t("Filtrer (nom, système, modèle, n° de série, utilisateur)…")} bind:value={filter} />
  <div class="card tablewrap">
    <table class="list">
      <thead><tr>
        <th><button class="ghost th" onclick={() => (sortKey = "name")}>{t("Hôte")}</button></th>
        <th><button class="ghost th" onclick={() => (sortKey = "os")}>{t("Système")}</button></th>
        <th>{t("Modèle / série")}</th><th>{t("CPU / RAM")}</th>
        <th><button class="ghost th" onclick={() => (sortKey = "free")}>{t("Disques (libre)")}</button></th>
        <th><button class="ghost th" onclick={() => (sortKey = "uptime")}>{t("Allumé depuis")}</button></th>
        <th>{t("Sécurité")}</th>
        <th><button class="ghost th" onclick={() => (sortKey = "collected")}>{t("Collecté")}</button></th>
      </tr></thead>
      <tbody>
        {#each rows as r (r.id)}
          <tr onclick={() => (open = open === r.id ? null : r.id)} class:sel={open === r.id}>
            <td><strong>{r.h!.name}</strong><div class="muted small">{r.f.loggedUser}</div></td>
            <td class="small">{r.f.os}<div class="muted">{r.f.version}{r.f.build ? ` (${r.f.build})` : ""}</div></td>
            <td class="small">{r.f.model}<div class="muted mono">{r.f.serial}</div></td>
            <td class="small">{t("{c} cœurs · {m} Go", { c: r.f.cores ?? "?", m: r.f.memoryGb ?? "?" })}</td>
            <td class="small">
              {#each r.f.disks.slice(0, 3) as d}
                <div class:low={d.sizeGb && d.freeGb / d.sizeGb < 0.1}>{t("{name} {free}/{size} Go", { name: d.name, free: d.freeGb, size: d.sizeGb })}</div>
              {/each}
            </td>
            <td class="small" class:low={(r.f.uptimeHours ?? 0) > 24 * 30}>{days(r.f.uptimeHours)}</td>
            <td class="small">{#if r.f.bitlocker}{t("BitLocker : {v}", { v: r.f.bitlocker })}<br />{/if}{r.f.antivirus}</td>
            <td class="small muted">{fmt(r.f.collectedAt)}</td>
          </tr>
          {#if open === r.id}
            <tr class="detail"><td colspan="8">
              <div class="grid small">
                <div><b>{t("Processeur")}</b> {r.f.cpu}</div>
                <div><b>{t("Dernier correctif")}</b> {r.f.lastHotfix || "—"}</div>
                <div><b>OpenSSH</b> {r.f.openssh || "—"}</div>
                {#each Object.entries(r.h!.custom ?? {}) as [k, v]}<div><b>{k}</b> {v}</div>{/each}
                {#if r.h!.docUrl}<div><b>{t("Documentation")}</b> <span class="mono">{r.h!.docUrl}</span></div>{/if}
                <div><b>{t("Tous les disques")}</b> {r.f.disks.map((d) => t("{name} {free}/{size} Go", { name: d.name, free: d.freeGb, size: d.sizeGb })).join(" · ")}</div>
              </div>
            </td></tr>
          {/if}
        {:else}
          <tr><td colspan="8" class="muted">{t("Aucune information collectée : lancez une collecte.")}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

<style>
  .page {
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  tr {
    cursor: pointer;
  }
  tr.sel td {
    background: var(--accent-soft);
  }
  .low {
    color: var(--warn);
  }
  .detail td {
    background: var(--bg-3);
    cursor: default;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 6px;
  }
</style>
