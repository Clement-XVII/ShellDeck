<script lang="ts">
  // Journal d'audit chaîné et relecture des sessions enregistrées (F14).
  import { onDestroy } from "svelte";
  import { Terminal } from "@xterm/xterm";
  import "@xterm/xterm/css/xterm.css";
  import Icon from "./Icon.svelte";
  import { api, errMsg, type AuditEntry, type AuditVerification, type RecordingInfo } from "./api";
  import { app, auditPrefill } from "./state.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let tab = $state<"audit" | "rec">("audit");
  let entries = $state<AuditEntry[]>([]);
  let check = $state<AuditVerification | null>(null);
  // Filtre éventuellement pré-rempli (lien « voir dans l'audit » de la page Agent), consommé une fois.
  let filter = $state(auditPrefill.text);
  auditPrefill.text = "";
  let signKey = $state("");
  let recs = $state<RecordingInfo[]>([]);
  let error = $state("");
  const sshKeys = $derived(app.credentials.filter((c) => c.kind === "sshKey"));
  const shown = $derived(
    filter.trim()
      ? entries.filter((e) => `${e.action} ${e.target} ${e.detail} ${e.actor}`.toLowerCase().includes(filter.trim().toLowerCase()))
      : entries,
  );

  async function refresh() {
    error = "";
    try {
      [entries, check, recs] = await Promise.all([api.auditList(2000), api.auditVerify(), api.recordingsList()]);
    } catch (e) {
      error = errMsg(e);
    }
  }
  refresh();

  async function exportAudit() {
    const picked = await api.pickPath("save", t("Exporter le journal d'audit"), "shelldeck-audit.json", [{ name: "JSON", extensions: ["json"] }]);
    if (!picked) return;
    try {
      await api.auditExport(picked.token, signKey || null);
      await alertBox(t("Journal exporté"), signKey ? t("Export signé (SSHSIG, espace de noms « shelldeck-audit »).") : t("Export non signé."));
    } catch (e) {
      error = errMsg(e);
    }
  }

  // ── Lecteur asciicast ──
  let host = $state<HTMLDivElement>();
  let term: Terminal | null = null;
  let playing = $state<string | null>(null);
  let paused = $state(false);
  let speed = $state(1);
  let progress = $state(0);
  let events: [number, string][] = [];
  let idx = 0;
  let clock = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  function stop() {
    if (timer) clearTimeout(timer);
    timer = null;
    term?.dispose();
    term = null;
    playing = null;
  }
  onDestroy(stop);

  async function play(name: string) {
    stop();
    try {
      const text = await api.recordingRead(name);
      const lines = text.split("\n").filter((l) => l.trim());
      const head = JSON.parse(lines[0]);
      events = [];
      for (const l of lines.slice(1)) {
        try {
          const ev = JSON.parse(l);
          if (Array.isArray(ev) && ev[1] === "o") events.push([Number(ev[0]), String(ev[2])]);
        } catch {
          /* ligne tronquée (session interrompue) */
        }
      }
      playing = name;
      paused = false;
      idx = 0;
      clock = 0;
      progress = 0;
      await Promise.resolve();
      term = new Terminal({ cols: head.width ?? 120, rows: head.height ?? 30, disableStdin: true, fontSize: app.prefs.fontSize, convertEol: false });
      term.open(host!);
      step();
    } catch (e) {
      error = errMsg(e);
    }
  }

  function step() {
    if (!term || paused) return;
    while (idx < events.length && events[idx][0] <= clock) {
      term.write(events[idx][1]);
      idx++;
    }
    progress = events.length ? idx / events.length : 1;
    if (idx >= events.length) return;
    // Les silences de plus de 2 s sont raccourcis.
    const wait = Math.min(events[idx][0] - clock, 2);
    clock = events[idx][0];
    timer = setTimeout(step, (wait * 1000) / speed);
  }
  function togglePause() {
    paused = !paused;
    if (!paused) step();
  }

  async function remove(name: string) {
    if (!(await confirm(t("Supprimer l'enregistrement"), t("Supprimer définitivement « {name} » ?", { name }), true, t("Supprimer")))) return;
    if (playing === name) stop();
    try {
      await api.recordingDelete(name);
    } catch (e) {
      error = errMsg(e);
    }
    refresh();
  }
  const size = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} ${t("Mo")}` : `${Math.ceil(n / 1024)} ${t("Ko")}`);
</script>

<div class="page">
  <h1>{t("Audit")}</h1>
  <div class="tabs">
    <button class:on={tab === "audit"} onclick={() => (tab = "audit")}><Icon name="shield" size={14} /> {t("Journal d'audit")}</button>
    <button class:on={tab === "rec"} onclick={() => (tab = "rec")}><Icon name="play" size={14} /> {t("Sessions enregistrées")} ({recs.length})</button>
    <span class="grow"></span>
    <button class="ghost" onclick={refresh}><Icon name="refresh" size={14} /> {t("Actualiser")}</button>
  </div>
  {#if error}<p class="error">{error}</p>{/if}

  {#if tab === "audit"}
    <div class="card form">
      <p class="muted small">{t("Chaque entrée contient l'empreinte SHA-256 de la précédente : une ligne modifiée, supprimée ou insérée casse la chaîne. Sont journalisés : ouvertures de session, actions de masse, sauvegardes et restaurations, suppressions d'hôtes et d'entrées du coffre. Les secrets reconnus sont masqués.")}</p>
      <div class="row wrap">
        {#if check}
          {#if check.ok}<span class="ok"><Icon name="check" size={13} /> {t("Chaîne intacte ({n} entrée(s))", { n: check.entries })}</span>
          {:else}<span class="bad"><Icon name="warning" size={13} /> {t("Chaîne rompue à l'entrée n° {n} : le journal a été modifié", { n: check.brokenAt ?? "" })}</span>{/if}
        {/if}
        <span class="grow"></span>
        <input placeholder={t("Filtrer…")} bind:value={filter} />
        {#if sshKeys.length}
          <select bind:value={signKey} title={t("Signer l'export avec une clé SSH du coffre")}>
            <option value="">{t("export non signé")}</option>
            {#each sshKeys as k (k.id)}<option value={k.id}>{t("signé : {name}", { name: k.name })}</option>{/each}
          </select>
        {/if}
        <button onclick={exportAudit}><Icon name="download" size={13} /> {t("Exporter…")}</button>
      </div>
    </div>
    <table class="list">
      <thead><tr><th>{t("N°")}</th><th>{t("Date")}</th><th>{t("Compte")}</th><th>{t("Action")}</th><th>{t("Cible")}</th><th>{t("Détail")}</th></tr></thead>
      <tbody>
        {#each shown as e (e.seq)}
          <tr class:broken={check && !check.ok && check.brokenAt != null && e.seq >= check.brokenAt}>
            <td>{e.seq}</td>
            <td class="nowrap">{new Date(e.time).toLocaleString()}</td>
            <td>{e.actor}</td>
            <td>{e.action}</td>
            <td>{e.target}</td>
            <td class="detail" title={e.detail}>{e.detail}</td>
          </tr>
        {:else}
          <tr><td colspan="6" class="muted">{t("Aucune entrée.")}</td></tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <div class="card">
      <p class="muted small">
        {#if app.prefs.recordSessions}<span class="bad">{t("● L'enregistrement des sessions est activé.")}</span>
        {:else}{t("L'enregistrement des sessions est désactivé (Paramètres → Enregistrement des sessions).")}{/if}
        {t("Seule la sortie du terminal est enregistrée, jamais la frappe ; ce qui s'affiche à l'écran (y compris un secret affiché par une commande) l'est.")}
      </p>
    </div>
    <table class="list">
      <thead><tr><th>{t("Enregistrement")}</th><th>{t("Taille")}</th><th></th></tr></thead>
      <tbody>
        {#each recs as r (r.name)}
          <tr class:sel={playing === r.name}>
            <td class="mono">{r.name}</td>
            <td>{size(r.size)}</td>
            <td class="nowrap">
              <button class="ghost small" onclick={() => play(r.name)}><Icon name="play" size={12} /> {t("Relire")}</button>
              <button class="ghost icon danger" title={t("Supprimer")} onclick={() => remove(r.name)}><Icon name="trash" size={12} /></button>
            </td>
          </tr>
        {:else}
          <tr><td colspan="3" class="muted">{t("Aucun enregistrement.")}</td></tr>
        {/each}
      </tbody>
    </table>
    {#if playing}
      <div class="card player">
        <div class="row">
          <strong class="mono small">{playing}</strong>
          <span class="grow"></span>
          <progress value={progress} max="1"></progress>
          <select bind:value={speed}>
            <option value={0.5}>×0,5</option><option value={1}>×1</option><option value={2}>×2</option><option value={4}>×4</option><option value={16}>×16</option>
          </select>
          <button class="small-btn" onclick={togglePause}>{paused ? t("Reprendre") : t("Pause")}</button>
          <button class="small-btn" onclick={() => playing && play(playing)}>{t("Rejouer")}</button>
          <button class="ghost icon" title={t("Fermer")} onclick={stop}><Icon name="close" size={12} /></button>
        </div>
        <div class="screen" bind:this={host}></div>
      </div>
    {/if}
  {/if}
</div>

<style>
  .page {
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .tabs {
    display: flex;
    gap: 4px;
  }
  .tabs button {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .tabs button.on {
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
  }
  .ok {
    color: var(--ok, #3fb950);
    display: inline-flex;
    gap: 4px;
    align-items: center;
  }
  .bad {
    color: var(--danger, #f85149);
    display: inline-flex;
    gap: 4px;
    align-items: center;
  }
  table.list {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }
  table.list th,
  table.list td {
    text-align: left;
    padding: 4px 6px;
    border-bottom: 1px solid var(--border);
  }
  .detail {
    max-width: 480px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nowrap {
    white-space: nowrap;
  }
  tr.broken td {
    color: var(--danger, #f85149);
  }
  tr.sel td {
    background: var(--hover, rgba(127, 127, 127, 0.12));
  }
  .player {
    margin-top: 10px;
  }
  .screen {
    margin-top: 6px;
    overflow: auto;
    background: #000;
    padding: 4px;
  }
</style>
