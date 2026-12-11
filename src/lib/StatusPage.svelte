<script lang="ts">
  // Page « Statut » (F2) : ce qui répond, depuis quand, disponibilités, alertes.
  import Icon from "./Icon.svelte";
  import { api, errMsg, type CheckKind, type MonitorCheck } from "./api";
  import { app } from "./state.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { mon, refreshMonitor } from "./monitor.svelte";
  import { t } from "./i18n.svelte";

  let filter = $state("");
  let editing = $state<MonitorCheck | null>(null);
  let tryMsg = $state("");
  let wall: HTMLDivElement | undefined = $state();
  let isFull = $state(false);

  // Plein écran à bascule : un second clic (ou Échap) revient à l'affichage normal.
  async function toggleFull() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await wall?.requestFullscreen();
    } catch {
      /* plein écran refusé par la WebView */
    }
  }

  const kinds: [CheckKind["type"], string][] = [
    ["icmp", "Ping (ICMP)"], ["tcp", "Port TCP"], ["http", "HTTP / HTTPS"], ["tlsExpiry", "Expiration de certificat TLS"],
    ["dns", "Résolution DNS"], ["sshBanner", "Bannière SSH"],
  ];
  const defaultKind = (ty: CheckKind["type"]): CheckKind =>
    ty === "tcp" ? { type: "tcp", port: 443 }
    : ty === "http" ? { type: "http", url: "", expectStatus: 200, expectText: "", allowInvalidCert: false }
    : ty === "tlsExpiry" ? { type: "tlsExpiry", port: 443, warnDays: 21 }
    : ty === "dns" ? { type: "dns", expect: "" }
    : ty === "sshBanner" ? { type: "sshBanner", port: 22 }
    : { type: "icmp" };

  function newCheck(): MonitorCheck {
    return {
      id: crypto.randomUUID(), name: "", target: "", hostId: null, kind: { type: "icmp" }, intervalSecs: 60, timeoutMs: 3000,
      failThreshold: 3, recoverThreshold: 2, group: "", tags: [], maintenance: [], enabled: true,
    };
  }

  const order = { down: 0, warn: 1, unknown: 2, up: 3 } as const;
  const list = $derived(
    mon.checks
      .filter((c) => (c.name + " " + c.target + " " + c.group + " " + c.tags.join(" ")).toLowerCase().includes(filter.toLowerCase()))
      .sort((a, b) => order[mon.states[a.id]?.status ?? "unknown"] - order[mon.states[b.id]?.status ?? "unknown"] || a.group.localeCompare(b.group) || a.name.localeCompare(b.name)),
  );
  const counts = $derived({
    down: mon.checks.filter((c) => c.enabled && mon.states[c.id]?.status === "down").length,
    warn: mon.checks.filter((c) => mon.states[c.id]?.status === "warn").length,
    up: mon.checks.filter((c) => mon.states[c.id]?.status === "up").length,
  });

  function kindLabel(k: CheckKind): string {
    switch (k.type) {
      case "icmp": return "ICMP";
      case "tcp": return `TCP ${k.port}`;
      case "http": return k.url.startsWith("https") ? "HTTPS" : "HTTP";
      case "tlsExpiry": return t("Certificat ({n} j)", { n: k.warnDays });
      case "dns": return "DNS";
      case "sshBanner": return `SSH ${k.port}`;
    }
  }
  function duration(since: string | null): string {
    if (!since) return "";
    const s = Math.floor((Date.now() - new Date(since).getTime()) / 1000);
    if (s < 90) return t("{n} s", { n: s });
    if (s < 5400) return t("{n} min", { n: Math.round(s / 60) });
    if (s < 172800) return t("{n} h", { n: Math.round(s / 3600) });
    return t("{n} j", { n: Math.round(s / 86400) });
  }
  const pct = (v: number | null) => (v == null ? "—" : `${v.toFixed(v >= 99.95 ? 0 : 2)} %`);
  function spark(l: (number | null)[]): string {
    const vals = l.map((v) => v ?? 0);
    const max = Math.max(5, ...vals);
    return vals.map((v, i) => `${(i / Math.max(1, vals.length - 1)) * 100},${20 - (v / max) * 18}`).join(" ");
  }

  async function save() {
    if (!editing) return;
    try {
      const host = app.inventory.hosts.find((h) => h.id === editing!.hostId);
      if (host && !editing.target) editing.target = host.address;
      await api.monitorSave($state.snapshot(editing) as MonitorCheck);
      editing = null;
      await refreshMonitor();
    } catch (e) {
      await alertBox(t("Contrôle invalide"), errMsg(e));
    }
  }
  async function tryIt() {
    if (!editing) return;
    tryMsg = "…";
    try {
      tryMsg = "✔ " + (await api.monitorTry($state.snapshot(editing) as MonitorCheck));
    } catch (e) {
      tryMsg = "✖ " + errMsg(e);
    }
  }
  async function remove(c: MonitorCheck) {
    if (!(await confirm(t("Supprimer le contrôle"), t("Supprimer « {name} » et son historique ?", { name: c.name }), true, t("Supprimer")))) return;
    await api.monitorDelete(c.id);
    await refreshMonitor();
  }
  async function exportAs(ext: "csv" | "html") {
    const p = await api.pickPath("save", t("Exporter l'état des services"), `statut.${ext}`, [{ name: ext.toUpperCase(), extensions: [ext] }]);
    if (!p) return;
    try {
      await api.monitorExport(p.token);
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }
  function addFromHosts() {
    const c = newCheck();
    editing = c;
  }
  function setKind(ty: CheckKind["type"]) {
    if (editing) editing.kind = defaultKind(ty);
  }
</script>

<svelte:document onfullscreenchange={() => (isFull = !!wall && document.fullscreenElement === wall)} />

<div class="page" bind:this={wall}>
  <div class="head">
    <div class="grow">
      <h1 title={t("Surveillance continue tant que ShellDeck est ouvert. Notification Windows quand un service tombe ou revient.")}>{t("Statut")}</h1>
    </div>
    <button onclick={toggleFull} title={isFull ? t("Quitter le plein écran (Échap)") : t("Affichage mur d'écrans")}><Icon name="fullscreen" size={14} /> {isFull ? t("Quitter le plein écran") : t("Plein écran")}</button>
    <button onclick={() => exportAs("csv")}><Icon name="download" size={14} /> CSV</button>
    <button onclick={() => exportAs("html")}><Icon name="download" size={14} /> {t("Page HTML")}</button>
    <button class="primary" onclick={addFromHosts}><Icon name="plus" size={14} /> {t("Nouveau contrôle")}</button>
  </div>

  <div class="banner" class:bad={counts.down} class:warn={!counts.down && counts.warn}>
    {#if !mon.checks.length}
      {t("Aucun contrôle : ajoutez-en un (ping d'un serveur, page web, certificat, DNS…).")}
    {:else if counts.down}
      <Icon name="warning" size={16} /> {t("{n} service(s) en panne", { n: counts.down })}
    {:else if counts.warn}
      {t("{n} avertissement(s)", { n: counts.warn })}
    {:else}
      <Icon name="check" size={16} /> {t("Tous les services répondent ({n})", { n: counts.up })}
    {/if}
  </div>

  <input placeholder={t("Filtrer (nom, cible, groupe, étiquette)…")} bind:value={filter} />

  <div class="grid">
    {#each list as c (c.id)}
      {@const s = mon.states[c.id]}
      {@const st = c.enabled ? (s?.status ?? "unknown") : "unknown"}
      <div class="tile card {st}" class:off={!c.enabled}>
        <div class="row">
          <span class="dot {st}"></span>
          <strong class="grow ellipsis" title={c.name}>{c.name}</strong>
          {#if s?.inMaintenance}<span class="badge">{t("maintenance")}</span>{/if}
          {#if st === "down" && s?.acknowledged}<span class="badge">{t("acquitté")}</span>{/if}
        </div>
        <div class="muted small ellipsis">{kindLabel(c.kind)} · {c.kind.type === "http" && c.kind.url ? c.kind.url : c.target}{c.group ? ` · ${c.group}` : ""}</div>
        <div class="small ellipsis" title={s?.message}>{s?.message ?? t("en attente…")}</div>
        {#if s?.latencies?.length}
          <svg viewBox="0 0 100 20" preserveAspectRatio="none" class="spark"><polyline points={spark(s.latencies)} /></svg>
        {/if}
        <div class="row small muted">
          <span>{t("{state} depuis {d}", { state: st === "down" ? t("en panne") : st === "up" ? "OK" : st, d: duration(s?.since ?? null) })}</span>
          <span class="grow"></span>
          <span title={t("Disponibilité 24 h / 7 j / 30 j")}>{pct(s?.uptime24h ?? null)} · {pct(s?.uptime7d ?? null)} · {pct(s?.uptime30d ?? null)}</span>
        </div>
        <div class="row actions">
          {#if st === "down" && !s?.acknowledged}<button class="ghost small" onclick={() => api.monitorAck(c.id)}>{t("Acquitter")}</button>{/if}
          <span class="grow"></span>
          <button class="ghost icon" title={t("Vérifier maintenant")} onclick={() => api.monitorRun(c.id)}><Icon name="refresh" size={13} /></button>
          <button class="ghost icon" title={t("Modifier")} onclick={() => { editing = structuredClone($state.snapshot(c)) as MonitorCheck; tryMsg = ""; }}><Icon name="edit" size={13} /></button>
          <button class="ghost icon danger" title={t("Supprimer")} onclick={() => remove(c)}><Icon name="trash" size={13} /></button>
        </div>
      </div>
    {/each}
  </div>

<!-- Fenêtre placée dans la page : elle reste visible en plein écran. -->
{#if editing}
  <div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (editing = null)}>
    <div class="dialog card" role="dialog" aria-modal="true">
      <h2>{mon.checks.some((c) => c.id === editing!.id) ? t("Modifier le contrôle") : t("Nouveau contrôle")}</h2>
      <div class="form">
        <label class="field">{t("Nom")}<input bind:value={editing.name} placeholder={t("Serveur de fichiers")} /></label>
        <label class="field">{t("Hôte de l'inventaire (facultatif)")}
          <select bind:value={editing.hostId} onchange={() => { const h = app.inventory.hosts.find((x) => x.id === editing!.hostId); if (h) { editing!.target = h.address; if (!editing!.name) editing!.name = h.name; } }}>
            <option value={null}>{t("— adresse saisie à la main —")}</option>
            {#each app.inventory.hosts as h (h.id)}<option value={h.id}>{h.name} ({h.address})</option>{/each}
          </select></label>
        <label class="field">{t("Type")}
          <select value={editing.kind.type} onchange={(e) => setKind((e.target as HTMLSelectElement).value as CheckKind["type"])}>
            {#each kinds as [k, l]}<option value={k}>{t(l)}</option>{/each}
          </select></label>
        {#if editing.kind.type === "http"}
          <label class="field wide">URL<input class="mono" bind:value={editing.kind.url} placeholder="https://intranet.lan/sante" /></label>
          <label class="field">{t("Code attendu")}<input type="number" bind:value={editing.kind.expectStatus} /></label>
          <label class="field">{t("Texte attendu (facultatif)")}<input bind:value={editing.kind.expectText} /></label>
          <label class="row small"><input type="checkbox" bind:checked={editing.kind.allowInvalidCert} /> {t("Accepter un certificat non valide (auto-signé)")}</label>
        {:else}
          <label class="field">{t("Adresse ou nom")}<input class="mono" bind:value={editing.target} placeholder="192.168.1.10" /></label>
          {#if editing.kind.type === "tcp" || editing.kind.type === "sshBanner" || editing.kind.type === "tlsExpiry"}
            <label class="field">Port<input type="number" min="1" max="65535" bind:value={editing.kind.port} /></label>
          {/if}
          {#if editing.kind.type === "tlsExpiry"}
            <label class="field">{t("Alerter à N jours de l'expiration")}<input type="number" min="1" bind:value={editing.kind.warnDays} /></label>
          {/if}
          {#if editing.kind.type === "dns"}
            <label class="field">{t("Adresse attendue (facultatif)")}<input class="mono" bind:value={editing.kind.expect} /></label>
          {/if}
        {/if}
        <label class="field">{t("Intervalle (s)")}<input type="number" min="10" bind:value={editing.intervalSecs} /></label>
        <label class="field">{t("Délai maximal (ms)")}<input type="number" min="200" bind:value={editing.timeoutMs} /></label>
        <label class="field">{t("Échecs avant « en panne »")}<input type="number" min="1" bind:value={editing.failThreshold} /></label>
        <label class="field">{t("Succès avant retour")}<input type="number" min="1" bind:value={editing.recoverThreshold} /></label>
        <label class="field">{t("Groupe")}<input bind:value={editing.group} placeholder={t("Siège")} /></label>
        <label class="field">{t("Maintenance (HH:MM-HH:MM, sans alerte)")}
          <input class="mono" placeholder="22:00-02:00"
            value={editing.maintenance.map((m) => `${m.start}-${m.end}`).join(", ")}
            oninput={(e) => (editing!.maintenance = (e.target as HTMLInputElement).value.split(",").map((x) => x.trim()).filter((x) => /^\d\d:\d\d-\d\d:\d\d$/.test(x)).map((x) => ({ days: [], start: x.slice(0, 5), end: x.slice(6) })))} /></label>
        <label class="row small"><input type="checkbox" bind:checked={editing.enabled} /> {t("Contrôle actif")}</label>
      </div>
      {#if tryMsg}<p class="small mono">{tryMsg}</p>{/if}
      <div class="row">
        <button onclick={tryIt}>{t("Tester")}</button>
        <span class="grow"></span>
        <button class="ghost" onclick={() => (editing = null)}>{t("Annuler")}</button>
        <button class="primary" onclick={save}>{t("Enregistrer")}</button>
      </div>
    </div>
  </div>
{/if}
</div>

<style>
  .page {
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    background: var(--bg);
    overflow: auto;
  }
  .head {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .banner {
    padding: 10px 14px;
    border-radius: 8px;
    background: rgba(63, 185, 80, 0.12);
    color: var(--ok);
    font-weight: 600;
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .banner.bad {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .banner.warn {
    background: rgba(227, 160, 8, 0.12);
    color: var(--warn);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 10px;
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: 4px;
    border-left: 4px solid var(--text-3);
  }
  .tile.up {
    border-left-color: var(--ok);
  }
  .tile.down {
    border-left-color: var(--danger);
    background: var(--danger-soft);
  }
  .tile.warn {
    border-left-color: var(--warn);
  }
  .tile.off {
    opacity: 0.5;
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--text-3);
    flex: none;
  }
  .dot.up {
    background: var(--ok);
  }
  .dot.down {
    background: var(--danger);
  }
  .dot.warn {
    background: var(--warn);
  }
  .badge {
    font-size: 10px;
    padding: 0 6px;
    border-radius: 8px;
    background: var(--bg-3);
  }
  .spark {
    width: 100%;
    height: 22px;
  }
  .spark polyline {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1;
    vector-effect: non-scaling-stroke;
  }
  .actions {
    margin-top: 2px;
  }
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
    z-index: 60;
  }
  .dialog {
    width: min(760px, 94vw);
    max-height: 90vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .form {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 10px;
  }
  .form .wide {
    grid-column: 1 / -1;
  }
</style>
