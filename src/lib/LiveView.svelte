<script lang="ts">
  // Supervision en direct d'un hôte + gestionnaire de tâches (processus, services, lancement d'applications).
  import { onDestroy, onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import SessionLaunchPanel from "./SessionLaunchPanel.svelte";
  import { api, Channel, errMsg, isCoreError, type LiveAction, type LiveEvent } from "./api";
  import { app, hostById } from "./state.svelte";
  import { alertBox, ask, confirm, withConnectPrompts } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let { hostId, visible }: { hostId: string; visible: boolean } = $props();
  const host = $derived(hostById(hostId));

  interface Proc { pid: number; name: string; cpu: number; mem: number; user: string; session: number; app: boolean }
  interface Sample {
    t: string; cpu: number; memTotal: number; memFree: number; rx: number; tx: number; diskBusy: number | null;
    disks: { name: string; label: string; size: number; free: number }[]; boot: string; procs: Proc[];
    info: { host: string; model: string; cores: number; os: string };
    slow?: Slow;
  }
  interface Slow {
    services: { name: string; display: string }[]; diskHealth: { name: string; health: string; media: string; size: number }[];
    temp: number | null; rebootPending: boolean; lastUpdate: { date: string; title: string; ok: boolean } | null; user: string; lastUser: string;
  }

  let liveId = $state<string | null>(null);
  let phase = $state<"connecting" | "live" | "reconnecting" | "ended">("connecting");
  let message = $state("");
  let windows = $state(true);
  let interval = $state(5);
  let s = $state<Sample | null>(null);
  let slow = $state<Slow | null>(null);
  const HIST = 60;
  let cpuH = $state<number[]>([]);
  let memH = $state<number[]>([]);
  let netH = $state<number[]>([]);
  /** Messages inattendus du poste (erreurs du script de mesure). */
  let logs = $state<string[]>([]);

  async function start() {
    await stop();
    phase = "connecting";
    message = "";
    logs = [];
    const h = host;
    if (!h) return;
    if (!(await ensureVault())) {
      phase = "ended";
      message = t("coffre verrouillé");
      return;
    }
    // « reconnecting » : liaison perdue (VPN…), la supervision se reconnecte seule.
    type LiveEv = LiveEvent | { type: "reconnecting"; message: string; attempt: number; max: number; delaySecs: number };
    const ch = new Channel<LiveEv>();
    ch.onmessage = (ev) => {
      if (ev.type === "connected") {
        windows = ev.windows;
        if (phase === "reconnecting") message = "";
        phase = "live";
      } else if (ev.type === "reconnecting") {
        phase = "reconnecting";
        message = t("Liaison perdue, nouvelle tentative {a}/{m} dans {s} s", { a: ev.attempt, m: ev.max, s: ev.delaySecs });
      } else if (ev.type === "sample") {
        const d = ev.data as Sample;
        s = d;
        if (d.slow) slow = d.slow;
        cpuH = [...cpuH, d.cpu].slice(-HIST);
        memH = [...memH, d.memTotal ? ((d.memTotal - d.memFree) / d.memTotal) * 100 : 0].slice(-HIST);
        netH = [...netH, d.rx + d.tx].slice(-HIST);
      } else if (ev.type === "log") {
        logs = [...logs, ev.text].slice(-30);
      } else if (ev.type === "ended") {
        phase = "ended";
        message = ev.message;
        liveId = null;
      }
    };
    try {
      liveId = await withConnectPrompts(h, (x) => api.liveStart(hostId, interval, x, ch as unknown as Channel<LiveEvent>));
    } catch (e) {
      phase = "ended";
      message = isCoreError(e) && e.kind === "unknownHostKey" ? t("clé d'hôte inconnue : connectez-vous une première fois en terminal pour la vérifier") : errMsg(e);
    }
  }
  async function ensureVault(): Promise<boolean> {
    const h = host;
    if (!h || !(h.keyId || h.passwordId) || app.vault.unlocked) return true;
    return await ask<boolean>({ kind: "unlock" });
  }
  async function stop() {
    if (liveId) {
      const id = liveId;
      liveId = null;
      await api.liveStop(id).catch(() => {});
    }
  }
  onMount(start);
  onDestroy(stop);

  // ── Mise en forme ──
  const fmtB = (n: number) => (n >= 1e12 ? `${(n / 1e12).toFixed(1)} ${t("To")}` : n >= 1e9 ? `${(n / 1e9).toFixed(1)} ${t("Go")}` : n >= 1e6 ? `${(n / 1e6).toFixed(0)} ${t("Mo")}` : `${(n / 1e3).toFixed(0)} ${t("Ko")}`);
  const fmtRate = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} ${t("Mo/s")}` : `${(n / 1e3).toFixed(0)} ${t("Ko/s")}`);
  function since(iso: string) {
    const sec = (Date.now() - new Date(iso).getTime()) / 1000;
    if (!isFinite(sec) || sec < 0) return "";
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    return d ? t("{d} j {h} h", { d, h }) : h ? t("{h} h {m} min", { h, m }) : t("{m} min", { m });
  }
  function spark(l: number[], max = 100): string {
    const m = Math.max(max, ...l, 1);
    return l.map((v, i) => `${(i / Math.max(1, HIST - 1)) * 100},${30 - (v / m) * 28}`).join(" ");
  }
  const memPct = $derived(s && s.memTotal ? Math.round(((s.memTotal - s.memFree) / s.memTotal) * 100) : 0);

  // ── Processus ──
  let pfilter = $state("");
  let onlyApps = $state(false);
  let sortBy = $state<"cpu" | "mem" | "name">("cpu");
  const procs = $derived(
    (s?.procs ?? [])
      .filter((p) => !onlyApps || p.app)
      .filter((p) => !pfilter || (p.name + " " + p.pid + " " + p.user).toLowerCase().includes(pfilter.toLowerCase()))
      .sort((a, b) => (sortBy === "name" ? a.name.localeCompare(b.name) : sortBy === "mem" ? b.mem - a.mem : b.cpu - a.cpu || b.mem - a.mem))
      .slice(0, 200),
  );

  async function act(action: LiveAction, question: string) {
    if (!liveId) return;
    if (!(await confirm(t("Gestionnaire de tâches"), question, action.kind !== "startService", t("Confirmer")))) return;
    try {
      const msg = await api.liveAction(liveId, action);
      if (msg) message = msg;
    } catch (e) {
      await alertBox(t("Action impossible"), errMsg(e));
    }
  }
  let launching = $state(false);
</script>

<div class="liveview" class:hidden={!visible}>
  <div class="head">
    <span class="dot {phase}"></span>
    <h2>{host?.name ?? "?"}</h2>
    {#if s}<span class="muted small">{s.info.os} · {s.info.model} · {t("{n} cœurs", { n: s.info.cores })}</span>{/if}
    <span class="grow"></span>
    {#if message}<span class="small msg" title={message}>{message}</span>{/if}
    <select bind:value={interval} onchange={start} title={t("Fréquence de mesure")}>
      {#each [2, 5, 10, 30] as v}<option value={v}>{t("toutes les {v} s", { v })}</option>{/each}
    </select>
    {#if phase === "ended"}
      <button onclick={start}><Icon name="refresh" size={13} /> {t("Reconnecter")}</button>
    {:else}
      <button class="ghost" onclick={stop} title={t("Arrêter la supervision")}><Icon name="stop" size={13} /></button>
    {/if}
    <button class="primary" disabled={phase !== "live"} onclick={() => (launching = !launching)}
      title={windows ? t("Lancer un programme dans la session de l'utilisateur connecté") : t("Lancer un programme dans la session graphique de l'utilisateur connecté")}><Icon name="play" size={13} /> {t("Lancer une application")}</button>
  </div>

  {#if logs.length}
    <details class="logs" open={!s}>
      <summary class="small">{t("Messages du poste ({n})", { n: logs.length })}</summary>
      <pre class="mono small">{logs.join("\n")}</pre>
    </details>
  {/if}

  {#if launching && host}
    <div class="launch"><SessionLaunchPanel selected={[host]} trustUnknown={false} {ensureVault} live={liveId ? { id: liveId, windows } : null} /></div>
  {/if}

  {#if !s}
    <p class="muted center">{phase === "connecting" ? t("Connexion…") : phase === "live" ? t("Première mesure en cours…") : phase === "reconnecting" ? t("Reconnexion…") : message || t("Supervision arrêtée.")}</p>
    {#if phase === "ended" && message}<p class="center err">{message}</p>{/if}
  {:else}
    <div class="tiles">
      <div class="tile card">
        <span class="lbl">{t("Processeur")}</span><strong>{s.cpu} %</strong>
        <svg viewBox="0 0 100 30" preserveAspectRatio="none"><polyline points={spark(cpuH)} /></svg>
      </div>
      <div class="tile card">
        <span class="lbl">{t("Mémoire")}</span><strong>{memPct} %</strong>
        <span class="small muted">{fmtB(s.memTotal - s.memFree)} / {fmtB(s.memTotal)}</span>
        <svg viewBox="0 0 100 30" preserveAspectRatio="none"><polyline points={spark(memH)} /></svg>
      </div>
      <div class="tile card">
        <span class="lbl">{t("Réseau")}</span><strong>↓ {fmtRate(s.rx)} · ↑ {fmtRate(s.tx)}</strong>
        <svg viewBox="0 0 100 30" preserveAspectRatio="none"><polyline points={spark(netH, 1)} /></svg>
      </div>
      <div class="tile card">
        <span class="lbl">{t("Démarré depuis")}</span><strong>{since(s.boot)}</strong>
        <span class="small muted">{new Date(s.boot).toLocaleString(app.prefs.lang === "en" ? "en-GB" : "fr-FR")}</span>
        {#if slow?.temp != null}<span class="small">{t("Température :")} <strong>{slow.temp} °C</strong></span>{/if}
        {#if s.diskBusy != null}<span class="small muted">{t("Activité disque : {n} %", { n: s.diskBusy })}</span>{/if}
      </div>
      <div class="tile card">
        <span class="lbl">{t("Utilisateur")}</span><strong class="ellipsis" title={slow?.user}>{slow?.user || t("personne")}</strong>
        {#if slow?.lastUser}<span class="small muted ellipsis" title={t("Dernier utilisateur connecté")}>{t("dernier : {u}", { u: slow.lastUser })}</span>{/if}
      </div>
      {#if windows}
        <div class="tile card" class:warnt={slow?.rebootPending}>
          <span class="lbl">{t("Mises à jour")}</span>
          <strong class="mid">{slow?.rebootPending ? t("Redémarrage en attente") : t("Aucun redémarrage en attente")}</strong>
          {#if slow?.lastUpdate}<span class="small muted ellipsis" title={slow.lastUpdate.title}>{t("dernière : {d}", { d: new Date(slow.lastUpdate.date).toLocaleDateString(app.prefs.lang === "en" ? "en-GB" : "fr-FR") })} {slow.lastUpdate.ok ? "" : t("(échec)")}</span>{/if}
        </div>
      {/if}
    </div>

    <div class="cols">
      <section class="card">
        <h3>{t("Disques")}</h3>
        {#each s.disks as d (d.name)}
          {@const used = d.size ? Math.round(((d.size - d.free) / d.size) * 100) : 0}
          <div class="disk">
            <span class="dname" title={d.label}>{d.name}</span>
            <div class="bar"><div class="fill" class:hot={used >= 90} style="width:{used}%"></div></div>
            <span class="small muted nowrap">{t("{free} libres / {size}", { free: fmtB(d.free), size: fmtB(d.size) })}</span>
          </div>
        {/each}
        {#if slow?.diskHealth?.length}
          <div class="health">
            {#each slow.diskHealth as h (h.name)}<span class="chip" class:bad={h.health && h.health !== "Healthy"} title="{h.media} · {fmtB(h.size)}">{h.name} : {h.health === "Healthy" ? t("sain") : h.health}</span>{/each}
          </div>
        {/if}

        <h3 class="mt">{windows ? t("Services automatiques arrêtés") : t("Services en échec")}</h3>
        {#each slow?.services ?? [] as sv (sv.name)}
          <div class="svc">
            <span class="grow ellipsis" title={sv.name}>{sv.display}</span>
            <button class="ghost small" onclick={() => act({ kind: "startService", name: sv.name }, t("Démarrer le service « {name} » ?", { name: sv.display }))}><Icon name="play" size={12} /> {t("Démarrer")}</button>
          </div>
        {:else}
          <p class="muted small">{t("Aucun.")}</p>
        {/each}
      </section>

      <section class="card procs">
        <div class="row">
          <h3 class="grow">{t("Processus ({n})", { n: s.procs.length })}</h3>
          {#if windows}<label class="row small" title={t("Processus des sessions utilisateur, sans les processus système courants")}><input type="checkbox" bind:checked={onlyApps} /> {t("Applications")}</label>{/if}
          <input class="pf" placeholder={t("Filtrer…")} bind:value={pfilter} />
        </div>
        <div class="ptable">
          <table class="list">
            <thead><tr>
              <th><button class="ghost th" onclick={() => (sortBy = "name")}>{t("Nom")}</button></th>
              <th class="num">PID</th>
              <th>{t("Utilisateur")}</th>
              <th class="num"><button class="ghost th" onclick={() => (sortBy = "cpu")}>CPU</button></th>
              <th class="num"><button class="ghost th" onclick={() => (sortBy = "mem")}>{t("Mémoire")}</button></th>
              <th></th>
            </tr></thead>
            <tbody>
              {#each procs as p (p.pid)}
                <tr class:app={p.app}>
                  <td class="ellipsis">{p.name}</td>
                  <td class="num muted">{p.pid}</td>
                  <td class="ellipsis small muted">{p.user}</td>
                  <td class="num">{p.cpu ? p.cpu.toFixed(1) : "0"} %</td>
                  <td class="num">{fmtB(p.mem)}</td>
                  <td><button class="ghost icon danger" title={t("Arrêter ce processus")} onclick={() => act({ kind: "kill", pid: p.pid }, t("Arrêter « {name} » (PID {pid}) sur {host} ? Les données non enregistrées seront perdues.", { name: p.name, pid: p.pid, host: host?.name ?? "" }))}><Icon name="close" size={12} /></button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  {/if}
</div>

<style>
  .liveview {
    position: absolute;
    inset: 0;
    overflow: auto;
    padding: 16px 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .hidden {
    visibility: hidden;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .head h2 {
    margin: 0;
  }
  .logs {
    margin: 0 0 10px;
  }
  .logs pre {
    max-height: 160px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    margin: 6px 0 0;
    color: var(--text-2);
  }
  .err {
    color: var(--danger, #e5484d);
    max-width: 760px;
    margin: 8px auto;
    word-break: break-word;
  }
  .msg {
    max-width: 320px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text-2);
  }
  .dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--warn);
  }
  .dot.live {
    background: var(--ok);
  }
  .dot.reconnecting {
    animation: blink 1s steps(2) infinite;
  }
  @keyframes blink {
    50% {
      opacity: 0.3;
    }
  }
  .dot.ended {
    background: var(--text-3);
  }
  .center {
    text-align: center;
    margin-top: 40px;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
    gap: 10px;
  }
  .tile {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .tile.warnt {
    border-left: 4px solid var(--warn);
  }
  .lbl {
    font-size: 11px;
    text-transform: uppercase;
    color: var(--text-3);
  }
  .tile strong {
    font-size: 18px;
  }
  .tile strong.mid {
    font-size: 14px;
  }
  .tile svg {
    width: 100%;
    height: 30px;
    margin-top: 4px;
  }
  polyline {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1.5;
    vector-effect: non-scaling-stroke;
  }
  .cols {
    display: grid;
    grid-template-columns: minmax(280px, 1fr) 2fr;
    gap: 12px;
    align-items: start;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }
  .mt {
    margin-top: 8px;
  }
  .disk {
    display: grid;
    grid-template-columns: minmax(40px, auto) 1fr auto;
    gap: 8px;
    align-items: center;
  }
  .dname {
    font-weight: 600;
    max-width: 140px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .bar {
    height: 8px;
    background: var(--bg-3);
    border-radius: 4px;
    overflow: hidden;
  }
  .fill {
    height: 100%;
    background: var(--accent);
  }
  .fill.hot {
    background: var(--danger);
  }
  .health {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .chip {
    font-size: 11px;
    padding: 1px 8px;
    border-radius: 10px;
    background: rgba(63, 185, 80, 0.12);
    color: var(--ok);
  }
  .chip.bad {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .svc {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .procs .pf {
    width: 180px;
  }
  .ptable {
    max-height: 60vh;
    overflow: auto;
  }
  table {
    width: 100%;
    table-layout: fixed;
  }
  th:nth-child(1) {
    width: 34%;
  }
  th:nth-child(2) {
    width: 70px;
  }
  th:nth-child(4),
  th:nth-child(5) {
    width: 90px;
  }
  th:nth-child(6) {
    width: 36px;
  }
  .num {
    text-align: right;
  }
  tr.app td:first-child {
    font-weight: 600;
  }
  .th {
    padding: 0;
    font-weight: 600;
  }
  .ellipsis {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }
  .nowrap {
    white-space: nowrap;
  }
  .launch {
    max-width: 900px;
  }
</style>
