<script lang="ts">
  // Panneau non-terminal de mosaïque (F3) : ping continu, carte de statut, suivi de fichier.
  import { onDestroy, onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, Channel, errMsg } from "./api";
  import { panelInfo } from "./state.svelte";
  import { mon } from "./monitor.svelte";
  import { t } from "./i18n.svelte";

  let { id, onclose }: { id: string; onclose: () => void } = $props();
  const info = $derived(panelInfo(id));

  type Ev = { type: "ping"; ok: boolean; ms: number | null; method: string } | { type: "line"; text: string } | { type: "ended"; message: string };
  let jobId: string | null = null;
  let pings = $state<{ ok: boolean; ms: number | null }[]>([]);
  let lastMethod = $state("");
  let lines = $state<string[]>([]);
  let ended = $state("");
  let filter = $state("");
  let box: HTMLDivElement | undefined = $state();

  const sent = $derived(pings.length);
  const lost = $derived(pings.filter((p) => !p.ok).length);
  const okMs = $derived(pings.filter((p) => p.ok && p.ms != null).map((p) => p.ms!) as number[]);
  const avg = $derived(okMs.length ? okMs.reduce((a, b) => a + b, 0) / okMs.length : null);

  function points(): string {
    const last = pings.slice(-60);
    const max = Math.max(5, ...last.map((p) => p.ms ?? 0));
    return last.map((p, i) => `${(i / 59) * 100},${p.ok ? 40 - ((p.ms ?? 0) / max) * 36 : 40}`).join(" ");
  }
  function cls(line: string): string {
    if (/\b(error|erreur|fatal|critical|crit|fail(ed)?|échec)\b/i.test(line)) return "err";
    if (/\b(warn(ing)?|avertissement|attention)\b/i.test(line)) return "warn";
    return "";
  }

  onMount(async () => {
    const ch = new Channel<Ev>();
    ch.onmessage = (e) => {
      if (e.type === "ping") {
        pings.push({ ok: e.ok, ms: e.ms });
        if (pings.length > 600) pings.splice(0, pings.length - 600);
        lastMethod = e.method;
      } else if (e.type === "line") {
        lines.push(e.text);
        if (lines.length > 2000) lines.splice(0, lines.length - 2000);
        requestAnimationFrame(() => box && (box.scrollTop = box.scrollHeight));
      } else ended = e.message;
    };
    try {
      if (info.kind === "ping") jobId = await api.panelPing(info.target, 1000, ch);
      else if (info.kind === "tail") jobId = await api.panelTail(info.hostId, info.path, ch);
    } catch (e) {
      ended = errMsg(e);
    }
  });
  onDestroy(() => {
    if (jobId) api.jobCancel(jobId).catch(() => {});
  });
</script>

<div class="panel">
  <div class="bar">
    <Icon name={info.kind === "tail" ? "files" : "radar"} size={13} />
    <span class="title ellipsis">{info.title}</span>
    <span class="grow"></span>
    {#if info.kind === "tail"}<input class="flt" placeholder={t("filtrer…")} bind:value={filter} />{/if}
    <button class="ghost icon" title={t("Fermer ce panneau")} onclick={onclose}><Icon name="close" size={13} /></button>
  </div>
  <div class="body">
    {#if info.kind === "ping"}
      <div class="stats">
        <span class="big" class:bad={pings.length && !pings[pings.length - 1].ok}>
          {pings.length ? (pings[pings.length - 1].ok ? `${Math.round(pings[pings.length - 1].ms ?? 0)} ms` : t("perdu")) : "…"}</span>
        <span class="small muted">{lastMethod}</span>
        <span class="small">{t("moy. {avg} · pertes {pct} % ({lost}/{sent})", { avg: avg != null ? avg.toFixed(1) + " ms" : "—", pct: sent ? ((lost * 100) / sent).toFixed(1) : 0, lost, sent })}</span>
      </div>
      <svg viewBox="0 0 100 40" preserveAspectRatio="none" class="chart"><polyline points={points()} /></svg>
    {:else if info.kind === "check"}
      {@const c = mon.checks.find((x) => x.id === info.checkId)}
      {@const s = mon.states[info.checkId]}
      {#if c}
        <div class="card-status {s?.status ?? 'unknown'}">
          <div class="big">{s?.status === "up" ? "OK" : s?.status === "down" ? t("EN PANNE") : s?.status === "warn" ? t("ATTENTION") : "…"}</div>
          <div>{c.name}</div>
          <div class="small muted">{s?.message ?? ""}</div>
          <div class="small">{t("24 h :")} {s?.uptime24h != null ? s.uptime24h.toFixed(2) + " %" : "—"}</div>
        </div>
      {:else}
        <p class="muted small pad">{t("Contrôle supprimé.")}</p>
      {/if}
    {:else if info.kind === "tail"}
      <div class="log mono" bind:this={box}>
        {#each lines.filter((l) => !filter || l.toLowerCase().includes(filter.toLowerCase())) as l, i (i)}
          <div class={cls(l)}>{l}</div>
        {/each}
      </div>
    {/if}
    {#if ended}<div class="ended small">{ended}</div>{/if}
  </div>
</div>

<style>
  .panel {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg);
    border: 1px solid var(--border);
  }
  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 2px 6px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    height: 28px;
  }
  .title {
    font-weight: 600;
    font-size: 12px;
  }
  .flt {
    width: 120px;
    padding: 1px 6px;
    font-size: 11px;
  }
  .body {
    flex: 1;
    position: relative;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .stats {
    display: flex;
    gap: 12px;
    align-items: baseline;
    padding: 8px 12px;
  }
  .big {
    font-size: 26px;
    font-weight: 700;
    color: var(--ok);
  }
  .big.bad {
    color: var(--danger);
  }
  .chart {
    flex: 1;
    width: 100%;
  }
  .chart polyline {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1;
    vector-effect: non-scaling-stroke;
  }
  .card-status {
    margin: auto;
    text-align: center;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .card-status.down .big {
    color: var(--danger);
  }
  .card-status.warn .big {
    color: var(--warn);
  }
  .card-status.unknown .big {
    color: var(--text-3);
  }
  .log {
    flex: 1;
    overflow: auto;
    font-size: 12px;
    padding: 4px 8px;
    white-space: pre-wrap;
  }
  .log .err {
    color: var(--danger);
  }
  .log .warn {
    color: var(--warn);
  }
  .ended {
    padding: 4px 8px;
    color: var(--text-3);
    border-top: 1px solid var(--border);
  }
  .pad {
    padding: 10px;
  }
</style>
