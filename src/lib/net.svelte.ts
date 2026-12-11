// État du moniteur réseau (conservé quand on change de page).
import { t } from "./i18n.svelte";
import { api, Channel, type HostResult, type PortResult, type PortScanEvent, type SweepEvent, type SweepOptions } from "./api";

export const net = $state({
  cidr: "",
  options: { timeoutMs: 800, concurrency: 128, tcpFallback: true, services: true, resolveNames: true, ports: "" } as SweepOptions,
  running: false,
  jobId: null as string | null,
  progress: { done: 0, total: 0 },
  summary: "",
  hosts: [] as HostResult[],
  lastCidr: "",
  lastAllowPublic: false,
  /** Balayage continu : relance automatique et suivi des apparitions / disparitions. */
  continuous: {
    enabled: false,
    intervalSec: 60,
    round: 0,
    nextAt: null as number | null,
    seen: {} as Record<string, { first: number; last: number; missing: boolean; isNew: boolean }>,
    log: [] as { at: number; kind: "apparu" | "disparu" | "revenu"; ip: string; label: string }[],
  },
  scan: {
    ip: "",
    spec: "21,22,23,25,53,80,110,135,139,143,443,445,502,515,554,631,993,1433,3306,3389,5060,5900,5985,8080,8443,9100",
    timeoutMs: 800,
    concurrency: 200,
    banner: true,
    running: false,
    jobId: null as string | null,
    progress: { done: 0, total: 0 },
    results: [] as PortResult[],
    summary: "",
  },
});

const ipNum = (ip: string) => ip.split(".").reduce((a, b) => a * 256 + Number(b), 0);

function upsert(h: HostResult) {
  const i = net.hosts.findIndex((x) => x.ip === h.ip);
  if (i >= 0) net.hosts[i] = h;
  else {
    net.hosts.push(h);
    net.hosts.sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
  }
}

export async function startSweep(cidr: string, allowPublic: boolean, keep = false) {
  const c = net.continuous;
  if (!keep) {
    net.hosts = [];
    c.round = 0;
    c.seen = {};
    c.log = [];
  }
  c.round++;
  const round = c.round;
  const seenThisRound = new Set<string>();
  net.summary = "";
  net.progress = { done: 0, total: 0 };
  net.running = true;
  net.lastCidr = cidr;
  net.lastAllowPublic = allowPublic;
  const ch = new Channel<SweepEvent>();
  ch.onmessage = (ev) => {
    if (ev.type === "host") {
      upsert(ev.host);
      seenThisRound.add(ev.host.ip);
      const now = Date.now();
      const s = c.seen[ev.host.ip];
      if (!s) {
        c.seen[ev.host.ip] = { first: now, last: now, missing: false, isNew: round > 1 };
        if (round > 1) logChange("apparu", ev.host);
      } else {
        if (s.missing) logChange("revenu", ev.host);
        s.last = now;
        s.missing = false;
      }
    } else if (ev.type === "progress") net.progress = { done: ev.done, total: ev.total };
    else {
      net.running = false;
      net.jobId = null;
      let gone = 0;
      for (const h of net.hosts) {
        const s = c.seen[h.ip];
        if (s && !seenThisRound.has(h.ip) && !s.missing) {
          s.missing = true;
          gone++;
          logChange("disparu", h);
        }
      }
      const missing = net.hosts.filter((h) => c.seen[h.ip]?.missing).length;
      net.summary =
        t("{alive} hôte(s) actif(s) sur {total} en {s} s", { alive: ev.alive, total: ev.total, s: (ev.elapsedMs / 1000).toFixed(1) }) +
        (c.enabled
          ? t(" · tour {round}", { round }) +
            (gone ? t(" · {n} disparu(s)", { n: gone }) : "") +
            (missing ? t(" · {n} absent(s) au total", { n: missing }) : "")
          : "");
      scheduleNext();
    }
  };
  try {
    net.jobId = await api.netSweep(cidr, $state.snapshot(net.options) as SweepOptions, allowPublic, ch);
  } catch (e) {
    net.running = false;
    throw e;
  }
}

function logChange(kind: "apparu" | "disparu" | "revenu", h: HostResult) {
  const label = [h.hostname ?? h.netbios, h.vendor].filter(Boolean).join(" · ");
  net.continuous.log.unshift({ at: Date.now(), kind, ip: h.ip, label });
  net.continuous.log.length = Math.min(net.continuous.log.length, 200);
}

let nextTimer: ReturnType<typeof setTimeout> | null = null;

function scheduleNext() {
  const c = net.continuous;
  if (nextTimer) clearTimeout(nextTimer);
  nextTimer = null;
  c.nextAt = null;
  if (!c.enabled || !net.lastCidr) return;
  const delay = Math.max(10, c.intervalSec) * 1000;
  c.nextAt = Date.now() + delay;
  nextTimer = setTimeout(() => {
    nextTimer = null;
    c.nextAt = null;
    if (c.enabled && !net.running && net.lastCidr) startSweep(net.lastCidr, net.lastAllowPublic, true).catch(() => {});
  }, delay);
}

/** Active / désactive le mode continu (le prochain tour est planifié après le balayage en cours). */
export function setContinuous(on: boolean) {
  net.continuous.enabled = on;
  if (!on) {
    if (nextTimer) clearTimeout(nextTimer);
    nextTimer = null;
    net.continuous.nextAt = null;
  } else if (!net.running && net.continuous.round > 0) scheduleNext();
}

export async function stopSweep() {
  if (nextTimer) clearTimeout(nextTimer);
  nextTimer = null;
  net.continuous.nextAt = null;
  if (net.jobId) await api.jobCancel(net.jobId);
  net.running = false;
  net.jobId = null;
  net.summary = t("Balayage arrêté ({n} hôte(s) trouvé(s))", { n: net.hosts.length });
}

export async function startPortScan() {
  const s = net.scan;
  s.results = [];
  s.summary = "";
  s.progress = { done: 0, total: 0 };
  s.running = true;
  const ch = new Channel<PortScanEvent>();
  ch.onmessage = (ev) => {
    if (ev.type === "open") {
      s.results.push(ev.port);
      s.results.sort((a, b) => a.port - b.port);
    } else if (ev.type === "progress") s.progress = { done: ev.done, total: ev.total };
    else {
      s.running = false;
      s.jobId = null;
      s.summary = t("{open} port(s) ouvert(s) sur {total} testé(s) en {s} s", { open: ev.open, total: ev.total, s: (ev.elapsedMs / 1000).toFixed(1) });
    }
  };
  try {
    s.jobId = await api.netPortScan(s.ip, s.spec, s.timeoutMs, s.concurrency, s.banner, ch);
  } catch (e) {
    s.running = false;
    throw e;
  }
}

export async function stopPortScan() {
  if (net.scan.jobId) await api.jobCancel(net.scan.jobId);
  net.scan.running = false;
  net.scan.jobId = null;
}

export async function reclassifyAll() {
  net.hosts = await api.netReclassify($state.snapshot(net.hosts) as HostResult[]);
}
