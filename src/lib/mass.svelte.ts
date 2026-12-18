// Suivi des actions de masse en cours / récentes (survit aux changements de page).
import { api, Channel, type MassAction, type WavePlan, type MassEvent } from "./api";
import { app, hostById } from "./state.svelte";
import { t } from "./i18n.svelte";
import { isProductionChain, strongConfirm } from "./guard";

export type RowState = "queued" | "running" | "ok" | "failed" | "cancelled";
export interface Row {
  hostId: string;
  name: string;
  state: RowState;
  output: string;
  exitCode: number | null;
  error: string | null;
  durationMs: number | null;
  progress: { file: string; done: number; total: number } | null;
  wu: any;
  open: boolean;
  /** Avertissement non bloquant (algorithmes SSH anciens utilisés…). */
  warning?: string;
}
export interface Job {
  id: string;
  kind: MassAction["kind"];
  label: string;
  started: number;
  running: boolean;
  rows: Row[];
  ok: number;
  failed: number;
  error: string | null;
  /** Déploiement par vagues (F8) : état courant et attente éventuelle. */
  wave?: string;
  waiting?: string | null;
}

export const mass = $state({ jobs: [] as Job[], viewing: null as string | null, waves: null as WavePlan | null });

/** Export CSV des résultats d'un job (neutre vis-à-vis des formules). */
export function jobCsv(j: Job): string {
  const safe = (v: string) => (/^[=+\-@\t\r]/.test(v) ? "'" + v : v).replace(/"/g, '""');
  const rows = j.rows.map((r) => [r.name, r.state, r.exitCode ?? "", r.durationMs ?? "", r.error ?? "", cleanOutput(r.output || "").slice(-500)].map((c) => `"${safe(String(c))}"`).join(";"));
  return "\uFEFF" + [t("Hôte;État;Code;Durée (ms);Erreur;Fin de sortie"), ...rows].join("\r\n");
}

const MAX_OUT = 200_000;

/**
 * Sortie lisible : séquences ANSI (couleurs PowerShell 7, curseur) retirées, fins de ligne
 * Windows normalisées, et pour une ligne réécrite par des retours chariot (barres de
 * progression), seule la dernière version est gardée.
 */
export function cleanOutput(s: string): string {
  return s
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\u001b\][^\u0007\u001b]*(\u0007|\u001b\\)/g, "")
    .replace(/\u001b[@-_]/g, "")
    .replace(/\r+\n/g, "\n")
    .split("\n")
    .map((l) => (l.includes("\r") ? l.slice(l.lastIndexOf("\r") + 1) : l))
    .join("\n")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
}

function apply(j: Job, ev: MassEvent) {
  if (ev.type === "done") {
    j.running = false;
    j.ok = ev.ok;
    j.failed = ev.failed;
    j.waiting = null;
    return;
  }
  if (ev.type === "waveStarted") {
    j.wave = t("Vague {w}/{total} ({h} hôte(s))", { w: ev.wave, total: ev.total, h: ev.hosts });
    j.waiting = null;
    return;
  }
  if (ev.type === "waveDone") {
    j.wave = t("Vague {w}/{total} terminée : {ok} OK, {failed} échec(s)", { w: ev.wave, total: ev.total, ok: ev.ok, failed: ev.failed });
    return;
  }
  if (ev.type === "waveWaiting") {
    j.waiting = ev.reason;
    return;
  }
  const r = j.rows.find((x) => x.hostId === ev.hostId);
  if (!r) return;
  switch (ev.type) {
    case "started":
      r.state = "running";
      break;
    case "output":
      r.output += ev.text;
      if (r.output.length > MAX_OUT) r.output = "[…]\n" + r.output.slice(-MAX_OUT);
      break;
    case "progress":
      r.progress = { file: ev.file, done: ev.bytesDone, total: ev.bytesTotal };
      break;
    case "status":
      r.wu = ev.status;
      break;
    case "warning":
      r.warning = ev.text;
      break;
    case "finished":
      r.state = ev.ok ? "ok" : "failed";
      r.exitCode = ev.exitCode;
      r.error = ev.error;
      r.durationMs = ev.durationMs;
      if (!ev.ok && !r.output) r.open = true;
      break;
  }
}

/** Actions qui agissent sur l'hôte (même liste que `acts_on_host` côté Rust). */
function actsOnHost(a: MassAction): boolean {
  switch (a.kind) {
    case "command": case "playbook": case "cli": case "upload": case "windowsUpdate": return true;
    case "keys": return a.op !== "audit";
    case "wake": return !!a.then && actsOnHost(a.then);
    default: return false;
  }
}

/**
 * Confirmation renforcée avant une action sur des hôtes de production (C3). Renvoie la valeur de
 * `confirmProduction` à transmettre, ou null si l'utilisateur annule. `already` : l'appelant a
 * déjà obtenu une confirmation renforcée pour ces hôtes.
 */
export async function confirmProduction(hostIds: string[], action: MassAction, already = false): Promise<boolean | null> {
  if (!actsOnHost(action)) return false;
  const prod = hostIds.filter((id) => isProductionChain(id, hostById));
  if (!prod.length) return false;
  if (already) return true;
  const names = prod.slice(0, 5).map((id) => hostById(id)?.name ?? id).join(", ") + (prod.length > 5 ? "…" : "");
  const ok = await strongConfirm(
    t("Action sur des hôtes de production"),
    t("{n} hôte(s) de production (ou joint(s) par un rebond de production) sont concernés : {names}.", { n: prod.length, names }),
    prod.length === 1 ? hostById(prod[0])?.name ?? String(prod.length) : String(prod.length),
  );
  return ok ? true : null;
}

/** `prodConfirmed` : confirmation renforcée déjà obtenue par l'appelant pour ces hôtes. */
export async function startJob(label: string, hostIds: string[], action: MassAction, trustUnknown: boolean, waves: WavePlan | null = mass.waves, prodConfirmed = false) {
  const confirmProd = await confirmProduction(hostIds, action, prodConfirmed);
  if (confirmProd === null) return;
  const job: Job = {
    id: "",
    kind: action.kind,
    label,
    started: Date.now(),
    running: true,
    ok: 0,
    failed: 0,
    error: null,
    rows: hostIds.map((id) => ({
      hostId: id, name: hostById(id)?.name ?? id, state: "queued", output: "", exitCode: null, error: null,
      durationMs: null, progress: null, wu: null, open: false,
    })),
  };
  mass.jobs.unshift(job);
  if (mass.jobs.length > 15) mass.jobs.pop();
  const j = mass.jobs[0];
  mass.viewing = null;
  const ch = new Channel<MassEvent>();
  ch.onmessage = (ev) => apply(j, ev);
  try {
    j.id = await api.massRun(hostIds, action, app.prefs.parallel, trustUnknown, app.prefs.maxAuthFailures, waves, ch, confirmProd);
    mass.viewing = j.id;
  } catch (e: any) {
    j.running = false;
    j.error = e?.message ?? String(e);
  }
}

/** Exécute une action sur un seul hôte et renvoie sa sortie (sans l'afficher dans les résultats). */
export async function runCapture(hostId: string, action: MassAction, trustUnknown = false): Promise<{ ok: boolean; output: string; error: string | null }> {
  const confirmProd = await confirmProduction([hostId], action);
  if (confirmProd === null) return { ok: false, output: "", error: t("Annulé : confirmation de production refusée") };
  return new Promise((resolve, reject) => {
    let output = "";
    let res: { ok: boolean; error: string | null } = { ok: false, error: t("aucun résultat") };
    const ch = new Channel<MassEvent>();
    ch.onmessage = (ev) => {
      if (ev.type === "output") output += ev.text;
      else if (ev.type === "finished") res = { ok: ev.ok, error: ev.error };
      else if (ev.type === "done") resolve({ ...res, output });
    };
    api.massRun([hostId], action, 1, trustUnknown, app.prefs.maxAuthFailures, null, ch, confirmProd).catch(reject);
  });
}

export async function cancelJob(j: Job) {
  if (j.id) await api.jobCancel(j.id);
  j.running = false;
  for (const r of j.rows) if (r.state === "queued" || r.state === "running") r.state = "cancelled";
}
