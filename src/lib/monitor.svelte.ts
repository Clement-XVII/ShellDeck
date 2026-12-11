// État de la page Statut (F2), alimenté par les événements « monitor-event » du moteur Rust.
import { listen } from "@tauri-apps/api/event";
import { api, type CheckState, type MonitorCheck } from "./api";

export const mon = $state({ checks: [] as MonitorCheck[], states: {} as Record<string, CheckState> });

export async function refreshMonitor() {
  const v = await api.monitorList().catch(() => ({ checks: [], states: [] }));
  mon.checks = v.checks;
  mon.states = Object.fromEntries(v.states.map((s) => [s.id, s]));
}

/** Écoute les mises à jour du moteur ; renvoie la fonction d'arrêt. */
export function listenMonitor(): () => void {
  const un = listen<{ type: string; state?: CheckState }>("monitor-event", (e) => {
    if (e.payload.type === "state" && e.payload.state) mon.states[e.payload.state.id] = e.payload.state;
  });
  return () => {
    un.then((f) => f());
  };
}

export const downCount = () => mon.checks.filter((c) => c.enabled && mon.states[c.id]?.status === "down").length;
