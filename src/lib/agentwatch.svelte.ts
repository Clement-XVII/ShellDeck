// Résumé de l'état du pont agent pour la barre latérale : demandes en attente, pont actif, alertes.
// Une demande d'approbation expire vite (≈ 60 s) : elle doit se voir depuis n'importe quelle page.
import { listen } from "@tauri-apps/api/event";
import { agentApi } from "./api";

export const agentWatch = $state({ enabled: false, pending: 0, alerts: 0, tampered: false });

async function refresh() {
  try {
    const s = await agentApi.status();
    agentWatch.enabled = s.enabled;
    agentWatch.pending = s.pendingApprovals;
    agentWatch.alerts = s.alerts.length;
    agentWatch.tampered = s.integrity === "tampered" || s.policy.state === "tampered";
  } catch {
    /* pont indisponible : résumé inchangé */
  }
}

let started = false;
/** Démarre la surveillance (une seule fois, pour toute la durée de l'application). */
export function startAgentWatch() {
  if (started) return;
  started = true;
  refresh();
  for (const ev of ["agent-approvals", "agent-cut", "agent-alert", "inventory-tampered", "inventory-remac", "security-locked"])
    listen(ev, () => refresh()).catch(() => {});
  setInterval(refresh, 10_000);
}

export const refreshAgentWatch = refresh;
