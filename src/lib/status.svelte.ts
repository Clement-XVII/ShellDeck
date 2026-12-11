// État « allumé / éteint » des hôtes (pastilles vertes / rouges).
// ICMP d'abord, puis TCP (port de l'hôte, 22, 3389, 445…) quand le ping est filtré :
// une connexion acceptée ou refusée prouve que la machine est allumée.
import { api, Channel, type HostStatus } from "./api";
import { app } from "./state.svelte";
import { t } from "./i18n.svelte";

export const status = $state({
  map: {} as Record<string, HostStatus & { at: number }>,
  running: false,
  lastRun: 0,
});

export async function probeHosts(ids?: string[]) {
  if (status.running || !app.inventory.hosts.length) return;
  status.running = true;
  const pending = new Set(ids ?? app.inventory.hosts.map((h) => h.id));
  const done = new Promise<void>((resolve) => {
    const ch = new Channel<HostStatus>();
    ch.onmessage = (s) => {
      status.map[s.hostId] = { ...s, at: Date.now() };
      pending.delete(s.hostId);
      if (!pending.size) resolve();
    };
    api.hostsProbe(ids ?? null, app.prefs.statusTimeoutMs, ch).catch(() => resolve());
    // Garde-fou : ne jamais rester bloqué « en cours ».
    setTimeout(resolve, 120_000);
  });
  await done;
  status.running = false;
  status.lastRun = Date.now();
}

/** Lance la vérification périodique ; renvoie la fonction d'arrêt. */
export function startStatusLoop(): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout>;
  const tick = async () => {
    if (stopped) return;
    const every = app.prefs.statusInterval;
    if (every > 0 && Date.now() - status.lastRun >= every * 1000 - 500) await probeHosts();
    else if (every > 0) {
      // Hôtes ajoutés depuis la dernière vérification : vérifiés tout de suite.
      const missing = app.inventory.hosts.filter((h) => !status.map[h.id]).map((h) => h.id);
      if (missing.length) await probeHosts(missing);
    }
    timer = setTimeout(tick, 5_000);
  };
  timer = setTimeout(tick, 1_500);
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

export function statusTitle(id: string): string {
  const s = status.map[id];
  if (!s) return status.running ? t("Vérification en cours…") : t("État inconnu (pas encore vérifié)");
  const when = new Date(s.at).toLocaleTimeString();
  const how = s.method + (s.rttMs != null ? `, ${Math.round(s.rttMs)} ms` : "");
  if (s.state === "up") return t("Allumé — répond ({how}) · {when}", { how, when });
  if (s.state === "down") return t("Ne répond pas — {method} · {when}", { method: s.method, when });
  return t("Non vérifié — {method}", { method: s.method });
}
