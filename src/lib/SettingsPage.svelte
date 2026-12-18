<script lang="ts">
  import { app, defaultHighlightRules, savePref } from "./state.svelte";
  import { t } from "./i18n.svelte";
  import type { MachineType } from "./api";

  const machineTypes: MachineType[] = ["windows", "linux", "ubuntu", "debian", "cisco", "stormshield", "network", "serial", "unknown"];
  function addSnippet() {
    app.prefs.snippets.push({ id: crypto.randomUUID(), name: t("Nouvel extrait"), text: "", machineType: "", hostId: "", enter: false });
  }
  const badRule = (p: string) => {
    try {
      new RegExp(p, "gi");
      return false;
    } catch {
      return true;
    }
  };
  import { api } from "./api";
  import BackupCard from "./BackupCard.svelte";
  import FactorsCard from "./FactorsCard.svelte";
  import KeySecurityCard from "./KeySecurityCard.svelte";
  import UpdateCard from "./UpdateCard.svelte";
  import { comboFromEvent, comboLabel } from "./shortcuts";

  /** Saisie d'un raccourci : la prochaine combinaison pressée est enregistrée. */
  let capturing = $state(false);
  function captureKey(e: KeyboardEvent) {
    if (!capturing) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === "Escape") {
      capturing = false;
      return;
    }
    const c = comboFromEvent(e);
    if (!c) return;
    if (!/^(Ctrl|Alt|Meta)\+/.test(c) && !/^F\d+$/.test(c)) return; // une lettre seule gênerait la frappe
    app.prefs.pasteSecretShortcut = c;
    capturing = false;
  }

  const isWin = navigator.userAgent.includes("Windows");

  // Verrouillage piloté par le backend (C1, C2) : délai et fermeture des sessions y sont conservés.
  let closeSessions = $state(false);
  api.securityGet().then((s) => { if (s) closeSessions = s.closeSessionsOnLock; }).catch(() => {});
  function pushIdle() {
    const m = Math.max(0, Math.min(480, Math.round(Number(app.prefs.autoLockMinutes) || 0)));
    app.prefs.autoLockMinutes = m;
    api.securitySetIdle(m).catch(() => {});
  }
  async function setCloseSessions(on: boolean) {
    try {
      closeSessions = (await api.securitySetCloseSessions(on))?.closeSessionsOnLock ?? on;
    } catch {
      closeSessions = !on;
    }
  }

  $effect(() => {
    savePref("theme", app.prefs.theme);
    savePref("fontSize", app.prefs.fontSize);
    savePref("autoLockMinutes", app.prefs.autoLockMinutes);
    savePref("copyOnSelect", app.prefs.copyOnSelect);
    savePref("parallel", app.prefs.parallel);
    savePref("lockUi", app.prefs.lockUi);
    savePref("statusInterval", app.prefs.statusInterval);
    savePref("statusTimeoutMs", app.prefs.statusTimeoutMs);
    savePref("historyLogOutput", app.prefs.historyLogOutput);
    savePref("historyRedact", app.prefs.historyRedact);
    savePref("oemCodepage", app.prefs.oemCodepage);
    savePref("rdpClient", app.prefs.rdpClient);
    savePref("recordSessions", app.prefs.recordSessions);
    savePref("lang", app.prefs.lang);
    savePref("restoreTabs", app.prefs.restoreTabs);
    savePref("highlightRules", $state.snapshot(app.prefs.highlightRules));
    savePref("snippets", $state.snapshot(app.prefs.snippets));
    savePref("pasteSecretShortcut", app.prefs.pasteSecretShortcut);
    api.historySetOptions(app.prefs.historyLogOutput, app.prefs.historyRedact).catch(() => {});
    api.oemCodepageSet(app.prefs.oemCodepage).then((cp) => (oemUsed = cp)).catch(() => {});
  });
  let oemUsed = $state<number | null>(null);
  const OEM_PAGES: [number, string][] = [
    [437, "États-Unis"], [850, "Europe occidentale"], [858, "Europe occidentale + €"], [852, "Europe centrale"], [855, "Cyrillique"], [866, "Russe"],
    [857, "Turc"], [860, "Portugais"], [861, "Islandais"], [862, "Hébreu"], [863, "Français canadien"], [864, "Arabe"], [865, "Nordique"],
    [869, "Grec moderne"], [737, "Grec"], [775, "Balte"], [720, "Arabe (720)"], [874, "Thaï"],
    [932, "Japonais"], [936, "Chinois simplifié"], [949, "Coréen"], [950, "Chinois traditionnel"],
  ];
</script>

<div class="page">
  <h1>{t("Paramètres")}</h1>
  <section class="card">
    <h3>{t("Apparence")}</h3>
    <label class="field">{t("Thème")}
      <select bind:value={app.prefs.theme}><option value="dark">{t("Sombre")}</option><option value="light">{t("Clair")}</option></select>
    </label>
    <label class="field">{t("Langue")}
      <select bind:value={app.prefs.lang}><option value="fr">Français</option><option value="en">English</option></select>
    </label>
    <label class="field">{t("Taille de police du terminal")}
      <input type="number" min="9" max="28" bind:value={app.prefs.fontSize} />
    </label>
  </section>
  <section class="card">
    <h3>{t("Terminal")}</h3>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.copyOnSelect} /> {t("Copier automatiquement la sélection (clic droit = coller, façon PuTTY)")}</label>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.restoreTabs} /> {t("Rouvrir les onglets au démarrage (sans reconnexion : Entrée pour se connecter)")}</label>
    <div class="row" title={t("Combinaison avec Ctrl, Alt ou une touche F1…F12. Échap pour annuler.")}>
      <span class="grow">{t("Coller un mot de passe du coffre")}</span>
      <button class="mono" class:primary={capturing} onclick={() => (capturing = !capturing)} onkeydown={captureKey}>
        {capturing ? t("Appuyez sur la combinaison…") : comboLabel(app.prefs.pasteSecretShortcut)}</button>
      <button class="ghost small" title={t("Valeur par défaut")} onclick={() => (app.prefs.pasteSecretShortcut = "Ctrl+Shift+P")}>↺</button>
    </div>
    <p class="muted small" title={t("Ctrl+Maj+C / Ctrl+Maj+V copier/coller, Ctrl+Maj+F rechercher, Ctrl+Maj+K rechercher dans toutes les sessions, Ctrl+K connexion rapide et extraits.")}>{t("Autres raccourcis : survolez ce texte.")}</p>
  </section>
  <section class="card">
    <h3 title={t("Colorer les mots-clés (expressions régulières, insensibles à la casse)")}>{t("Coloration des lignes")}</h3>
    {#each app.prefs.highlightRules as r, i (i)}
      <div class="row">
        <input type="checkbox" bind:checked={r.enabled} />
        <input class="grow mono" bind:value={r.pattern} class:invalid={badRule(r.pattern)} />
        <input type="color" bind:value={r.color} />
        <button class="ghost icon danger" title={t("Supprimer")} onclick={() => app.prefs.highlightRules.splice(i, 1)}>✕</button>
      </div>
    {/each}
    <div class="row">
      <button class="small-btn" onclick={() => app.prefs.highlightRules.push({ pattern: "", color: "#6cb6ff", enabled: true })}>{t("Ajouter une règle")}</button>
      <button class="ghost small" onclick={() => (app.prefs.highlightRules = defaultHighlightRules())}>{t("Règles par défaut")}</button>
    </div>
  </section>
  <section class="card">
    <h3 title={t("Ctrl+K dans un terminal propose les extraits applicables. Pas de mot de passe ici : utilisez le coffre.")}>{t("Extraits de commandes")}</h3>
    {#each app.prefs.snippets as s, i (s.id)}
      <div class="snippet">
        <div class="row">
          <input class="grow" bind:value={s.name} />
          <select bind:value={s.machineType}>
            <option value="">{t("tous les types")}</option>
            {#each machineTypes as m (m)}<option value={m}>{m}</option>{/each}
          </select>
          <select bind:value={s.hostId}>
            <option value="">{t("tous les hôtes")}</option>
            {#each app.inventory.hosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}
          </select>
          <label class="row small"><input type="checkbox" bind:checked={s.enter} /> {t("Entrée")}</label>
          <button class="ghost icon danger" title={t("Supprimer")} onclick={() => app.prefs.snippets.splice(i, 1)}>✕</button>
        </div>
        <textarea class="mono" rows="2" bind:value={s.text} placeholder="show running-config | include interface"></textarea>
      </div>
    {/each}
    <div class="row"><button class="small-btn" onclick={addSnippet}>{t("Nouvel extrait")}</button></div>
  </section>
  <section class="card">
    <h3>{t("Sécurité")}</h3>
    <label class="field">{t("Verrouillage automatique du coffre après inactivité (minutes, 0 = jamais)")}
      <input type="number" min="0" max="480" bind:value={app.prefs.autoLockMinutes} onchange={pushIdle} />
    </label>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.lockUi} /> {t("Verrouiller aussi l'interface (écran de verrouillage, mot de passe maître requis)")}</label>
    <label class="row" title={t("Toujours fait si la clé de sécurité est retirée. Les actions de masse en cours sont annulées à chaque verrouillage.")}>
      <input type="checkbox" checked={closeSessions} onchange={(e) => setCloseSessions((e.target as HTMLInputElement).checked)} />
      {t("Au verrouillage, fermer les sessions SSH/Telnet et les explorateurs de fichiers ouverts")}
    </label>
  </section>
  <FactorsCard />
  <KeySecurityCard />
  <section class="card">
    <h3 title={t("Journal de suivi (pas un audit infalsifiable), stocké en clair dans le dossier de données, 5 fichiers de 20 Mo.")}>{t("Journal des actions")}</h3>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.historyLogOutput} /> {t("Journaliser la sortie des commandes (8 Ko maximum par hôte)")}</label>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.historyRedact} /> {t("Masquer les secrets reconnus (password=, -Password, ConvertTo-SecureString, token, Authorization…)")}</label>
  </section>
  <section class="card">
    <h3 title={t("Sorties des commandes Windows (cmd.exe, outils console) qui ne sont pas en UTF-8.")}>{t("Encodage des sorties Windows")}</h3>
    <label class="field">{t("Page de code OEM")}
      <select bind:value={app.prefs.oemCodepage}>
        <option value={0}>{t("Automatique (celle de ce poste)")}{oemUsed && app.prefs.oemCodepage === 0 ? ` — ${oemUsed}` : ""}</option>
        {#each OEM_PAGES as [cp, label] (cp)}<option value={cp}>{cp} — {t(label)}</option>{/each}
      </select>
    </label>
  </section>
  <section class="card">
    <h3 title={t("Client ouvert par les boutons RDP. Le clic droit sur un hôte propose toujours les deux.")}>{t("Bureau à distance")}</h3>
    <label class="field">{t("Client RDP")}
      <select bind:value={app.prefs.rdpClient}>
        <option value="builtin">{t("Intégré à ShellDeck")}</option>
        <option value="system">{isWin ? t("Client Windows (mstsc)") : t("Client du système (FreeRDP / Remmina)")}</option>
      </select>
    </label>
  </section>
  <section class="card">
    <h3>{t("Enregistrement des sessions")}</h3>
    <label class="row"><input type="checkbox" bind:checked={app.prefs.recordSessions} /> {t("Enregistrer les nouvelles sessions (format asciicast, relecture dans Audit)")}</label>
    {#if app.prefs.recordSessions}<p class="warn small">{t("⚠ Activé : tout ce qui s'affiche dans les terminaux ouverts désormais est écrit sur le disque, y compris un secret affiché par une commande. Un badge « ● REC » signale chaque session enregistrée.")}</p>{/if}
  </section>
  <section class="card">
    <h3>{t("Actions de masse")}</h3>
    <label class="field">{t("Connexions SSH simultanées maximum")}
      <input type="number" min="1" max="64" bind:value={app.prefs.parallel} />
    </label>
  </section>
  <section class="card">
    <h3 title={t("Ping ICMP, puis TCP (port de l'hôte, 22, 3389, 445, 135, 5985, 443, 80, 23) si l'ICMP est filtré. Hôtes série ou derrière un rebond : non vérifiés.")}>{t("État des hôtes (pastilles)")}</h3>
    <label class="field">{t("Vérifier toutes les (secondes, 0 = désactivé)")}
      <input type="number" min="0" max="3600" bind:value={app.prefs.statusInterval} />
    </label>
    <label class="field">{t("Délai d'attente par sonde (ms)")}
      <input type="number" min="200" max="5000" step="100" bind:value={app.prefs.statusTimeoutMs} />
    </label>
  </section>
  <UpdateCard />
  <BackupCard />
</div>

<style>
  .warn {
    color: var(--warn, #d29922);
  }
  .invalid {
    border-color: var(--danger, #f85149);
  }
  .snippet {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .page {
    padding: 22px 26px;
    max-width: 720px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
</style>
