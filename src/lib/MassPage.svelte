<script lang="ts">
  import { onMount } from "svelte";
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import Icon from "./Icon.svelte";
  import NetCliPanel from "./NetCliPanel.svelte";
  import KeysPanel from "./KeysPanel.svelte";
  import { api, errMsg, isRemoteExec, type HistoryEntry, type Host, type Interpreter, type MassAction } from "./api";
  import {
    app, folderPath, hostById, hostIcon, hostsInFolder, mergeMassTemplates, savePref, toggleSelected, type MassTemplate,
  } from "./state.svelte";
  import { alertBox, ask, confirm, prompt } from "./dialogs.svelte";
  import { dangerous, strongConfirm } from "./guard";
  import { openMosaic } from "./detach.svelte";
  import { askVars, parseVars } from "./tplvars.svelte";
  import PlaybookPanel from "./PlaybookPanel.svelte";
  import SessionLaunchPanel from "./SessionLaunchPanel.svelte";
  import { interpForFile, toExec, type UiInterp } from "./winscripts";
  import type { MassButton } from "./state.svelte";
  import { cancelJob, cleanOutput, jobCsv, mass, startJob, type Job, type Row } from "./mass.svelte";
  import { t } from "./i18n.svelte";

  /** Motif d'attente d'une vague (texte du moteur, en français). */
  function waitLabel(s: string) {
    let m: RegExpMatchArray | null;
    if (s.startsWith("en pause")) return t("en pause : cliquez sur « Vague suivante »");
    if ((m = s.match(/^attente de la plage horaire (.*)$/))) return t("attente de la plage horaire {w}", { w: m[1] });
    if ((m = s.match(/^pause de (\d+) s avant la vague suivante$/))) return t("pause de {n} s avant la vague suivante", { n: m[1] });
    return s;
  }

  type TabName = "command" | "playbook" | "session" | "upload" | "wu" | "wake" | "cli" | "configs" | "keys" | "history";
  let tab = $state<TabName>(app.historyHost ? "history" : "command");

  // ── Barre de boutons : onglets masquables + boutons personnels ──
  const builtinTabs: { id: TabName; label: string; icon: string; tip: string }[] = [
    { id: "command", label: "Commande", icon: "terminal", tip: "Commande ou script sur tous les postes" },
    { id: "playbook", label: "Playbook", icon: "layers", tip: "Suite d'étapes avec conditions" },
    { id: "session", label: "Session utilisateur", icon: "user", tip: "Lancer une application dans la session de l'utilisateur connecté (Windows)" },
    { id: "upload", label: "Transfert", icon: "upload", tip: "Envoyer un fichier ou un dossier" },
    { id: "wu", label: "Windows Update", icon: "update", tip: "Rechercher / installer les mises à jour" },
    { id: "wake", label: "Réveil", icon: "power", tip: "Wake-on-LAN puis action éventuelle" },
    { id: "cli", label: "CLI réseau", icon: "cisco", tip: "Script pour équipements réseau" },
    { id: "configs", label: "Configurations", icon: "files", tip: "Sauvegarde et comparaison des configurations" },
    { id: "keys", label: "Clés SSH", icon: "key", tip: "Déployer, auditer ou révoquer une clé" },
    { id: "history", label: "Historique", icon: "history", tip: "Actions déjà exécutées" },
  ];
  let customizing = $state(false);
  const visibleTabs = $derived(builtinTabs.filter((t) => !app.prefs.massHiddenTabs.includes(t.id) || t.id === tab));
  function toggleTabHidden(id: TabName) {
    const h = app.prefs.massHiddenTabs;
    app.prefs.massHiddenTabs = h.includes(id) ? h.filter((x) => x !== id) : [...h, id];
    savePref("massHiddenTabs", app.prefs.massHiddenTabs);
  }
  function persistButtons() {
    savePref("massButtons", $state.snapshot(app.prefs.massButtons));
  }
  let newBtnTpl = $state("");
  async function addButton() {
    const tp = app.massTemplates.find((x) => x.id === newBtnTpl);
    if (!tp) return;
    const label = (await prompt(t("Nouveau bouton"), t("Texte du bouton"), tp.label))?.trim();
    if (!label) return;
    app.prefs.massButtons.push({ id: crypto.randomUUID(), label, templateId: tp.id, run: false });
    newBtnTpl = "";
    persistButtons();
  }
  async function renameButton(b: MassButton) {
    const label = (await prompt(t("Renommer le bouton"), t("Texte du bouton"), b.label))?.trim();
    if (!label) return;
    b.label = label;
    persistButtons();
  }
  function removeButton(b: MassButton) {
    app.prefs.massButtons = app.prefs.massButtons.filter((x) => x.id !== b.id);
    persistButtons();
  }
  async function pressButton(b: MassButton) {
    const tp = app.massTemplates.find((x) => x.id === b.templateId);
    if (!tp) {
      await alertBox(t("Bouton"), t("Le modèle associé à « {name} » n'existe plus.", { name: b.label }));
      return;
    }
    loadTemplate("u:" + tp.id);
    tab = "command";
    if (b.run) await run("command");
  }

  // ── Cibles ──
  let filter = $state("");
  const allTags = $derived([...new Set(app.inventory.hosts.flatMap((h) => h.tags))].sort());
  const folders = $derived(
    app.inventory.folders.map((f) => ({ id: f.id, label: folderPath(f.id) })).sort((a, b) => a.label.localeCompare(b.label)),
  );
  const selected = $derived(app.selection.map((id) => hostById(id)).filter((h) => !!h));
  const nonSsh = $derived(selected.filter((h) => !isRemoteExec(h!)).length);
  const candidates = $derived(
    filter.trim()
      ? app.inventory.hosts
          .filter((h) => !app.selection.includes(h.id))
          .filter((h) => (h.name + " " + h.address + " " + h.tags.join(" ")).toLowerCase().includes(filter.toLowerCase()))
          .slice(0, 8)
      : [],
  );

  // ── Commande ──
  let interpreter = $state<UiInterp>("pwsh");
  let script = $state("");
  let timeoutSecs = $state(120);
  let trustUnknown = $state(false);
  const presets: { label: string; interp: UiInterp; script: string }[] = [
    { label: "Nom et dernier démarrage", interp: "pwsh", script: "hostname\n(Get-CimInstance Win32_OperatingSystem).LastBootUpTime" },
    { label: "Utilisateurs connectés", interp: "raw", script: "quser" },
    { label: "Espace disque", interp: "pwsh", script: "Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{n='Libre (Go)';e={[math]::Round($_.Free/1GB,1)}}, @{n='Utilisé (Go)';e={[math]::Round($_.Used/1GB,1)}} | Format-Table -AutoSize" },
    { label: "Lancer une tâche planifiée existante", interp: "pwsh", script: "Start-ScheduledTask -TaskName 'NomDeLaTache'\n(Get-ScheduledTask -TaskName 'NomDeLaTache').State" },
    { label: "Version de PowerShell", interp: "pwsh", script: "$PSVersionTable.PSVersion.ToString()" },
    { label: "Redémarrer dans 5 minutes", interp: "raw", script: "shutdown /r /t 300 /c \"Redémarrage planifié par l'administrateur\"" },
    { label: "Annuler un redémarrage planifié", interp: "raw", script: "shutdown /a" },
  ];

  // ── Modèles personnels ──
  /** Modèle personnel actuellement chargé (pour « Mettre à jour » / « Supprimer »). */
  let currentTpl = $state<string | null>(null);
  const myTemplates = $derived([...app.massTemplates].sort((a, b) => a.label.localeCompare(b.label)));
  const current = $derived(app.massTemplates.find((t) => t.id === currentTpl) ?? null);
  const modified = $derived(
    !!current && (current.script !== script || current.interp !== interpreter || current.timeoutSecs !== timeoutSecs),
  );

  function loadTemplate(v: string) {
    if (v.startsWith("b:")) {
      const p = presets[Number(v.slice(2))];
      if (p) { script = p.script; interpreter = p.interp; currentTpl = null; }
    } else if (v.startsWith("u:")) {
      const tp = app.massTemplates.find((x) => x.id === v.slice(2));
      if (tp) { script = tp.script; interpreter = tp.interp; timeoutSecs = tp.timeoutSecs; currentTpl = tp.id; }
    }
  }

  function persistTemplates() {
    savePref("massTemplates", app.massTemplates);
  }

  async function saveAsTemplate() {
    if (!script.trim()) return;
    const name = (await prompt(t("Enregistrer comme modèle"), t("Nom du modèle"), current?.label ?? script.split("\n")[0].slice(0, 60)))?.trim();
    if (!name) return;
    const same = app.massTemplates.find((t) => t.label.toLowerCase() === name.toLowerCase());
    if (same && !(await confirm(t("Modèle existant"), t("Le modèle « {name} » existe déjà. Le remplacer ?", { name: same.label }), false, t("Remplacer")))) return;
    const tpl: MassTemplate = { id: same?.id ?? crypto.randomUUID(), label: name, interp: interpreter, script, timeoutSecs };
    if (same) Object.assign(same, tpl);
    else app.massTemplates.push(tpl);
    currentTpl = tpl.id;
    persistTemplates();
  }

  function updateTemplate() {
    if (!current) return;
    Object.assign(current, { script, interp: interpreter, timeoutSecs });
    persistTemplates();
  }

  async function renameTemplate() {
    if (!current) return;
    const name = (await prompt(t("Renommer le modèle"), t("Nom du modèle"), current.label))?.trim();
    if (!name) return;
    current.label = name;
    persistTemplates();
  }

  async function deleteTemplate() {
    if (!current) return;
    if (!(await confirm(t("Supprimer le modèle"), t("Supprimer le modèle « {name} » ?", { name: current.label }), true, t("Supprimer")))) return;
    app.massTemplates = app.massTemplates.filter((t) => t.id !== current!.id);
    currentTpl = null;
    persistTemplates();
  }

  async function exportTemplates() {
    const picked = await api.pickPath("save", t("Exporter mes modèles"), "shelldeck-modeles.json", [{ name: "JSON", extensions: ["json"] }]);
    if (!picked) return;
    try {
      if (signKeyId) {
        const fp = await api.templatesExportSigned(picked.token, $state.snapshot(app.massTemplates), signKeyId);
        await alertBox(t("Modèles exportés et signés"), t("Empreinte du signataire (à communiquer aux destinataires) :\n{fp}", { fp }));
        return;
      }
      await api.textFileWrite(picked.token, JSON.stringify({ format: "shelldeck-mass-templates", templates: $state.snapshot(app.massTemplates) }, null, 2));
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }

  async function importTemplates() {
    const picked = await api.pickPath("open", t("Importer des modèles"), undefined, [{ name: "JSON", extensions: ["json"] }]);
    if (!picked) return;
    try {
      // Signature vérifiée côté Rust avant tout import (F13).
      const r = await api.templatesImport(picked.token);
      const list = r.templates;
      const who = r.signerFingerprint
        ? r.trustedAs
          ? t("Signé par une clé de votre coffre : « {name} ».", { name: r.trustedAs })
          : t("Signé par une clé INCONNUE de votre coffre :\n{fp}\nVérifiez cette empreinte auprès de l'auteur.", { fp: r.signerFingerprint })
        : t("Fichier NON SIGNÉ : rien ne garantit sa provenance ni qu'il n'a pas été modifié.");
      if (!r.trustedAs && !(await confirm(t("Importer des modèles"), `${t("{n} modèle(s).", { n: list.length })} ${who}\n\n${t("Relisez chaque script avant de l'exécuter. Importer ?")}`, true, t("Importer")))) return;
      const before = app.massTemplates.length;
      mergeMassTemplates(list);
      await alertBox(t("Import terminé"), t("{n} modèle(s) lu(s), {m} nouveau(x).", { n: list.length, m: app.massTemplates.length - before }));
    } catch (e) {
      await alertBox(t("Import impossible"), errMsg(e));
    }
  }

  /** Script local (.ps1, .bat, .cmd, .sh…) chargé dans l'éditeur, interpréteur déduit de l'extension. */
  let scriptFile = $state("");
  async function openLocalScript() {
    const picked = await api.pickPath("open", t("Script à exécuter sur les postes"), undefined, [
      { name: t("Scripts"), extensions: ["ps1", "bat", "cmd", "sh", "txt"] },
      { name: t("Tous les fichiers"), extensions: ["*"] },
    ]);
    if (!picked) return;
    try {
      const text = await api.textFileRead(picked.token);
      script = text.replace(/^\uFEFF/, "");
      scriptFile = picked.path.split(/[\\/]/).pop() ?? "";
      interpreter = interpForFile(scriptFile);
      currentTpl = null;
      if (timeoutSecs < 300 && script.length > 2000) timeoutSecs = 300;
    } catch (e) {
      await alertBox(t("Lecture impossible"), errMsg(e));
    }
  }

  /** Paramètres `{{Nom}}` du script, demandés au lancement. */
  const params = $derived(parseVars(script).map((v) => v.name));

  async function fillParams(src: string): Promise<string | null> {
    return askVars(src);
  }
  /** Simulation PowerShell (-WhatIf). */
  let whatIf = $state(false);
  /** Clé du coffre pour signer l'export des modèles (vide = non signé). */
  let signKeyId = $state("");
  const sshKeys = $derived(app.credentials.filter((c) => c.kind === "sshKey"));

  // ── Transfert ──
  let localPath = $state("");
  /** Jeton d'accès au fichier / dossier choisi (S11). */
  let localToken = "";
  let remoteDir = $state("C:/Users/Public");

  // ── Windows Update ──
  let wuInstall = $state(false);
  let wuReboot = $state(false);

  // ── Réveil (Wake-on-LAN) ──
  let wakeWait = $state(300);
  let wakeThen = $state<"none" | "command" | "wuSearch" | "wuInstall">("none");
  const withMac = $derived(selected.filter((h) => !!h!.mac));

  // ── Historique ──
  let history: HistoryEntry[] = $state([]);
  let historyHost = $state<string | null>(app.historyHost);
  let openEntry = $state<string | null>(null);

  const job = $derived(mass.jobs.find((j) => j.id && j.id === mass.viewing) ?? mass.jobs[0]);

  async function loadHistory() {
    history = await api.historyList(historyHost, 500).catch(() => []);
  }
  onMount(() => {
    if (app.historyHost) loadHistory();
    app.historyHost = null;
  });
  $effect(() => {
    if (tab === "history") {
      historyHost;
      loadHistory();
    }
  });

  async function ensureVault(): Promise<boolean> {
    const needs = selected.some((h) => h!.keyId || h!.passwordId);
    if (needs && !app.vault.unlocked) return await ask<boolean>({ kind: "unlock" });
    return true;
  }

  async function run(kind: TabName) {
    const ids = selected.filter((h) => isRemoteExec(h!)).map((h) => h!.id);
    if (!ids.length) return;
    if (!(await ensureVault())) return;
    let label = "";
    if (kind === "command") {
      if (!script.trim()) return;
      const finalScript = await fillParams(script);
      if (finalScript == null) return;
      label = current && !modified ? current.label : scriptFile && !modified ? scriptFile : finalScript.split("\n")[0].slice(0, 80);
      if (!(await confirm(t("Exécution groupée"), `${t("Exécuter cette commande ({interp}) sur {n} hôte(s) ?", { interp: interpreter, n: ids.length })}\n\n${finalScript.slice(0, 400)}`, false, t("Exécuter")))) return;
      // Mode production (F16) : confirmation renforcée pour les commandes dangereuses.
      const prod = selected.filter((h) => h!.production && ids.includes(h!.id));
      const danger = dangerous(finalScript);
      // Confirmation renforcée déjà obtenue : transmise au backend (confirmProduction), sinon startJob la demande.
      let prodOk = false;
      if (prod.length && danger) {
        if (!(await strongConfirm(
          t("Commande dangereuse en production"),
          t("{danger} sur {n} hôte(s) de production : {names}.", { danger, n: prod.length, names: prod.slice(0, 5).map((h) => h!.name).join(", ") + (prod.length > 5 ? "…" : "") }),
          String(ids.length),
        ))) return;
        prodOk = true;
      }
      const ex = toExec(interpreter, finalScript);
      await startJob(label, ids, { kind: "command", interpreter: ex.interpreter, script: ex.script, timeoutSecs, whatIf: whatIf && interpreter !== "cmd" }, trustUnknown, mass.waves, prodOk);
    } else if (kind === "upload") {
      if (!localPath || !remoteDir.trim()) return;
      label = t("Envoi de {file} → {dir}", { file: localPath.split(/[\\/]/).pop() ?? "", dir: remoteDir });
      if (!(await confirm(t("Transfert multi-cibles"), t("{label} sur {n} hôte(s) ? Les fichiers existants seront écrasés.", { label, n: ids.length }), false, t("Envoyer")))) return;
      await startJob(label, ids, { kind: "upload", localPath: localToken, remoteDir: remoteDir.trim() }, trustUnknown);
    } else if (kind === "wu") {
      label = wuInstall ? (wuReboot ? t("Windows Update : installation + redémarrage") : t("Windows Update : installation")) : t("Windows Update : recherche");
      const msg = wuInstall
        ? t("Télécharger et installer les mises à jour sur {n} poste(s) ?", { n: ids.length }) + (wuReboot ? " " + t("Les postes REDÉMARRERONT automatiquement (préavis de 2 min) si nécessaire.") : "")
        : t("Rechercher les mises à jour disponibles sur {n} poste(s) ?", { n: ids.length });
      if (!(await confirm(t("Windows Update"), msg, wuInstall && wuReboot, t("Lancer")))) return;
      const prodWu = selected.filter((h) => h!.production && ids.includes(h!.id));
      let prodOk = false;
      if (wuInstall && wuReboot && prodWu.length) {
        if (!(await strongConfirm(
          t("Redémarrage de serveurs de production"),
          t("{n} hôte(s) de production pourront redémarrer automatiquement.", { n: prodWu.length }),
          String(ids.length),
        ))) return;
        prodOk = true;
      }
      await startJob(label, ids, { kind: "windowsUpdate", install: wuInstall, reboot: wuReboot }, trustUnknown, mass.waves, prodOk);
    }
  }

  async function runWake() {
    const ids = withMac.map((h) => h!.id);
    if (!ids.length) return;
    if (wakeThen === "command" && !script.trim()) return;
    const then: MassAction | null =
      wakeThen === "command" ? { kind: "command", ...toExec(interpreter, script), timeoutSecs }
      : wakeThen === "wuSearch" ? { kind: "windowsUpdate", install: false, reboot: false }
      : wakeThen === "wuInstall" ? { kind: "windowsUpdate", install: true, reboot: false }
      : null;
    if (then && !(await ensureVault())) return;
    const what = { none: "", command: t(" puis exécuter la commande de l'onglet Commande"), wuSearch: t(" puis rechercher les mises à jour"), wuInstall: t(" puis installer les mises à jour") }[wakeThen];
    if (!(await confirm(t("Réveil (Wake-on-LAN)"), t("Réveiller {n} poste(s), attendre qu'ils répondent ({s} s maximum){what} ?", { n: ids.length, s: wakeWait, what }), false, t("Réveiller")))) return;
    await startJob(t("Réveil") + what, ids, { kind: "wake", waitSecs: wakeWait, then }, trustUnknown);
  }

  async function pickLocal(dir: boolean) {
    const picked = await api.pickPath(dir ? "folder" : "open", dir ? t("Dossier à envoyer") : t("Fichier à envoyer"));
    if (picked) {
      localPath = picked.path;
      localToken = picked.token;
    }
  }

  async function exportJob(j: Job) {
    const p = await api.pickPath("save", t("Exporter les résultats"), "resultats.csv", [{ name: "CSV", extensions: ["csv"] }]);
    if (!p) return;
    try {
      await api.textFileWrite(p.token, jobCsv(j));
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }

  function retryFailed(j: Job) {
    app.selection = j.rows.filter((r) => r.state === "failed" || r.state === "cancelled").map((r) => r.hostId);
  }

  function fmtDur(ms: number | null) {
    if (ms == null) return "";
    return ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60000)} min ${Math.round((ms % 60000) / 1000)} s`;
  }
  function fmtSize(n: number) {
    return n < 1048576 ? t("{n} Ko", { n: (n / 1024).toFixed(0) }) : t("{n} Mo", { n: (n / 1048576).toFixed(1) });
  }
  const wuStates: Record<string, string> = {
    queued: "en file", searching: "recherche…", downloading: "téléchargement…", installing: "installation…", done: "terminé", error: "erreur",
  };
  function rowSummary(r: Row): string {
    if (r.state === "queued") return t("en attente");
    if (r.state === "cancelled") return t("annulé");
    if (r.error) return r.error;
    if (r.wu) {
      const s = r.wu;
      let txt = t(wuStates[s.state] ?? s.state);
      if (s.found != null) txt += ` · ${t("{n} trouvée(s)", { n: s.found })}`;
      if (s.installed) txt += ` · ${t("{n} installée(s)", { n: s.installed })}`;
      return txt;
    }
    if (r.progress && r.state === "running") return `${r.progress.file} · ${fmtSize(r.progress.done)} / ${fmtSize(r.progress.total)}`;
    if (r.state === "running") return t("en cours…");
    const last = cleanOutput(r.output).trim().split("\n").pop() ?? "";
    return (r.exitCode != null ? t("code {n}", { n: r.exitCode }) : "ok") + (last ? ` — ${last.slice(0, 120)}` : "");
  }
</script>

<div class="page">
  <aside class="targets card">
    <div class="row"><h3 class="grow">{t("Cibles ({n})", { n: app.selection.length })}</h3>
      <button class="ghost small" disabled={!app.selection.length} onclick={() => (app.selection = [])}>{t("Vider")}</button></div>
    <input placeholder={t("Ajouter un hôte (nom, IP, tag)…")} bind:value={filter} />
    {#each candidates as h (h.id)}
      <button class="cand" onclick={() => { toggleSelected(h.id, true); filter = ""; }}>
        <Icon name={hostIcon(h)} size={14} /> {h.name} <span class="muted small">{h.address}</span>
      </button>
    {/each}
    <select class="folderpick" title={t("Ajoute tous les hôtes du dossier et de ses sous-dossiers")} onchange={(e) => { const v = (e.target as HTMLSelectElement).value; if (v) hostsInFolder(v).forEach((id) => toggleSelected(id, true)); (e.target as HTMLSelectElement).value = ""; }}>
      <option value="">{t("+ Ajouter un dossier…")}</option>
      {#each folders as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
    </select>
    {#if allTags.length}
      <div class="tags">
        {#each allTags as tg}
          <button class="tagbtn" title={t("Ajouter les hôtes taggés « {tag} »", { tag: tg })}
            onclick={() => app.inventory.hosts.filter((h) => h.tags.includes(tg)).forEach((h) => toggleSelected(h.id, true))}>#{tg}</button>
        {/each}
      </div>
    {/if}
    <div class="sel-list">
      {#each selected as h (h!.id)}
        <div class="sel-item" class:warn={!isRemoteExec(h!)}>
          <Icon name={hostIcon(h!)} size={14} />
          <span class="grow ellipsis">{h!.name}</span>
          {#if !isRemoteExec(h!)}<span class="small">{t("non SSH/WinRM")}</span>{/if}
          <button class="ghost icon" onclick={() => toggleSelected(h!.id, false)}><Icon name="close" size={11} /></button>
        </div>
      {:else}
        <p class="muted small">{t("Sélectionnez des hôtes (ici, depuis la grille « Sélection », ou clic droit sur un dossier).")}</p>
      {/each}
    </div>
    {#if nonSsh}<p class="small warn-text">{t("{n} hôte(s) non SSH/WinRM seront ignorés.", { n: nonSsh })}</p>{/if}
    <label class="field">{t("Connexions simultanées")}
      <input type="number" min="1" max="64" bind:value={app.prefs.parallel} onchange={() => savePref("parallel", app.prefs.parallel)} /></label>
    <label class="row small"><input type="checkbox" checked={!!mass.waves}
        onchange={(e) => (mass.waves = (e.target as HTMLInputElement).checked ? { percents: [5, 25, 100], pauseSecs: 0, autoContinue: false, maxFailurePercent: 20, window: "" } : null)} />
      {t("Déployer par vagues (canari, puis le reste)")}</label>
    {#if mass.waves}
      <div class="waves">
        <label class="field">{t("Vagues (% cumulés)")}<input class="mono" value={mass.waves.percents.join(", ")}
          onchange={(e) => mass.waves && (mass.waves.percents = (e.target as HTMLInputElement).value.split(/[ ,;]+/).map(Number).filter((n) => n > 0 && n <= 100))} /></label>
        <label class="field">{t("Arrêt si échecs > (%)")}<input type="number" min="0" max="100" bind:value={mass.waves.maxFailurePercent} /></label>
        <label class="field">{t("Pause entre vagues (s)")}<input type="number" min="0" bind:value={mass.waves.pauseSecs} /></label>
        <label class="field">{t("Plage horaire (HH:MM-HH:MM)")}<input class="mono" placeholder="20:00-06:00" bind:value={mass.waves.window} /></label>
        <label class="row small"><input type="checkbox" bind:checked={mass.waves.autoContinue} /> {t("Enchaîner automatiquement (sinon « Vague suivante »)")}</label>
      </div>
    {/if}
    <label class="field" title={t("Évite de verrouiller des comptes sur tout le parc quand un mot de passe est faux")}>{t("Arrêt après N échecs d'authentification consécutifs (0 = jamais)")}
      <input type="number" min="0" max="50" bind:value={app.prefs.maxAuthFailures} onchange={() => savePref("maxAuthFailures", app.prefs.maxAuthFailures)} /></label>
    <label class="row small" title={t("Une clé d'hôte modifiée reste toujours bloquante.")}><input type="checkbox" bind:checked={trustUnknown} /> {t("Accepter les clés d'hôte inconnues (1re connexion)")}</label>
    <button disabled={!app.selection.length} onclick={() => openMosaic(app.selection)}><Icon name="grid" size={14} /> {t("Terminaux en mosaïque + diffusion")}</button>
  </aside>

  <section class="main">
    <div class="tabs">
      {#each visibleTabs as tb (tb.id)}
        <button class:on={tab === tb.id} title={t(tb.tip)} onclick={() => (tab = tb.id)}><Icon name={tb.icon} size={14} /> {t(tb.label)}</button>
      {/each}
      {#each app.prefs.massButtons as b (b.id)}
        <button class="mine" title={b.run ? t("Lance le modèle (avec confirmation)") : t("Charge le modèle dans l'onglet Commande")} onclick={() => pressButton(b)}>
          <Icon name={b.run ? "play" : "star"} size={13} /> {b.label}</button>
      {/each}
      <button class="ghost icon" class:on={customizing} title={t("Personnaliser les boutons")} onclick={() => (customizing = !customizing)}><Icon name="settings" size={14} /></button>
    </div>
    {#if customizing}
      <div class="card custom">
        <div class="chips">
          {#each builtinTabs as tb (tb.id)}
            <label class="chip" class:off={app.prefs.massHiddenTabs.includes(tb.id)}>
              <input type="checkbox" checked={!app.prefs.massHiddenTabs.includes(tb.id)} onchange={() => toggleTabHidden(tb.id)} /> {t(tb.label)}</label>
          {/each}
        </div>
        {#each app.prefs.massButtons as b (b.id)}
          <div class="row">
            <Icon name={b.run ? "play" : "star"} size={13} />
            <span class="grow">{b.label} <span class="muted small">→ {app.massTemplates.find((x) => x.id === b.templateId)?.label ?? t("modèle supprimé")}</span></span>
            <label class="row small"><input type="checkbox" bind:checked={b.run} onchange={persistButtons} /> {t("lancer directement")}</label>
            <button class="ghost icon" title={t("Renommer")} onclick={() => renameButton(b)}><Icon name="edit" size={13} /></button>
            <button class="ghost icon danger" title={t("Supprimer le bouton (le modèle est conservé)")} onclick={() => removeButton(b)}><Icon name="trash" size={13} /></button>
          </div>
        {/each}
        <div class="row">
          <select class="grow" bind:value={newBtnTpl} title={t("Un bouton charge (ou lance) un de vos modèles")}>
            <option value="">{myTemplates.length ? t("Nouveau bouton à partir d'un modèle…") : t("Enregistrez d'abord un modèle (onglet Commande)")}</option>
            {#each myTemplates as tp (tp.id)}<option value={tp.id}>{tp.label}</option>{/each}
          </select>
          <button disabled={!newBtnTpl} onclick={addButton}><Icon name="plus" size={13} /> {t("Ajouter")}</button>
        </div>
      </div>
    {/if}

    {#if tab === "command"}
      <div class="card form">
        <div class="row">
          <label class="field">{t("Interpréteur")}
            <select bind:value={interpreter}>
              <option value="pwsh">PowerShell 7 (pwsh)</option>
              <option value="powershell">Windows PowerShell 5.1</option>
              <option value="cmd">{t("Script batch (cmd.exe)")}</option>
              <option value="raw">{t("Commande brute (shell par défaut)")}</option>
            </select></label>
          <label class="field grow">{t("Modèle")}
            <select onchange={(e) => { loadTemplate((e.target as HTMLSelectElement).value); (e.target as HTMLSelectElement).value = ""; }}>
              <option value="">{current ? (modified ? t("Modèle : {name} (modifié)", { name: current.label }) : t("Modèle : {name}", { name: current.label })) : t("— insérer un modèle —")}</option>
              {#if myTemplates.length}
                <optgroup label={t("Mes modèles")}>
                  {#each myTemplates as tp (tp.id)}<option value={"u:" + tp.id}>{tp.label}</option>{/each}
                </optgroup>
              {/if}
              <optgroup label={t("Modèles intégrés")}>
                {#each presets as p, i}<option value={"b:" + i}>{t(p.label)}</option>{/each}
              </optgroup>
            </select></label>
          <label class="field" style="width:110px">{t("Délai max (s)")}<input type="number" min="5" bind:value={timeoutSecs} /></label>
        </div>
        <div class="row tplbar">
          <button class="ghost small" onclick={openLocalScript} title={t("Charger un script de ce poste (.ps1, .bat, .cmd, .sh) pour l'exécuter sur les cibles")}><Icon name="import" size={13} /> {t("Ouvrir un script…")}</button>
          <button class="ghost small" disabled={!script.trim()} onclick={saveAsTemplate} title={t("Enregistrer la commande actuelle dans « Mes modèles »")}><Icon name="plus" size={13} /> {t("Enregistrer comme modèle")}</button>
          {#if current}
            <button class="ghost small" disabled={!modified} onclick={updateTemplate} title={t("Écraser « {name} » avec la commande actuelle", { name: current.label })}><Icon name="check" size={13} /> {t("Mettre à jour « {name} »", { name: current.label })}</button>
            <button class="ghost small" onclick={renameTemplate}><Icon name="edit" size={13} /> {t("Renommer")}</button>
            <button class="ghost small danger-text" onclick={deleteTemplate}><Icon name="trash" size={13} /> {t("Supprimer")}</button>
          {/if}
          <span class="grow"></span>
          <button class="ghost small" onclick={importTemplates} title={t("Importer des modèles (fichier JSON partagé par un collègue)")}><Icon name="import" size={13} /> {t("Importer")}</button>
          {#if sshKeys.length}<select class="signsel" bind:value={signKeyId} title={t("Signer le fichier exporté avec une clé du coffre")}><option value="">{t("non signé")}</option>{#each sshKeys as k (k.id)}<option value={k.id}>{t("signé : {name}", { name: k.name })}</option>{/each}</select>{/if}
          <button class="ghost small" disabled={!app.massTemplates.length} onclick={exportTemplates} title={t("Exporter mes modèles pour les partager")}><Icon name="download" size={13} /> {t("Exporter")}</button>
        </div>
        {#if scriptFile}<span class="muted small"><Icon name="files" size={11} /> {scriptFile}</span>{/if}
        <textarea rows="6" bind:value={script} placeholder={interpreter === "raw" || interpreter === "cmd" ? "ipconfig /all" : "Get-Service sshd | Select-Object Status, StartType"}
          title={t("Écrivez {{Nom}} pour demander une valeur au lancement. Scripts PowerShell encodés ; les longs sont déposés temporairement par SFTP.")}></textarea>
        <div class="row">
          <label class="row small" title={t("PowerShell uniquement : seules les cmdlets qui gèrent -WhatIf sont simulées ; un exécutable lancé par le script (shutdown.exe…) agit réellement.")}><input type="checkbox" bind:checked={whatIf} disabled={interpreter === "raw" || interpreter === "cmd"} /> {t("Simulation (-WhatIf)")}</label>
          {#if params.length}
            <span class="muted small">{t("Demandés au lancement :")} {#each params as p, i}<code>{p}</code>{i < params.length - 1 ? ", " : ""}{/each}</span>
          {/if}
          <span class="grow"></span>
          <button class="primary" disabled={!script.trim() || !selected.length} onclick={() => run("command")}><Icon name="play" size={14} /> {t("Exécuter sur {n} hôte(s)", { n: selected.length - nonSsh })}</button></div>
      </div>
    {:else if tab === "upload"}
      <div class="card form">
        <label class="field">{t("Élément local")}
          <div class="row"><input class="grow mono" readonly value={localPath} placeholder={t("Choisissez un fichier ou un dossier…")} />
            <button onclick={() => pickLocal(false)}>{t("Fichier…")}</button><button onclick={() => pickLocal(true)}>{t("Dossier…")}</button></div></label>
        <label class="field">{t("Dossier distant de destination")}<input class="mono" bind:value={remoteDir} placeholder="C:/Users/Public  ou  /tmp" /></label>
        <div class="row"><span class="grow"></span>
          <button class="primary" disabled={!localPath || !selected.length} onclick={() => run("upload")}><Icon name="upload" size={14} /> {t("Envoyer vers {n} hôte(s)", { n: selected.length - nonSsh })}</button></div>
      </div>
    {:else if tab === "wu"}
      <div class="card form">
        <label class="row" title={t("Tâche planifiée « ShellDeck-WindowsUpdate » exécutée en SYSTEM, état suivi dans %ProgramData%\\ShellDeck\\wu-status.json. Compte administrateur requis.")}><input type="radio" name="wu" checked={!wuInstall} onchange={() => (wuInstall = false)} /> {t("Rechercher seulement")}</label>
        <label class="row"><input type="radio" name="wu" checked={wuInstall} onchange={() => (wuInstall = true)} /> {t("Télécharger et installer")}</label>
        <label class="row" class:disabled={!wuInstall}><input type="checkbox" bind:checked={wuReboot} disabled={!wuInstall} /> {t("Redémarrer automatiquement si nécessaire (préavis de 2 minutes)")}</label>
        <div class="row"><span class="grow"></span>
          <button class="primary" disabled={!selected.length} onclick={() => run("wu")}><Icon name="update" size={14} /> {t("Lancer sur {n} poste(s)", { n: selected.length - nonSsh })}</button></div>
      </div>
    {:else if tab === "wake"}
      <div class="card form">
        {#if selected.length > withMac.length}
          <p class="small warn-text">{t("{n} hôte(s) sans adresse MAC seront ignorés (fiche de l'hôte → « Détecter », ou ajout depuis le scan réseau).", { n: selected.length - withMac.length })}</p>
        {/if}
        <label class="field" style="width:220px" title={t("Paquet magique vers l'adresse MAC de chaque fiche (même réseau local), attente de la réponse, puis action éventuelle.")}>{t("Attente maximale (secondes)")}<input type="number" min="30" max="1800" bind:value={wakeWait} /></label>
        <label class="row"><input type="radio" name="wthen" checked={wakeThen === "none"} onchange={() => (wakeThen = "none")} /> {t("Réveiller seulement")}</label>
        <label class="row"><input type="radio" name="wthen" checked={wakeThen === "command"} onchange={() => (wakeThen = "command")} /> {t("Puis exécuter la commande de l'onglet « Commande »")}</label>
        <label class="row"><input type="radio" name="wthen" checked={wakeThen === "wuSearch"} onchange={() => (wakeThen = "wuSearch")} /> {t("Puis rechercher les mises à jour Windows")}</label>
        <label class="row"><input type="radio" name="wthen" checked={wakeThen === "wuInstall"} onchange={() => (wakeThen = "wuInstall")} /> {t("Puis installer les mises à jour Windows (sans redémarrage)")}</label>
        <div class="row"><span class="grow"></span>
          <button class="primary" disabled={!withMac.length} onclick={runWake}><Icon name="sun" size={14} /> {t("Réveiller {n} poste(s)", { n: withMac.length })}</button></div>
      </div>
    {:else if tab === "session"}
      <SessionLaunchPanel selected={selected.filter((h) => !!h) as Host[]} {trustUnknown} {ensureVault} />
    {:else if tab === "playbook"}
      <PlaybookPanel selected={selected.filter((h) => !!h) as Host[]} {trustUnknown} {ensureVault} />
    {:else if tab === "keys"}
      <KeysPanel selected={selected.filter((h) => !!h) as Host[]} {trustUnknown} />
    {:else if tab === "cli" || tab === "configs"}
      <NetCliPanel mode={tab} selected={selected.filter((h) => !!h) as Host[]} {trustUnknown} {ensureVault} />
    {:else}
      <div class="card form">
        <div class="row">
          <label class="field grow">{t("Hôte")}
            <select bind:value={historyHost}>
              <option value={null}>{t("Tous les hôtes")}</option>
              {#each app.inventory.hosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}
            </select></label>
          <button class="ghost icon" title={t("Actualiser")} onclick={loadHistory}><Icon name="refresh" /></button>
        </div>
        <div class="hist">
          {#each history as e (e.id)}
            <button class="hrow" onclick={() => (openEntry = openEntry === e.id ? null : e.id)}>
              <span class="st" class:ok={e.ok} class:ko={!e.ok}>{e.ok ? "✔" : "✖"}</span>
              <span class="muted small nowrap">{new Date(e.time).toLocaleString("fr-FR")}</span>
              <span class="nowrap">{e.hostName}</span>
              <span class="grow ellipsis mono small">{e.command}</span>
              <span class="muted small">{fmtDur(e.durationMs)}</span>
            </button>
            {#if openEntry === e.id}
              <pre class="out">{e.error ? t("Erreur : ") + e.error + "\n" : ""}{cleanOutput(e.output) || t("(aucune sortie)")}</pre>
            {/if}
          {:else}
            <p class="muted">{t("Aucune action journalisée.")}</p>
          {/each}
        </div>
      </div>
    {/if}

    {#if tab !== "history" && job}
      <div class="card results">
        <div class="row">
          {#if mass.jobs.length > 1}
            <select class="grow" value={job.id} onchange={(e) => (mass.viewing = (e.target as HTMLSelectElement).value)}>
              {#each mass.jobs as j}<option value={j.id}>{new Date(j.started).toLocaleTimeString("fr-FR")} — {j.label}</option>{/each}
            </select>
          {:else}
            <strong class="grow ellipsis">{job.label}</strong>
          {/if}
          {#if job.running}
            <span class="muted small">{job.rows.filter((r) => r.state === "ok" || r.state === "failed").length}/{job.rows.length}</span>
            <button class="danger" onclick={() => cancelJob(job)}><Icon name="stop" size={14} /> {t("Annuler")}</button>
          {:else}
            <span class="small"><span class="okc">{t("{n} OK", { n: job.rows.filter((r) => r.state === "ok").length })}</span> · <span class="koc">{t("{n} échec(s)", { n: job.rows.filter((r) => r.state === "failed").length })}</span></span>
            <button disabled={!job.rows.some((r) => r.state !== "ok")} onclick={() => retryFailed(job)}>{t("Sélectionner les échecs")}</button>
            <button class="ghost" onclick={() => exportJob(job)} title={t("Résultats par hôte (CSV)")}><Icon name="download" size={14} /> CSV</button>
          {/if}
        </div>
        {#if job.wave || job.waiting}
          <div class="wavebar small">
            {#if job.wave}<span>{job.wave}</span>{/if}
            {#if job.waiting}<span class="warn-text">· {waitLabel(job.waiting)}</span>{/if}
            {#if job.running && job.waiting?.startsWith("en pause")}
              <button class="primary small" onclick={() => api.jobNextWave(job.id)}>{t("Vague suivante")}</button>
            {/if}
          </div>
        {/if}
        {#if job.error}<p class="error">{job.error}</p>{/if}
        {#each job.rows as r (r.hostId)}
          <div class="jrow">
            <button class="jhead" onclick={() => (r.open = !r.open)}>
              <span class="badge {r.state}">{t(({ queued: "attente", running: "en cours", ok: "OK", failed: "échec", cancelled: "annulé" })[r.state])}</span>
              <span class="nowrap name">{r.name}</span>
              {#if r.wu?.rebootRequired}<span class="reboot">{t("redémarrage nécessaire")}</span>{/if}
              {#if r.warning}<span class="reboot" title={r.warning}>⚠ {t("algorithmes anciens")}</span>{/if}
              <span class="grow ellipsis small" class:error={r.state === "failed"}>{rowSummary(r)}</span>
              <span class="muted small">{fmtDur(r.durationMs)}</span>
            </button>
            {#if r.progress && r.progress.total > 0}
              <div class="bar"><div class="fill" class:err={r.state === "failed"} style="width:{Math.round((r.progress.done / r.progress.total) * 100)}%"></div></div>
            {/if}
            {#if r.open}
              <div class="outwrap">
                <button class="ghost icon copy" title={t("Copier")} onclick={() => writeText(cleanOutput(r.output))}><Icon name="copy" size={13} /></button>
                <pre class="out">{r.error ? t("Erreur : ") + r.error + "\n" : ""}{cleanOutput(r.output) || t("(aucune sortie)")}</pre>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>

<style>
  .signsel {
    font-size: 11px;
    padding: 1px 4px;
  }
  .wavebar {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 4px 8px;
    background: var(--bg-3);
    border-radius: 6px;
  }
  .waves {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-left: 18px;
  }
  .page {
    display: grid;
    grid-template-columns: 300px 1fr;
    gap: 14px;
    padding: 18px 22px;
    align-items: start;
  }
  .targets {
    display: flex;
    flex-direction: column;
    gap: 8px;
    position: sticky;
    top: 0;
  }
  .cand {
    display: flex;
    gap: 6px;
    align-items: center;
    text-align: left;
    padding: 4px 8px;
  }
  .tags {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .tagbtn {
    font-size: 11px;
    padding: 2px 8px;
    color: var(--accent);
    background: var(--accent-soft);
    border: none;
  }
  .sel-list {
    max-height: 280px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px;
  }
  .sel-item {
    display: flex;
    gap: 6px;
    align-items: center;
    padding: 2px 4px;
  }
  .sel-item.warn,
  .warn-text {
    color: var(--warn);
  }
  .tplbar {
    flex-wrap: wrap;
    gap: 4px;
  }
  .danger-text {
    color: var(--danger);
  }
  .main {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }
  /* Onglets en grille : colonnes de même largeur, quel que soit le nombre de lignes. */
  .tabs {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 4px;
  }
  .tabs button.icon {
    justify-self: start;
  }
  .folderpick {
    width: 100%;
    min-width: 0;
    text-overflow: ellipsis;
  }
  /* Barres de champs et de boutons de tous les onglets : passage à la ligne plutôt que
     des champs écrasés ou des boutons qui se chevauchent. */
  .main :global(.row) {
    flex-wrap: wrap;
    row-gap: 6px;
  }
  .main :global(.row:has(> .field)) {
    align-items: flex-end;
  }
  .main :global(.row > .field) {
    min-width: 0;
  }
  .main :global(.row > .field.grow) {
    flex: 1 1 220px;
  }
  .main :global(.row > .field select),
  .main :global(.row > select) {
    max-width: 100%;
    min-width: 0;
    text-overflow: ellipsis;
  }
  .main :global(.row > select:not(.grow)) {
    flex: 0 1 260px;
  }
  .main :global(label.row) {
    flex-wrap: nowrap;
  }
  .tabs button.mine {
    border-style: dashed;
  }
  .custom {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .chip {
    display: inline-flex;
    gap: 5px;
    align-items: center;
    padding: 2px 8px;
    border: 1px solid var(--border);
    border-radius: 12px;
    font-size: 12px;
  }
  .chip.off {
    opacity: 0.55;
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
  .form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .disabled {
    opacity: 0.5;
  }
  .results {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .jrow {
    border-bottom: 1px solid var(--border);
  }
  .jhead,
  .hrow {
    display: flex;
    gap: 10px;
    align-items: center;
    width: 100%;
    text-align: left;
    background: transparent;
    border: none;
    padding: 6px 4px;
    white-space: nowrap;
  }
  .name {
    min-width: 130px;
    font-weight: 600;
  }
  .badge {
    font-size: 11px;
    border-radius: 4px;
    padding: 0 6px;
    min-width: 62px;
    text-align: center;
    background: var(--bg-3);
    color: var(--text-2);
  }
  .badge.running {
    background: rgba(227, 160, 8, 0.15);
    color: var(--warn);
  }
  .badge.ok {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .badge.failed {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .reboot {
    font-size: 11px;
    color: var(--warn);
    border: 1px solid var(--warn);
    border-radius: 4px;
    padding: 0 5px;
  }
  .okc {
    color: var(--ok);
  }
  .koc {
    color: var(--danger);
  }
  .ellipsis {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .nowrap {
    white-space: nowrap;
  }
  .outwrap {
    position: relative;
  }
  .copy {
    position: absolute;
    right: 6px;
    top: 6px;
  }
  .out {
    margin: 0 0 8px;
    padding: 10px;
    max-height: 320px;
    overflow: auto;
    background: var(--term-bg);
    border-radius: 6px;
    font: 12px/1.4 "Cascadia Mono", Consolas, monospace;
    white-space: pre-wrap;
    user-select: text;
  }
  .bar {
    height: 4px;
    background: var(--bg-3);
    border-radius: 2px;
    margin: 0 4px 6px;
    overflow: hidden;
  }
  .fill {
    height: 100%;
    background: var(--accent);
  }
  .fill.err {
    background: var(--danger);
  }
  .hist {
    max-height: 60vh;
    overflow: auto;
  }
  .st.ok {
    color: var(--ok);
  }
  .st.ko {
    color: var(--danger);
  }
  code {
    font-family: "Cascadia Mono", Consolas, monospace;
  }
</style>
