<script lang="ts">
  // Pont « Agent IA » : état et coupure d'urgence, approbations (A2F liée à l'empreinte), politique
  // (périmètre sans production, mode, liste blanche, limites), jetons, configuration MCP, runbooks
  // signés et activité. Toute commande à approuver est affichée en entier, caractères invisibles
  // rendus visibles. Aucun HTML injecté.
  import { onDestroy } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import Icon from "./Icon.svelte";
  import FactorPrompt, { type FactorAuth } from "./FactorPrompt.svelte";
  import {
    agentApi, api, defaultAgentLimits, errMsg, isCoreError,
    type AgentActivity, type AgentAlert, type AgentAlertKind, type AgentApproval, type AgentCutReason, type AgentInterpreter,
    type AgentLimits, type AgentMode, type AgentPolicy, type AgentPolicyInput, type AgentPolicySaveOutcome, type AgentPolicyView,
    type AgentStatus, type AgentTokenInfo, type AllowRule, type Host, type McpClient, type McpSnippet, type RunbookSet,
  } from "./api";
  import { ask } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";
  import { app, auditPrefill, folderPath, goHome } from "./state.svelte";
  import { refreshAgentWatch } from "./agentwatch.svelte";
  import { approvalSegments, blankRunCount, suspiciousCount, textStats } from "./visiblechars";

  type Tab = "policy" | "tokens" | "mcp" | "runbooks" | "activity";
  const MODES: AgentMode[] = ["readOnly", "approveEach", "autoAllowlist"];
  const MCP_CLIENTS: [McpClient, string][] = [["hermes", "Hermes"], ["claude", "Claude Code"], ["codex", "Codex"]];

  let status = $state<AgentStatus | null>(null);
  let view = $state<AgentPolicyView | null>(null);
  let approvals = $state<AgentApproval[]>([]);
  let tokens = $state<AgentTokenInfo[]>([]);
  let activity = $state<AgentActivity[]>([]);
  let runbooks = $state<RunbookSet | null>(null);
  let tab = $state<Tab>("policy");
  let error = $state("");
  let now = $state(Date.now());
  let leaseMinutes = $state(30);

  // Invite A2F en cours (une seule à la fois).
  let prompt = $state<{ title: string; detail?: string; needMaster: boolean; strong: boolean; label?: string; run: (a: FactorAuth) => Promise<void> } | null>(null);

  const unlocked = $derived(status?.vaultUnlocked ?? app.vault.unlocked);

  // ───────────── Chargement ─────────────

  async function loadStatus() {
    try {
      status = await agentApi.status();
    } catch (e) {
      error = errMsg(e);
    }
  }
  async function loadApprovals() {
    approvals = await agentApi.approvals().catch(() => []);
  }
  async function loadActivity() {
    activity = await agentApi.activity(200).catch(() => []);
  }
  async function loadTokens() {
    tokens = await agentApi.tokens().catch(() => []);
  }
  async function loadRunbooks() {
    runbooks = await agentApi.runbooks().catch(() => null);
  }
  async function loadPolicy(resetDraft = true) {
    try {
      view = await agentApi.policyGet();
      if (resetDraft) loadDraft();
    } catch (e) {
      view = null;
      if (!(isCoreError(e) && e.kind === "vaultLocked")) error = errMsg(e);
    }
  }
  async function refreshAll() {
    error = "";
    await loadStatus();
    await Promise.all([loadApprovals(), loadActivity(), loadRunbooks()]);
    if (status?.vaultUnlocked) await Promise.all([loadPolicy(), loadTokens()]);
    refreshAgentWatch();
  }
  refreshAll();

  // Horloge des comptes à rebours, état rafraîchi régulièrement (le bail peut expirer côté Rust).
  const tick = setInterval(() => {
    now = Date.now();
  }, 1000);
  const poll = setInterval(() => {
    loadStatus();
    loadApprovals();
  }, 5000);
  const unlisteners: Promise<UnlistenFn>[] = [
    listen<AgentAlert>("agent-alert", () => loadStatus()),
    listen("agent-cut", () => {
      loadStatus();
      loadApprovals();
    }),
    listen("agent-approvals", () => {
      loadApprovals();
      loadStatus();
    }),
    listen<AgentActivity>("agent-activity", (e) => {
      if (e.payload && !activity.some((a) => a.id === e.payload.id)) activity = [e.payload, ...activity].slice(0, 300);
      else loadActivity();
    }),
    listen("inventory-tampered", () => loadStatus()),
    listen("inventory-remac", () => loadStatus()),
  ];
  onDestroy(() => {
    clearInterval(tick);
    clearInterval(poll);
    for (const u of unlisteners) u.then((f) => f()).catch(() => {});
  });

  // Élargissement en attente devenu effectif : relire la politique.
  $effect(() => {
    const at = view?.pending?.effectiveAt;
    if (at && Date.parse(at) <= now) loadPolicy(false);
  });

  // ───────────── Formatage ─────────────

  function countdown(until: string | null | undefined): string {
    if (!until) return "—";
    const s = Math.max(0, Math.round((Date.parse(until) - now) / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const ss = String(s % 60).padStart(2, "0");
    return h ? `${h} h ${String(m).padStart(2, "0")}` : `${m}:${ss}`;
  }
  const secsLeft = (until: string) => Math.max(0, Math.round((Date.parse(until) - now) / 1000));
  const fmtTime = (s: string | null) => (s ? new Date(s).toLocaleString() : "—");
  const fmtClock = (s: string) => new Date(s).toLocaleTimeString();
  const shortDigest = (d: string) => (d.length > 16 ? d.slice(0, 16) + "…" : d);

  // Commande à approuver : longues suites de blancs signalées, débordement de la zone visible.
  const runLabels = {
    spaces: (n: number) => t("⟨{n} espaces⟩", { n }),
    blankLines: (n: number) => t("⟨{n} lignes vides⟩", { n }),
  };
  let overflowing = $state<Record<string, boolean>>({});
  /** Suit le débordement (hauteur ou largeur) du bloc de la commande `id`. */
  function watchOverflow(node: HTMLElement, id: string) {
    const update = () => {
      const o = node.scrollHeight > node.clientHeight + 1 || node.scrollWidth > node.clientWidth + 1;
      if (overflowing[id] !== o) overflowing[id] = o;
    };
    const ro = new ResizeObserver(update);
    ro.observe(node);
    const mo = new MutationObserver(update);
    mo.observe(node, { childList: true, subtree: true, characterData: true });
    update();
    return { destroy: () => { ro.disconnect(); mo.disconnect(); } };
  }

  function alertLabel(k: AgentAlertKind): string {
    switch (k) {
      case "prodAttempt": return t("Tentative sur la production");
      case "outOfScope": return t("Hors périmètre");
      case "decoy": return t("Hôte-piège touché");
      case "tooManyFailures": return t("Trop d'échecs");
      case "bindingMismatch": return t("Exécutable non reconnu");
      case "policyTamper": return t("Politique altérée");
      case "inventoryTamper": return t("Inventaire modifié");
      case "backdoorPattern": return t("Motif sensible");
      case "scopeChanged": return t("Périmètre modifié");
      case "tokenRevoked": return t("Jeton révoqué");
      default: return t("Débit dépassé");
    }
  }
  function cutLabel(r: AgentCutReason): string {
    switch (r) {
      case "manual": return t("coupure manuelle");
      case "lock": return t("verrouillage");
      case "leaseExpired": return t("bail expiré");
      case "decoy": return t("hôte-piège");
      case "tooManyFailures": return t("trop d'échecs");
      case "policyTamper": return t("politique altérée");
      case "inventoryTamper": return t("inventaire modifié");
      default: return t("canal arrêté");
    }
  }
  function modeLabel(m: AgentMode): string {
    return m === "readOnly" ? t("Lecture seule") : m === "approveEach" ? t("Approbation par commande") : t("Automatique sur liste blanche");
  }
  function modeHelp(m: AgentMode): string {
    if (m === "readOnly") return t("Seules les règles de lecture de la liste blanche et les runbooks en lecture seule s'exécutent ; tout le reste est refusé.");
    if (m === "approveEach") return t("Les règles de lecture s'exécutent seules ; toute autre commande attend votre approbation (A2F).");
    return t("Les règles d'écriture de la liste blanche s'exécutent aussi sans approbation ; le reste attend votre approbation.");
  }
  function decisionLabel(d: AgentActivity["decision"]): string {
    switch (d) {
      case "allowed": return t("autorisé");
      case "approved": return t("approuvé");
      case "refused": return t("refusé");
      case "rejected": return t("rejeté");
      case "expired": return t("expiré");
      case "abandoned": return t("abandonné");
      default: return t("échec");
    }
  }
  function interpLabel(i: AgentInterpreter | null): string {
    return i === "raw" ? t("Shell") : i === "pwsh" ? "pwsh" : i === "powershell" ? "PowerShell" : t("Tous");
  }

  // ───────────── Activation, coupure ─────────────

  const maxLease = $derived(view?.active?.limits.leaseMinutes ?? 30);
  const leaseChoices = $derived([...new Set([5, 15, 30, 60, 120, 240, 480].filter((m) => m <= maxLease).concat(maxLease))].sort((a, b) => a - b));
  $effect(() => {
    if (leaseMinutes > maxLease) leaseMinutes = maxLease;
  });

  async function cut() {
    try {
      await agentApi.cut();
    } catch (e) {
      error = errMsg(e);
    }
    await Promise.all([loadStatus(), loadApprovals()]);
    refreshAgentWatch();
  }

  function enable() {
    prompt = {
      title: t("Activer le pont agent"),
      detail: t("Bail de {n} min : le pont se coupe seul à l'échéance.", { n: leaseMinutes }),
      needMaster: true,
      strong: false,
      label: t("Activer"),
      run: async (a) => {
        status = await agentApi.enable(leaseMinutes, a.masterPassword, a.factorResponse);
        prompt = null;
        refreshAgentWatch();
      },
    };
  }

  async function unlockVault() {
    if ((await ask<boolean>({ kind: "unlock" })) === true) await refreshAll();
  }

  // ───────────── Alertes, intégrité ─────────────

  async function clearAlerts() {
    await agentApi.alertsClear().catch((e) => (error = errMsg(e)));
    await loadStatus();
    refreshAgentWatch();
  }
  function trustInventory() {
    prompt = {
      title: t("Faire confiance à l'inventaire actuel"),
      detail: t("inventory.json a été modifié hors de ShellDeck. Vérifiez les hôtes (production, adresses, rebonds) avant de confirmer."),
      needMaster: true,
      strong: false,
      label: t("Confirmer"),
      run: async (a) => {
        await agentApi.inventoryTrust(a.masterPassword, a.factorResponse);
        prompt = null;
        await loadStatus();
        refreshAgentWatch();
      },
    };
  }

  // ───────────── Approbations ─────────────

  function approve(ap: AgentApproval) {
    prompt = {
      title: t("Approuver la commande"),
      detail: t("{host} — empreinte {d}", { host: ap.host, d: shortDigest(ap.digest) }),
      needMaster: false,
      strong: ap.reinforced,
      label: t("Approuver"),
      run: async (a) => {
        await agentApi.approve(ap.id, a.factorResponse);
        prompt = null;
        await Promise.all([loadApprovals(), loadActivity(), loadStatus()]);
        refreshAgentWatch();
      },
    };
  }
  async function reject(ap: AgentApproval) {
    try {
      await agentApi.reject(ap.id);
    } catch (e) {
      error = errMsg(e);
    }
    await Promise.all([loadApprovals(), loadActivity(), loadStatus()]);
    refreshAgentWatch();
  }

  // ───────────── Politique ─────────────

  interface Draft {
    hosts: string[]; tags: string[]; folders: string[]; unpin: string[]; mode: AgentMode; allowlist: AllowRule[];
    limits: AgentLimits; credentialFolder: string | null; decoys: string[]; signers: string; readOnlyRunbooks: string[];
  }
  const emptyDraft = (): Draft => ({
    hosts: [], tags: [], folders: [], unpin: [], mode: "readOnly", allowlist: [], limits: defaultAgentLimits(),
    credentialFolder: null, decoys: [], signers: "", readOnlyRunbooks: [],
  });
  let draft = $state<Draft>(emptyDraft());
  let saveOutcome = $state<AgentPolicySaveOutcome | null>(null);
  let policyMsg = $state("");

  /** Politique de référence de l'éditeur : l'élargissement en attente s'il existe, sinon la politique en vigueur. */
  const basePolicy = $derived<AgentPolicy | null>(view?.pending ?? view?.active ?? null);
  const pinned = $derived(new Set([...(view?.active?.pinnedProduction ?? []), ...(view?.pending?.pinnedProduction ?? [])]));

  function subFolders(ids: string[]): Set<string> {
    const out = new Set(ids);
    let grew = true;
    while (grew) {
      grew = false;
      for (const f of app.inventory.folders)
        if (f.parentId && out.has(f.parentId) && !out.has(f.id)) {
          out.add(f.id);
          grew = true;
        }
    }
    return out;
  }
  const hasTag = (h: Host, tags: string[]) => h.tags.some((x) => tags.some((y) => y.toLowerCase() === x.toLowerCase()));

  function loadDraft() {
    const p = basePolicy;
    saveOutcome = null;
    policyMsg = "";
    if (!p) {
      draft = emptyDraft();
      return;
    }
    const fromFolders = subFolders(p.scopeFolders);
    // Hôtes cochés un par un : ceux du périmètre qui ne viennent ni d'une étiquette ni d'un dossier.
    const hosts = p.scope.filter((id) => {
      const h = app.inventory.hosts.find((x) => x.id === id);
      return !h || !(hasTag(h, p.scopeTags) || (h.folderId !== null && fromFolders.has(h.folderId)));
    });
    draft = {
      hosts, tags: [...p.scopeTags], folders: [...p.scopeFolders], unpin: [], mode: p.mode,
      allowlist: p.allowlist.map((r) => ({ ...r })), limits: { ...p.limits }, credentialFolder: p.credentialFolder,
      decoys: [...p.decoys], signers: p.runbookSigners.join("\n"), readOnlyRunbooks: p.readOnlyRunbooks.map((r) => r.name),
    };
  }

  /** Adresse normalisée (comme côté Rust, sans résolution DNS) : casse, crochets, point final. */
  const normAddr = (a: string) => a.trim().replace(/^\[/, "").replace(/\]$/, "").replace(/\.+$/, "").toLowerCase().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, "$1");
  /** Adresses de production : hôtes marqués ou épinglés, adresses épinglées à l'enregistrement. */
  const prodAddrs = $derived.by(() => {
    const unpinned = new Set(app.inventory.hosts.filter((h) => !h.production && draft.unpin.includes(h.id)).map((h) => normAddr(h.address)));
    const s = new Set([...(view?.active?.pinnedProductionAddresses ?? []), ...(view?.pending?.pinnedProductionAddresses ?? [])].filter((a) => !unpinned.has(a)));
    for (const h of app.inventory.hosts) if (h.production || (pinned.has(h.id) && !draft.unpin.includes(h.id))) s.add(normAddr(h.address));
    s.delete("");
    return s;
  });
  /** Hôte de production pour l'agent : marqué, épinglé (sauf retrait demandé), même adresse qu'un
   *  hôte de production, ou joint par un rebond de production. */
  function isProd(h: Host): boolean {
    let cur: Host | undefined = h;
    for (let i = 0; cur && i < 6; i++) {
      if (cur.production || (pinned.has(cur.id) && !draft.unpin.includes(cur.id)) || prodAddrs.has(normAddr(cur.address))) return true;
      const next: string | null = cur.protocol === "ssh" ? cur.ssh?.jumpHostId ?? null : null;
      cur = next ? app.inventory.hosts.find((x) => x.id === next) : undefined;
    }
    return false;
  }
  /** Raison pour laquelle une connexion WinRM n'est jamais confiée à l'agent (comme côté Rust). */
  function winrmUnsafe(h: Host): string | null {
    if (h.protocol !== "winrm" || !h.winrm) return null;
    if (h.winrm.auth === "credssp") return t("WinRM avec CredSSP (délégation des identifiants)");
    if (h.winrm.skipCertCheck) return t("WinRM sans vérification du certificat");
    if (h.winrm.auth === "basic" && !h.winrm.https) return t("WinRM en authentification Basic sur HTTP");
    return null;
  }
  const eligible = (h: Host) => (h.protocol === "ssh" || h.protocol === "winrm") && !winrmUnsafe(h);

  const allTags = $derived([...new Set(app.inventory.hosts.flatMap((h) => h.tags))].sort((a, b) => a.localeCompare(b)));
  const sortedHosts = $derived([...app.inventory.hosts].sort((a, b) => a.name.localeCompare(b.name)));
  const effectiveScope = $derived.by(() => {
    const folders = subFolders(draft.folders);
    return app.inventory.hosts.filter(
      (h) =>
        eligible(h) && !isProd(h) && !draft.decoys.includes(h.id) &&
        (draft.hosts.includes(h.id) || hasTag(h, draft.tags) || (h.folderId !== null && folders.has(h.folderId))),
    );
  });
  const viaGroup = (h: Host) => hasTag(h, draft.tags) || (h.folderId !== null && subFolders(draft.folders).has(h.folderId));

  function toggle(list: string[], v: string): string[] {
    return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
  }
  function addRule() {
    draft.allowlist = [...draft.allowlist, { pattern: "", prefix: false, write: false, interpreter: null }];
  }

  function policyInput(): AgentPolicyInput {
    // Copie simple (hors proxys réactifs) : envoyée telle quelle au backend.
    return $state.snapshot({
      hosts: draft.hosts.filter((id) => {
        const h = app.inventory.hosts.find((x) => x.id === id);
        return h && !isProd(h);
      }),
      tags: draft.tags, folders: draft.folders, unpin: draft.unpin, mode: draft.mode,
      allowlist: draft.allowlist.filter((r) => r.pattern.trim()).map((r) => ({ ...r, pattern: r.pattern.trim() })),
      limits: { ...draft.limits, hostsPerCall: 1 }, credentialFolder: draft.credentialFolder, decoys: draft.decoys,
      runbookSigners: draft.signers.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean),
      readOnlyRunbooks: draft.readOnlyRunbooks, exposeProdReadonlyFacts: false,
    }) as AgentPolicyInput;
  }

  function savePolicy() {
    const input = policyInput();
    prompt = {
      title: t("Enregistrer la politique de l'agent"),
      detail: t("{n} hôte(s), mode « {m} ». Un élargissement ne prend effet qu'après un délai de latence.", { n: effectiveScope.length, m: modeLabel(input.mode) }),
      needMaster: true,
      strong: true,
      label: t("Enregistrer"),
      run: async (a) => {
        saveOutcome = await agentApi.policySave(input, a.masterPassword, a.factorResponse);
        prompt = null;
        const out = saveOutcome;
        await Promise.all([loadPolicy(), loadStatus()]);
        saveOutcome = out;
        policyMsg = out.widened ? t("Élargissement enregistré : effectif à {h}.", { h: fmtClock(out.effectiveAt) }) : t("Politique enregistrée (effet immédiat).");
      },
    };
  }
  async function cancelPending() {
    try {
      await agentApi.policyCancelPending();
      await loadPolicy();
      await loadStatus();
    } catch (e) {
      error = errMsg(e);
    }
  }

  // ───────────── Jetons ─────────────

  let tokenName = $state("");
  let tokenBind = $state(true);
  let newToken = $state<{ name: string; token: string } | null>(null);
  let copied = $state("");

  function createToken() {
    const name = tokenName.trim();
    if (!name) return;
    prompt = {
      title: t("Créer un jeton d'agent"),
      detail: name,
      needMaster: true,
      strong: false,
      label: t("Créer"),
      run: async (a) => {
        const r = await agentApi.tokenCreate(name, tokenBind, a.masterPassword, a.factorResponse);
        prompt = null;
        newToken = { name: r.info.name, token: r.token };
        tokenName = "";
        await loadTokens();
      },
    };
  }
  async function revokeToken(tk: AgentTokenInfo) {
    try {
      await agentApi.tokenRevoke(tk.id);
    } catch (e) {
      error = errMsg(e);
    }
    await loadTokens();
  }
  async function copy(text: string, what: string) {
    try {
      await writeText(text);
      copied = what;
      setTimeout(() => copied === what && (copied = ""), 2000);
    } catch (e) {
      error = errMsg(e);
    }
  }

  // ───────────── MCP ─────────────

  let mcpClient = $state<McpClient>("hermes");
  let snippets = $state<Partial<Record<McpClient, McpSnippet>>>({});
  $effect(() => {
    const c = mcpClient;
    if (tab === "mcp" && !snippets[c])
      agentApi.mcpSnippet(c).then((s) => (snippets = { ...snippets, [c]: s })).catch((e) => (error = errMsg(e)));
  });
  const snippet = $derived(snippets[mcpClient] ?? null);

  // ───────────── Runbooks ─────────────

  async function importRunbooks() {
    const picked = await api.pickPath("open", t("Fichier de runbooks signé"), undefined, [
      { name: "JSON", extensions: ["json"] },
      { name: t("Tous les fichiers"), extensions: ["*"] },
    ]);
    if (!picked) return;
    try {
      runbooks = await agentApi.runbooksImport(picked.token);
    } catch (e) {
      error = errMsg(e);
    }
  }
  function approveSigner(fp: string) {
    const list = draft.signers.split(/[\s,;]+/).filter(Boolean);
    if (!list.includes(fp)) draft.signers = [...list, fp].join("\n");
    tab = "policy";
    policyMsg = t("Signataire ajouté au brouillon : enregistrez la politique pour l'approuver.");
  }
  const readOnlyPinned = $derived(new Set((view?.active?.readOnlyRunbooks ?? []).map((r) => r.name)));

  function openAudit() {
    auditPrefill.text = "agent";
    app.page = "audit";
    goHome();
  }

  const integrityBad = $derived(status?.integrity === "tampered");
  const alerts = $derived(status?.alerts ?? []);
</script>

<div class="page agent">
  <!-- ───────── Barre d'état ───────── -->
  <div class="card bar">
    <h1><Icon name="bot" size={20} /> {t("Agent IA")}</h1>
    {#if !status}
      <span class="pill">{t("Chargement…")}</span>
    {:else if !status.vaultUnlocked}
      <span class="pill locked" title={t("Le pont exige le coffre déverrouillé.")}><Icon name="lock" size={13} /> {t("Coffre verrouillé")}</span>
    {:else if status.enabled}
      <span class="pill on" title={status.endpoint ?? ""}><span class="dot"></span> {t("Actif")}</span>
      <span class="stat" title={t("Le pont se coupe seul à la fin du bail.")}><Icon name="history" size={13} /> {countdown(status.leaseUntil)}</span>
    {:else}
      <span class="pill off" title={status.lastCut ? t("Dernière coupure : {r}, {h}", { r: cutLabel(status.lastCut.reason), h: fmtTime(status.lastCut.time) }) : ""}>{t("Coupé")}</span>
    {/if}
    {#if status}
      <span class="stat" title={status.peers.map((p) => `${p.agent ?? "?"} — PID ${p.pid ?? "?"} — ${p.exe ?? "?"}`).join("\n") || t("Aucun agent connecté")}>
        <Icon name="user" size={13} /> {status.peers.length}
      </span>
      {#if status.policy.mode}<span class="stat mode" title={modeHelp(status.policy.mode)}><Icon name="shield" size={13} /> {modeLabel(status.policy.mode)}</span>{/if}
    {/if}
    <span class="grow"></span>
    <button class="ghost icon" title={t("Actualiser")} onclick={refreshAll}><Icon name="refresh" size={15} /></button>
    {#if status && !status.vaultUnlocked}
      <button class="primary" onclick={unlockVault}><Icon name="unlock" size={14} /> {t("Déverrouiller")}</button>
    {:else if status && !status.enabled}
      <select bind:value={leaseMinutes} title={t("Durée du bail")} aria-label={t("Durée du bail")}>
        {#each leaseChoices as m (m)}<option value={m}>{m} min</option>{/each}
      </select>
      <button class="primary" onclick={enable} disabled={view?.state !== "ok" || !view?.active}
        title={view?.active ? t("Mot de passe maître + second facteur") : t("Enregistrez d'abord une politique")}>
        <Icon name="power" size={14} /> {t("Activer")}
      </button>
    {/if}
    <button class="danger solid kill" onclick={cut} disabled={!status?.enabled} title={t("Arrêt d'urgence : coupe le pont, annule les demandes, sans confirmation")}>
      <Icon name="stop" size={14} /> {t("Couper")}
    </button>
  </div>

  {#if error}
    <p class="error small banner-line"><Icon name="warning" size={13} /> <span class="grow">{error}</span>
      <button class="ghost icon" title={t("Masquer")} onclick={() => (error = "")}><Icon name="close" size={12} /></button></p>
  {/if}

  <!-- ───────── Alertes ───────── -->
  {#if alerts.length || integrityBad || status?.policy.state === "tampered"}
    <div class="card alerts">
      <div class="row">
        <Icon name="warning" size={16} />
        <strong class="grow">{t("Alertes")}</strong>
        {#if integrityBad}
          <button onclick={trustInventory} title={t("Mot de passe maître + second facteur")}><Icon name="check" size={13} /> {t("Faire confiance à l'inventaire actuel")}</button>
        {/if}
        {#if alerts.length}<button class="ghost" onclick={clearAlerts}><Icon name="trash" size={13} /> {t("Effacer")}</button>{/if}
      </div>
      {#if integrityBad}
        <div class="alert"><span class="tag bad">{t("Inventaire modifié")}</span><span class="msg">{t("inventory.json a été modifié hors de ShellDeck : le pont reste coupé jusqu'à confirmation.")}</span></div>
      {/if}
      {#if status?.policy.state === "tampered"}
        <div class="alert"><span class="tag bad">{t("Politique altérée")}</span><span class="msg">{t("Fichier de politique illisible ou altéré : enregistrez-la à nouveau.")}</span></div>
      {/if}
      {#each alerts.slice().reverse() as al (al.id)}
        <div class="alert">
          <span class="tag bad">{alertLabel(al.kind)}</span>
          <span class="muted small when">{fmtClock(al.time)}</span>
          {#if al.agent}<span class="muted small">{al.agent}</span>{/if}
          <span class="msg" data-raw title={al.message}>{al.message}</span>
        </div>
      {/each}
    </div>
  {/if}

  <!-- ───────── Approbations ───────── -->
  {#if approvals.length}
    <section class="card approvals">
      <h2><Icon name="shield" /> {t("Demandes d'approbation")} <span class="count">{approvals.length}</span></h2>
      {#each approvals as ap (ap.id)}
        {@const left = secsLeft(ap.expires)}
        {@const nSusp = suspiciousCount(ap.command)}
        {@const nRuns = blankRunCount(ap.command)}
        {@const stats = textStats(ap.command)}
        <article class="appr" class:reinforced={ap.reinforced}>
          <div class="meta">
            <span class="tag" title={t("Agent")}><Icon name="bot" size={11} /> {ap.agent}</span>
            <strong title={ap.hostId}>{ap.host}</strong>
            <span class="muted small">{interpLabel(ap.interpreter)}</span>
            <span class="muted small" title={t("Délai d'exécution")}>{ap.timeoutSecs} s</span>
            {#if ap.runbook}<span class="tag">{t("runbook")} {ap.runbook}</span>{/if}
            {#if ap.reinforced}<span class="tag bad" title={t("Commande sensible : facteur fort exigé s'il en existe un")}>{t("renforcé")}</span>{/if}
            <span class="grow"></span>
            <span class="ttl" class:late={left <= 15} title={t("Expire à {h}", { h: fmtClock(ap.expires) })}><Icon name="history" size={12} /> {left > 0 ? `${left} s` : t("expirée")}</span>
          </div>
          <pre class="cmd" aria-label={t("Commande complète")} use:watchOverflow={ap.id}>{#each approvalSegments(ap.command, runLabels) as seg, i (i)}{#if seg.special}<span class="ctl">{seg.text}</span>{:else}{seg.text}{/if}{/each}</pre>
          <p class="muted small cmdstats">{t("{l} ligne(s), {c} caractère(s)", { l: stats.lines, c: stats.chars })}</p>
          {#if overflowing[ap.id]}
            <p class="warn small overflow"><Icon name="warning" size={13} /> {t("Contenu plus long que la zone visible — faites défiler pour tout lire avant d'approuver.")}</p>
          {/if}
          {#if nSusp}
            <p class="warn small"><Icon name="warning" size={13} /> {t("{n} caractère(s) invisible(s) ou ambigu(s) rendu(s) visible(s) : vérifiez la commande.", { n: nSusp })}</p>
          {/if}
          {#if nRuns}
            <p class="warn small"><Icon name="warning" size={13} /> {t("{n} longue(s) suite(s) d'espaces ou de lignes vides signalée(s) : du texte peut être éloigné du reste.", { n: nRuns })}</p>
          {/if}
          {#if ap.findings.length}
            <div class="findings">{#each ap.findings as f (f)}<span class="tag bad" data-raw>{f}</span>{/each}</div>
          {/if}
          <div class="row foot">
            <button class="ghost digest mono" title={t("Empreinte liée à l'approbation : {d}", { d: ap.digest })} onclick={() => copy(ap.digest, ap.id)}>
              <Icon name={copied === ap.id ? "check" : "copy"} size={12} /> {shortDigest(ap.digest)}
            </button>
            <span class="grow"></span>
            <button class="danger" onclick={() => reject(ap)}><Icon name="close" size={13} /> {t("Refuser")}</button>
            <button class="primary" onclick={() => approve(ap)} disabled={left <= 0}><Icon name="check" size={13} /> {t("Approuver")}</button>
          </div>
        </article>
      {/each}
    </section>
  {/if}

  {#if status && !status.vaultUnlocked}
    <div class="card empty">
      <Icon name="lock" size={22} />
      <p class="muted">{t("Déverrouillez le coffre pour gérer la politique et les jetons de l'agent.")}</p>
    </div>
  {:else}
    <!-- ───────── Sous-onglets ───────── -->
    <div class="subnav" role="tablist">
      <button role="tab" aria-selected={tab === "policy"} class:on={tab === "policy"} onclick={() => (tab = "policy")}><Icon name="shield" size={14} /> {t("Politique")}
        {#if view?.pending}<span class="dotw" title={t("Modification en attente")}></span>{/if}</button>
      <button role="tab" aria-selected={tab === "tokens"} class:on={tab === "tokens"} onclick={() => (tab = "tokens")}><Icon name="key" size={14} /> {t("Jetons")}</button>
      <button role="tab" aria-selected={tab === "mcp"} class:on={tab === "mcp"} onclick={() => (tab = "mcp")}><Icon name="settings" size={14} /> {t("Configuration MCP")}</button>
      <button role="tab" aria-selected={tab === "runbooks"} class:on={tab === "runbooks"} onclick={() => (tab = "runbooks")}><Icon name="files" size={14} /> {t("Runbooks")}</button>
      <button role="tab" aria-selected={tab === "activity"} class:on={tab === "activity"} onclick={() => (tab = "activity")}><Icon name="activity" size={14} /> {t("Activité")}</button>
    </div>

    {#if tab === "policy"}
      <!-- ───────── Politique ───────── -->
      {#if view?.pending}
        <div class="card pending">
          <Icon name="history" size={16} />
          <span class="grow">{t("Élargissement en attente : effectif dans {c}", { c: countdown(view.pending.effectiveAt) })}
            <span class="muted small">— {modeLabel(view.active?.mode ?? "readOnly")} → {modeLabel(view.pending.mode)}, {view.active?.scope.length ?? 0} → {view.pending.scope.length} {t("hôte(s)")}</span></span>
          <button onclick={cancelPending}><Icon name="close" size={13} /> {t("Annuler la modification en attente")}</button>
        </div>
      {/if}
      {#if view?.state === "missing"}
        <p class="warn small banner-line"><Icon name="warning" size={13} /> {t("Aucune politique : rien n'est autorisé. Enregistrez-en une pour pouvoir activer le pont.")}</p>
      {/if}
      {#if view?.active}
        <p class="muted small">{t("En vigueur : {m}, {n} hôte(s), enregistrée le {d}.", { m: modeLabel(view.active.mode), n: view.active.scope.length, d: fmtTime(view.active.savedAt) })}</p>
      {/if}

      <div class="grid">
        <section class="card">
          <div class="sh"><h3>{t("Périmètre")}</h3><span class="grow"></span>
            <span class="tag" title={t("Hôtes effectivement confiés à l'agent")}>{effectiveScope.length} {t("hôte(s)")}</span></div>
          <div class="hostlist">
            <div class="hl-head muted small"><span title={t("Dans le périmètre")}>{t("Accès")}</span><span title={t("Hôte-piège : tout accès coupe le pont")}>{t("Piège")}</span><span>{t("Hôte")}</span></div>
            {#each sortedHosts as h (h.id)}
              {@const prod = isProd(h)}
              {@const ok = eligible(h)}
              {@const decoy = draft.decoys.includes(h.id)}
              <div class="hl-row" class:prod>
                <input type="checkbox" aria-label={t("Dans le périmètre")} disabled={prod || !ok || decoy}
                  checked={!prod && ok && !decoy && (draft.hosts.includes(h.id) || viaGroup(h))}
                  onchange={() => (draft.hosts = toggle(draft.hosts, h.id))} />
                <input type="checkbox" aria-label={t("Hôte-piège")} disabled={prod} checked={decoy}
                  onchange={() => { draft.decoys = toggle(draft.decoys, h.id); draft.hosts = draft.hosts.filter((x) => x !== h.id); }} />
                <span class="hn" title={`${h.address} — ${folderPath(h.folderId)}`}>{h.name}</span>
                {#if prod}
                  <span class="badges">
                    <span class="tag bad" title={t("Production : invisible pour l'agent, jamais sélectionnable")}><Icon name="lock" size={10} /> {t("interdit")}</span>
                    {#if !h.production && pinned.has(h.id)}
                      <button class="ghost icon unpin" title={t("Épinglé production à l'enregistrement : le retirer (l'hôte n'est plus marqué production)")}
                        onclick={() => (draft.unpin = toggle(draft.unpin, h.id))}><Icon name="unlock" size={12} /></button>
                    {/if}
                  </span>
                {:else if !h.production && draft.unpin.includes(h.id)}
                  <button class="ghost tag" title={t("Garder épinglé production")} onclick={() => (draft.unpin = toggle(draft.unpin, h.id))}>{t("désépinglé")}</button>
                {:else if winrmUnsafe(h)}
                  <span class="muted small noteligible" title={t("Non éligible pour l'agent : {r}", { r: winrmUnsafe(h) ?? "" })}>{t("WinRM non sûr")}</span>
                {:else if !ok}
                  <span class="muted small" title={t("Seuls les hôtes SSH et WinRM peuvent être confiés à l'agent")}>{t("SSH/WinRM seulement")}</span>
                {:else if decoy}
                  <span class="tag warnt">{t("piège")}</span>
                {:else if viaGroup(h) && !draft.hosts.includes(h.id)}
                  <span class="muted small">{t("via étiquette/dossier")}</span>
                {/if}
              </div>
            {/each}
          </div>
          {#if allTags.length}
            <div class="chips"><span class="muted small lbl">{t("Étiquettes")}</span>
              {#each allTags as tg (tg)}<button class="chip" class:on={draft.tags.includes(tg)} onclick={() => (draft.tags = toggle(draft.tags, tg))}>#{tg}</button>{/each}
            </div>
          {/if}
          {#if app.inventory.folders.length}
            <div class="chips"><span class="muted small lbl">{t("Dossiers")}</span>
              {#each app.inventory.folders as f (f.id)}<button class="chip" class:on={draft.folders.includes(f.id)} onclick={() => (draft.folders = toggle(draft.folders, f.id))} title={folderPath(f.id)}><Icon name="folder" size={11} /> {f.name}</button>{/each}
            </div>
          {/if}
          <p class="muted small note">{t("Un nouvel hôte n'entre jamais seul dans le périmètre : il est résolu à l'enregistrement.")}</p>
        </section>

        <section class="card">
          <div class="sh"><h3>{t("Mode")}</h3></div>
          <div class="seg" role="radiogroup" aria-label={t("Mode")}>
            {#each MODES as m (m)}
              <button role="radio" aria-checked={draft.mode === m} class:on={draft.mode === m} title={modeHelp(m)} onclick={() => (draft.mode = m)}>{modeLabel(m)}</button>
            {/each}
          </div>
          <p class="muted small">{modeHelp(draft.mode)}</p>

          <div class="sh"><h3>{t("Liste blanche")}</h3><span class="grow"></span>
            <button class="ghost icon" title={t("Ajouter une règle")} onclick={addRule}><Icon name="plus" size={14} /></button></div>
          {#if draft.allowlist.length}
            <div class="rules">
              <div class="rl-head muted small"><span>{t("Commande")}</span><span title={t("Début de commande (jusqu'à une frontière de mot)")}>{t("Préfixe")}</span><span title={t("Commande qui modifie le système")}>{t("Écriture")}</span><span>{t("Interpréteur")}</span><span></span></div>
              {#each draft.allowlist as r, i (i)}
                <div class="rl-row">
                  <input class="mono" bind:value={r.pattern} placeholder="systemctl status" aria-label={t("Commande")} />
                  <input type="checkbox" bind:checked={r.prefix} aria-label={t("Préfixe")} />
                  <input type="checkbox" bind:checked={r.write} aria-label={t("Écriture")} />
                  <select bind:value={r.interpreter} aria-label={t("Interpréteur")}>
                    <option value={null}>{t("Tous")}</option><option value="raw">{t("Shell")}</option><option value="pwsh">pwsh</option><option value="powershell">PowerShell</option>
                  </select>
                  <button class="ghost icon" title={t("Supprimer")} onclick={() => (draft.allowlist = draft.allowlist.filter((_, j) => j !== i))}><Icon name="trash" size={13} /></button>
                </div>
              {/each}
            </div>
          {:else}
            <p class="muted small">{t("Aucune règle : toute commande est refusée ou soumise à approbation selon le mode.")}</p>
          {/if}
        </section>

        <section class="card">
          <div class="sh"><h3>{t("Limites")}</h3><span class="grow"></span>
            <button class="ghost" onclick={() => (draft.limits = defaultAgentLimits())} title={t("Valeurs par défaut")}><Icon name="refresh" size={13} /> {t("Défauts")}</button></div>
          <div class="limits">
            <label class="field" title={t("Toujours 1 : jamais tout le parc")}>{t("Hôtes par appel")}<input type="number" value={1} disabled /></label>
            <label class="field">{t("Appels / minute")}<input type="number" min="1" max="120" bind:value={draft.limits.callsPerMinute} /></label>
            <label class="field" title={t("Après masquage des secrets")}>{t("Sortie max (octets)")}<input type="number" min="1024" max="524288" step="1024" bind:value={draft.limits.maxOutputBytes} /></label>
            <label class="field">{t("Délai max (s)")}<input type="number" min="1" max="3600" bind:value={draft.limits.maxTimeoutSecs} /></label>
            <label class="field">{t("Bail max (min)")}<input type="number" min="1" max="480" bind:value={draft.limits.leaseMinutes} /></label>
            <label class="field">{t("Validité d'une demande (s)")}<input type="number" min="15" max="300" bind:value={draft.limits.approvalTtlSecs} /></label>
          </div>
          <label class="field">
            <span title={t("L'agent n'utilise que les identifiants de ce dossier du coffre")}>{t("Identifiants de l'agent (dossier du coffre)")}</span>
            <select bind:value={draft.credentialFolder}>
              <option value={null}>{t("Aucun (hôtes sans identifiant seulement)")}</option>
              {#each app.vaultFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}
            </select>
          </label>
        </section>

        <section class="card">
          <div class="sh"><h3>{t("Runbooks")}</h3></div>
          <label class="field">
            <span title={t("Empreintes « SHA256:… » des clés dont les runbooks signés sont acceptés")}>{t("Signataires approuvés")}</span>
            <textarea rows="2" bind:value={draft.signers} placeholder="SHA256:…" spellcheck="false"></textarea>
          </label>
          {#if runbooks?.runbooks.length}
            <span class="muted small">{t("Runbooks en lecture seule (sans approbation)")}</span>
            <div class="chips">
              {#each runbooks.runbooks as rb (rb.name)}
                <button class="chip" data-raw class:on={draft.readOnlyRunbooks.includes(rb.name)} title={rb.description}
                  onclick={() => (draft.readOnlyRunbooks = toggle(draft.readOnlyRunbooks, rb.name))}>{rb.name}</button>
              {/each}
            </div>
          {:else}
            <p class="muted small">{t("Aucun runbook signé importé.")}</p>
          {/if}
        </section>
      </div>

      {#if saveOutcome?.warnings.length}
        <div class="card warnings">
          {#each saveOutcome.warnings as w (w)}<p class="warn small"><Icon name="warning" size={13} /> <span data-raw>{w}</span></p>{/each}
        </div>
      {/if}
      <div class="row savebar">
        {#if policyMsg}<span class="muted small grow">{policyMsg}</span>{:else}<span class="grow"></span>{/if}
        <button onclick={loadDraft} title={t("Revenir à la politique enregistrée")}><Icon name="refresh" size={13} /> {t("Rétablir")}</button>
        <button class="primary" onclick={savePolicy} title={t("Mot de passe maître + second facteur (fort s'il en existe un)")}><Icon name="check" size={13} /> {t("Enregistrer…")}</button>
      </div>
    {:else if tab === "tokens"}
      <!-- ───────── Jetons ───────── -->
      {#if newToken}
        <div class="card once">
          <p class="warn"><Icon name="warning" size={14} /> <strong>{t("Copiez ce jeton maintenant : il ne sera plus jamais affiché.")}</strong></p>
          <div class="row tokrow">
            <code class="mono token">{newToken.token}</code>
            <button onclick={() => newToken && copy(newToken.token, "token")}><Icon name={copied === "token" ? "check" : "copy"} size={13} /> {copied === "token" ? t("Copié") : t("Copier")}</button>
          </div>
          <p class="muted small">{t("Placez-le dans un fichier lisible par vous seul (--token-file) ou dans la variable SHELLDECK_AGENT_TOKEN. Ne le collez jamais dans une conversation avec l'agent.")}</p>
          <div class="row"><span class="grow"></span><button class="primary" onclick={() => (newToken = null)}>{t("J'ai copié le jeton")}</button></div>
        </div>
      {/if}
      <section class="card stack">
        <div class="row create">
          <input class="grow" placeholder={t("Nom du jeton (ex. hermes)")} bind:value={tokenName} maxlength="64" onkeydown={(e) => e.key === "Enter" && createToken()} />
          <label class="row chk" title={t("Le jeton n'est accepté que depuis le premier exécutable qui l'utilise")}><input type="checkbox" bind:checked={tokenBind} /> {t("Lier à l'exécutable")}</label>
          <button class="primary" onclick={createToken} disabled={!tokenName.trim()}><Icon name="plus" size={13} /> {t("Créer…")}</button>
        </div>
        {#if tokens.length}
          <div class="toklist">
            {#each tokens as tk (tk.id)}
              <div class="tk" class:revoked={tk.revoked}>
                <Icon name="key" size={14} />
                <strong class="tn">{tk.name}</strong>
                <span class="tag mono" title={t("Empreinte")}>{tk.fingerprint}</span>
                <span class="muted small" title={t("Créé le {d}", { d: fmtTime(tk.created) })}>{t("utilisé {d}", { d: tk.lastUsed ? fmtTime(tk.lastUsed) : t("jamais") })}</span>
                <span class="muted small exe" title={tk.boundExe ?? ""}>{tk.bindExe ? (tk.boundExe ?? t("lié au premier exécutable")) : t("non lié")}</span>
                {#if tk.revoked}
                  <span class="tag bad" title={fmtTime(tk.revokedAt)}>{t("révoqué")}</span>
                {:else}
                  <button class="danger" onclick={() => revokeToken(tk)} title={t("Révocation immédiate, sans authentification")}><Icon name="close" size={12} /> {t("Révoquer")}</button>
                {/if}
              </div>
            {/each}
          </div>
        {:else}
          <p class="muted small">{t("Aucun jeton.")}</p>
        {/if}
      </section>
    {:else if tab === "mcp"}
      <!-- ───────── Configuration MCP ───────── -->
      <section class="card stack">
        <div class="seg">
          {#each MCP_CLIENTS as [c, label] (c)}
            <button class:on={mcpClient === c} onclick={() => (mcpClient = c)}>{label}</button>
          {/each}
        </div>
        {#if snippet}
          <p class="muted small">{t("À coller dans")} <code>{snippet.configFile}</code></p>
          {#if !snippet.found}<p class="warn small"><Icon name="warning" size={13} /> {t("Relais shelldeck-mcp introuvable à cet emplacement : vérifiez l'installation.")}</p>{/if}
          <div class="snip">
            <pre class="mono">{snippet.text}</pre>
            <button class="ghost icon copybtn" title={t("Copier")} onclick={() => snippet && copy(snippet.text, "snip")}><Icon name={copied === "snip" ? "check" : "copy"} size={14} /></button>
          </div>
          <p class="muted small">{t("L'extrait ne contient aucun jeton : remplacez le chemin du fichier de jeton par le vôtre. Guide complet : packaging/AGENT.md.")}</p>
        {:else}
          <p class="muted small">{t("Chargement…")}</p>
        {/if}
        {#if status}<p class="muted small">{t("Canal local")} : <code>{status.defaultEndpoint}</code></p>{/if}
      </section>
    {:else if tab === "runbooks"}
      <!-- ───────── Runbooks ───────── -->
      <section class="card stack">
        <div class="row wrap">
          {#if runbooks?.signer}
            <span class="muted small">{t("Signataire")}</span><code class="mono sig" title={runbooks.signer}>{runbooks.signer}</code>
            {#if runbooks.trusted}<span class="tag okt">{t("approuvé")}</span>
            {:else}<span class="tag warnt">{t("non approuvé")}</span>
              <button class="ghost" onclick={() => runbooks?.signer && approveSigner(runbooks.signer)}>{t("Approuver ce signataire…")}</button>{/if}
          {:else}
            <span class="muted small">{t("Aucun fichier de runbooks signé.")}</span>
          {/if}
          <span class="grow"></span>
          <button onclick={importRunbooks} title={t("Un fichier non signé ou altéré est refusé")}><Icon name="import" size={13} /> {t("Importer un fichier signé…")}</button>
        </div>
        {#if runbooks?.error}<p class="error small" data-raw>{runbooks.error}</p>{/if}
        {#each runbooks?.runbooks ?? [] as rb (rb.name)}
          <div class="rb">
            <div class="row">
              <strong>{rb.name}</strong>
              <span class="muted small">{interpLabel(rb.interpreter)} · {rb.timeoutSecs} s</span>
              {#if readOnlyPinned.has(rb.name)}<span class="tag okt" title={t("Exécuté sans approbation (nom et empreinte épinglés)")}>{t("lecture seule")}</span>
              {:else}<span class="tag" title={t("Chaque exécution demande une approbation")}>{t("approbation")}</span>{/if}
              <span class="grow"></span>
              <span class="mono small muted" title={rb.sha256}>{rb.sha256.slice(0, 12)}</span>
            </div>
            {#if rb.description}<p class="muted small" data-raw>{rb.description}</p>{/if}
            {#if rb.params.length}
              <div class="chips">{#each rb.params as pm (pm.name)}<span class="tag mono" data-raw title={pm.description}>{pm.name}: {pm.kind}</span>{/each}</div>
            {/if}
          </div>
        {/each}
      </section>
    {:else}
      <!-- ───────── Activité ───────── -->
      <section class="card stack">
        <div class="row">
          <span class="muted small grow">{t("En direct ; l'historique complet est dans l'audit.")}</span>
          <button class="ghost" onclick={openAudit}><Icon name="history" size={13} /> {t("Voir dans l'audit")}</button>
        </div>
        {#if activity.length}
          <div class="acts">
            {#each activity as ac (ac.id)}
              <div class="act">
                <span class="muted small when" title={fmtTime(ac.time)}>{fmtClock(ac.time)}</span>
                <span class="tag dec {ac.decision}">{decisionLabel(ac.decision)}</span>
                <span class="small who" title={ac.tokenFingerprint}>{ac.agent ?? "?"} · {ac.tool}{ac.host ? ` · ${ac.host}` : ""}</span>
                <code class="mono small what" title={ac.command ?? ""}>{ac.command ?? ""}</code>
                <span class="muted small res">{ac.exitCode !== null ? `${t("code")} ${ac.exitCode} · ` : ""}{ac.durationMs} ms{ac.approverFactor ? ` · ${ac.approverFactor}` : ""}</span>
              </div>
              {#if ac.reason}<div class="reason muted small" data-raw>{ac.reason}</div>{/if}
            {/each}
          </div>
        {:else}
          <p class="muted small">{t("Aucune activité.")}</p>
        {/if}
      </section>
    {/if}
  {/if}
</div>

{#if prompt}
  <FactorPrompt title={prompt.title} detail={prompt.detail} needMaster={prompt.needMaster} strong={prompt.strong}
    confirmLabel={prompt.label} onconfirm={prompt.run} oncancel={() => (prompt = null)} />
{/if}

<style>
  .page {
    padding: 18px 22px;
    max-width: 1100px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .card {
    padding: 12px 14px;
    min-width: 0;
  }
  h1 {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 18px;
    white-space: nowrap;
  }
  h2 {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 14px;
  }
  h3 {
    margin: 0;
  }
  p {
    margin: 0;
  }
  .warn {
    color: var(--warn);
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 10px;
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 12px;
    background: var(--bg-3);
    color: var(--text-2);
    white-space: nowrap;
  }
  .pill.on {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .pill.locked {
    color: var(--warn);
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: currentColor;
  }
  .stat {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 12px;
    color: var(--text-2);
    white-space: nowrap;
  }
  .stat.mode {
    max-width: 220px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kill {
    font-weight: 600;
    display: inline-flex;
    gap: 6px;
    align-items: center;
  }
  .bar button,
  .bar select {
    height: 32px;
  }
  .bar .icon {
    height: auto;
  }
  .banner-line {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .alerts {
    border-color: var(--danger);
    background: var(--danger-soft);
    display: flex;
    flex-direction: column;
    gap: 6px;
    color: var(--danger);
  }
  .alerts .row button {
    color: var(--text);
  }
  .alert {
    display: flex;
    gap: 8px;
    align-items: baseline;
    min-width: 0;
    color: var(--text);
  }
  .alert .msg {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
  }
  .when {
    white-space: nowrap;
  }
  .tag.bad {
    background: var(--danger-soft);
    color: var(--danger);
    white-space: nowrap;
  }
  .tag.warnt {
    background: rgba(227, 160, 8, 0.15);
    color: var(--warn);
  }
  .tag.okt {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .approvals {
    border-color: var(--warn);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .count {
    background: var(--warn);
    color: #000;
    border-radius: 999px;
    padding: 0 7px;
    font-size: 12px;
  }
  .appr {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg);
  }
  .appr.reinforced {
    border-color: var(--danger);
  }
  .meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 10px;
  }
  .meta .tag {
    display: inline-flex;
    gap: 4px;
    align-items: center;
    margin: 0;
  }
  .ttl {
    display: inline-flex;
    gap: 4px;
    align-items: center;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .ttl.late {
    color: var(--danger);
  }
  .cmd {
    margin: 0;
    padding: 8px 10px;
    background: var(--term-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 12.5px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    max-height: 320px;
    overflow: auto;
    user-select: text;
  }
  .ctl {
    background: var(--danger-soft);
    color: var(--danger);
    border: 1px solid var(--danger);
    border-radius: 3px;
    padding: 0 2px;
    margin: 0 1px;
    font-size: 11px;
  }
  .findings .tag {
    white-space: normal;
  }
  .findings {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .foot {
    flex-wrap: wrap;
  }
  .digest {
    font-size: 12px;
    display: inline-flex;
    gap: 6px;
    align-items: center;
    color: var(--text-2);
  }
  .empty {
    display: flex;
    gap: 12px;
    align-items: center;
  }
  .subnav {
    display: flex;
    gap: 4px;
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
  }
  .subnav button {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    display: inline-flex;
    gap: 6px;
    align-items: center;
    color: var(--text-2);
  }
  .subnav button.on {
    color: var(--text);
    border-bottom-color: var(--accent);
  }
  .dotw {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--warn);
  }
  .pending {
    display: flex;
    gap: 10px;
    align-items: center;
    flex-wrap: wrap;
    border-color: var(--warn);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
    gap: 12px;
  }
  .grid > .card {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sh {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 26px;
  }
  .hostlist {
    max-height: 260px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .hl-head,
  .hl-row {
    display: grid;
    grid-template-columns: 44px 40px minmax(0, 1fr) auto;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    min-height: 28px;
  }
  .hl-head {
    position: sticky;
    top: 0;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    grid-template-columns: 44px 40px minmax(0, 1fr);
  }
  .hl-row + .hl-row {
    border-top: 1px solid var(--border);
  }
  .hl-row.prod {
    opacity: 0.55;
  }
  .hl-row input[type="checkbox"] {
    justify-self: start;
    margin-left: 4px;
  }
  .hn {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .badges {
    display: inline-flex;
    gap: 2px;
    align-items: center;
  }
  .unpin {
    padding: 2px 4px;
  }
  .hl-row .tag {
    margin: 0;
    display: inline-flex;
    gap: 3px;
    align-items: center;
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    align-items: center;
  }
  .chips .lbl {
    margin-right: 4px;
  }
  .chip {
    padding: 2px 8px;
    font-size: 12px;
    border-radius: 999px;
    display: inline-flex;
    gap: 4px;
    align-items: center;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .chip.on {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
  }
  .note {
    margin-top: auto;
  }
  .seg {
    display: grid;
    grid-auto-columns: minmax(0, 1fr);
    grid-auto-flow: column;
    gap: 0;
  }
  .seg button {
    border-radius: 0;
    margin-left: -1px;
    white-space: normal;
    line-height: 1.25;
    padding: 6px 8px;
    font-size: 12.5px;
  }
  .seg button:first-child {
    border-radius: 6px 0 0 6px;
    margin-left: 0;
  }
  .seg button:last-child {
    border-radius: 0 6px 6px 0;
  }
  .seg button.on {
    background: var(--accent-soft);
    border-color: var(--accent);
    color: var(--accent);
    position: relative;
  }
  .rules {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rl-head,
  .rl-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 52px 58px 104px 30px;
    gap: 6px;
    align-items: center;
  }
  .rl-row input[type="checkbox"] {
    justify-self: center;
  }
  .rl-head span:nth-child(2),
  .rl-head span:nth-child(3) {
    text-align: center;
  }
  .rl-row input.mono,
  .rl-row select {
    height: 30px;
    box-sizing: border-box;
    width: 100%;
  }
  .limits {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    gap: 8px;
  }
  textarea {
    width: 100%;
    box-sizing: border-box;
  }
  .warnings {
    display: flex;
    flex-direction: column;
    gap: 4px;
    border-color: var(--warn);
  }
  .savebar {
    justify-content: flex-end;
  }
  .once {
    border-color: var(--warn);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .tokrow {
    min-width: 0;
  }
  .token {
    flex: 1;
    min-width: 0;
    padding: 6px 8px;
    background: var(--bg-3);
    border-radius: 6px;
    overflow-wrap: anywhere;
    user-select: all;
  }
  .create {
    flex-wrap: wrap;
    margin-bottom: 2px;
  }
  .create input.grow {
    min-width: 180px;
    height: 32px;
    box-sizing: border-box;
  }
  .chk {
    gap: 6px;
    font-size: 12px;
    color: var(--text-2);
    white-space: nowrap;
  }
  .toklist,
  .acts {
    display: flex;
    flex-direction: column;
  }
  .tk {
    display: grid;
    grid-template-columns: 16px minmax(60px, max-content) auto minmax(0, max-content) minmax(0, 1fr) auto;
    gap: 10px;
    align-items: center;
    padding: 6px 2px;
    border-top: 1px solid var(--border);
  }
  .tk > * {
    min-width: 0;
  }
  .tk .tag {
    margin: 0;
  }
  .tk.revoked {
    opacity: 0.6;
  }
  .tn,
  .exe {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tk .muted {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tag {
    white-space: nowrap;
  }
  .wrap {
    flex-wrap: wrap;
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .snip {
    position: relative;
    margin: 0;
  }
  .snip pre {
    margin: 0;
    padding: 10px 40px 10px 12px;
    background: var(--term-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 12px;
    overflow: auto;
    white-space: pre;
  }
  .copybtn {
    position: absolute;
    top: 6px;
    right: 6px;
  }
  .sig {
    font-size: 12px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
    max-width: 320px;
  }
  .rb {
    border-top: 1px solid var(--border);
    padding: 8px 0 4px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rb:first-of-type {
    margin-top: 0;
  }
  .act {
    display: grid;
    grid-template-columns: 70px 84px minmax(0, 0.8fr) minmax(0, 1.2fr) auto;
    gap: 10px;
    align-items: center;
    padding: 5px 2px;
    border-top: 1px solid var(--border);
  }
  .act .tag {
    margin: 0;
    text-align: center;
  }
  .who,
  .what,
  .res {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .reason {
    padding: 0 2px 5px 164px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dec.allowed,
  .dec.approved {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .dec.refused,
  .dec.rejected,
  .dec.failed {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .dec.expired {
    background: var(--bg-3);
    color: var(--text-2);
  }
  code {
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
  }
</style>
