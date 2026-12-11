<script lang="ts">
  // Découverte du parc depuis Active Directory : OU → dossiers, ordinateurs → hôtes.
  import Icon from "./Icon.svelte";
  import { api, errMsg, newHost, type Host, type MachineType } from "./api";
  import { app, refreshInventory, goHome } from "./state.svelte";
  import { ask } from "./dialogs.svelte";
  import { runCapture } from "./mass.svelte";
  import { parseMarked } from "./winscripts";
  import { probeHosts } from "./status.svelte";
  import { t } from "./i18n.svelte";

  interface AdComputer {
    name: string; dns: string; os: string; osVersion: string; ou: string; description: string;
    lastLogon: string | null; disabled: boolean; managedBy: string;
  }

  const close = () => (app.adOpen = false);

  // ── Source ──
  let source = $state<"local" | "ssh">("local");
  let viaHost = $state("");
  let server = $state("");
  let base = $state("");
  let credId = $state("");
  const sshHosts = $derived(app.inventory.hosts.filter((h) => h.protocol === "ssh").sort((a, b) => a.name.localeCompare(b.name)));
  const passwords = $derived(app.credentials.filter((c) => c.kind === "password"));
  $effect(() => {
    if (!viaHost) viaHost = sshHosts.find((h) => /(^|[-_])(ad|dc)\d*([-_]|$)/i.test(h.name))?.id ?? sshHosts[0]?.id ?? "";
  });

  // ── Résultat ──
  let busy = $state(false);
  let error = $state("");
  let domain = $state("");
  let computers = $state<AdComputer[]>([]);
  let picked = $state<Set<string>>(new Set());
  let hideDisabled = $state(true);
  let staleDays = $state(90);
  let filter = $state("");

  const known = $derived(new Set(app.inventory.hosts.flatMap((h) => [h.name.toLowerCase(), h.address.toLowerCase()])));
  const isKnown = (c: AdComputer) => known.has(c.name.toLowerCase()) || (!!c.dns && known.has(c.dns.toLowerCase()));
  const stale = (c: AdComputer) => !!staleDays && (!c.lastLogon || Date.now() - new Date(c.lastLogon).getTime() > staleDays * 86_400_000);
  const shown = $derived(
    computers
      .filter((c) => !hideDisabled || !c.disabled)
      .filter((c) => !staleDays || !stale(c))
      .filter((c) => (c.name + " " + c.os + " " + c.ou + " " + c.description).toLowerCase().includes(filter.toLowerCase())),
  );
  const byOu = $derived.by(() => {
    const m = new Map<string, AdComputer[]>();
    for (const c of shown) {
      if (!m.has(c.ou)) m.set(c.ou, []);
      m.get(c.ou)!.push(c);
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  });
  let openOu = $state<Record<string, boolean>>({});

  async function read() {
    error = "";
    busy = true;
    try {
      let out: string;
      if (source === "local") {
        if (credId && !app.vault.unlocked && !(await ask<boolean>({ kind: "unlock" }))) return;
        out = await api.adQueryLocal(server, base, credId || null);
      } else {
        if (!viaHost) throw new Error(t("choisissez un hôte SSH (contrôleur de domaine ou serveur membre)"));
        const h = app.inventory.hosts.find((x) => x.id === viaHost);
        if ((h?.keyId || h?.passwordId) && !app.vault.unlocked && !(await ask<boolean>({ kind: "unlock" }))) return;
        const r = await runCapture(viaHost, { kind: "command", interpreter: "powershell", script: await api.adScript(server, base), timeoutSecs: 180 });
        const err = r.output.split("@@ERR@@")[1];
        if (err) throw new Error(err.trim());
        out = r.output;
        if (!out.includes("@@SD@@")) throw new Error(r.error ?? (r.output.trim().slice(-300) || t("aucune réponse")));
      }
      const v = parseMarked<{ domain: string; computers: AdComputer[] | AdComputer }>(out);
      if (!v) throw new Error(t("réponse illisible"));
      domain = v.domain;
      computers = (Array.isArray(v.computers) ? v.computers : v.computers ? [v.computers] : []).sort((a, b) => a.name.localeCompare(b.name));
      rootName ||= domain.split(".")[0].toUpperCase();
      picked = new Set(computers.filter((c) => !isKnown(c) && !c.disabled && !stale(c)).map((c) => c.name));
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  function toggle(names: string[], on: boolean) {
    const s = new Set(picked);
    names.forEach((n) => (on ? s.add(n) : s.delete(n)));
    picked = s;
  }

  // ── Import ──
  let rootName = $state("");
  let byOuFolders = $state(true);
  let proto = $state<"winrm" | "ssh">("winrm");
  let username = $state("");
  let keyId = $state<string | null>(null);
  let passwordId = $state<string | null>(null);
  let report = $state("");
  let importedIds = $state<string[]>([]);

  /** Dossier `parent/…/nom`, créé au besoin. */
  async function ensureFolder(parentId: string | null, name: string): Promise<string> {
    const f = app.inventory.folders.find((x) => x.parentId === parentId && x.name.toLowerCase() === name.toLowerCase());
    if (f) return f.id;
    const saved = await api.folderSave({ id: crypto.randomUUID(), name, parentId });
    app.inventory.folders.push(saved);
    return saved.id;
  }

  async function doImport() {
    const list = shown.filter((c) => picked.has(c.name) && !isKnown(c));
    if (!list.length) return;
    busy = true;
    error = "";
    const ids: string[] = [];
    try {
      const root = rootName.trim() ? await ensureFolder(null, rootName.trim()) : null;
      for (const c of list) {
        let folderId = root;
        if (byOuFolders) for (const part of c.ou.split("/").filter(Boolean)) folderId = await ensureFolder(folderId, part);
        const h: Host = newHost(folderId);
        h.name = c.name;
        h.address = c.dns || c.name;
        const isWin = /windows/i.test(c.os);
        h.machineType = (isWin ? "windows" : /linux|ubuntu|debian/i.test(c.os) ? "linux" : "unknown") as MachineType;
        h.icon = /server/i.test(c.os) ? "server" : isWin ? "unknown" : "";
        h.protocol = proto;
        h.username = username.trim() || null;
        h.keyId = proto === "ssh" ? keyId : null;
        h.passwordId = passwordId;
        h.tags = ["ad"];
        h.notes = [c.description, c.os && `${c.os} ${c.osVersion}`.trim(), c.managedBy && t("Géré par : {name}", { name: c.managedBy })].filter(Boolean).join("\n");
        if (c.os) h.custom = { OS: `${c.os} ${c.osVersion}`.trim() };
        const saved = await api.hostSave(h);
        ids.push(saved.id);
      }
      await refreshInventory();
      importedIds = ids;
      report = rootName.trim()
        ? t("{n} ordinateur(s) importé(s) dans « {root} ». Vérification de la disponibilité en cours…", { n: ids.length, root: rootName.trim() })
        : t("{n} ordinateur(s) importé(s). Vérification de la disponibilité en cours…", { n: ids.length });
      probeHosts(ids);
    } catch (e) {
      error = errMsg(e);
      if (ids.length) await refreshInventory();
    } finally {
      busy = false;
    }
  }

  function collect() {
    app.selection = [...importedIds];
    app.page = "mass";
    goHome();
    app.editing = null;
    close();
  }

  const fmtDate = (s: string | null) => (s ? new Date(s).toLocaleDateString("fr-FR") : t("jamais"));
  const toImport = $derived(shown.filter((c) => picked.has(c.name) && !isKnown(c)).length);
</script>

<div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && close()}>
  <div class="modal card" role="dialog" aria-modal="true">
    <div class="row head">
      <h2 class="grow"><Icon name="server" size={18} /> {t("Importer depuis Active Directory")}</h2>
      <button class="ghost icon" title={t("Fermer")} onclick={close}><Icon name="close" /></button>
    </div>

    <div class="src">
      <label class="field" title={t("Ce poste interroge l'annuaire en LDAP (domaine du poste, ou serveur + identifiants). Via un hôte SSH : la requête s'exécute sur un contrôleur de domaine ou un serveur membre, avec le compte de connexion SSH.")}>{t("Source")}
        <select bind:value={source}>
          <option value="local">{t("Ce poste (LDAP)")}</option>
          <option value="ssh">{t("Via un hôte SSH (contrôleur de domaine…)")}</option>
        </select></label>
      {#if source === "ssh"}
        <label class="field">{t("Hôte")}
          <select bind:value={viaHost}>{#each sshHosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}</select></label>
      {/if}
      <label class="field" title={t("Vide = domaine du poste (ou de l'hôte SSH). Sinon : nom DNS du domaine ou d'un contrôleur, ex. ccneb.local")}>{t("Domaine / contrôleur")}
        <input class="mono" bind:value={server} placeholder="ccneb.local" /></label>
      <label class="field" title={t("Vide = tout le domaine. Ex. OU=Postes,DC=ccneb,DC=local")}>{t("Base (facultatif)")}
        <input class="mono" bind:value={base} placeholder="OU=Parc,DC=…" /></label>
      {#if source === "local"}
        <label class="field" title={t("Compte du domaine (entrée « mot de passe » du coffre avec DOMAINE\\utilisateur). Vide = compte Windows actuel.")}>{t("Identifiant")}
          <select bind:value={credId}>
            <option value="">{t("Compte actuel")}</option>
            {#each passwords as p (p.id)}<option value={p.id}>{p.name}{p.username ? ` (${p.username})` : ""}</option>{/each}
          </select></label>
      {/if}
      <button class="primary self-end" disabled={busy} onclick={read}><Icon name="refresh" size={14} /> {busy && !computers.length ? t("Lecture…") : t("Lire l'annuaire")}</button>
    </div>

    {#if error}<p class="error">{error}</p>{/if}

    {#if computers.length}
      <div class="row filters">
        <strong>{domain}</strong>
        <span class="muted small">{t("{n} ordinateur(s) · {shown} affiché(s)", { n: computers.length, shown: shown.length })}</span>
        <span class="grow"></span>
        <input placeholder={t("Filtrer (nom, OS, OU)…")} bind:value={filter} />
        <label class="row small"><input type="checkbox" bind:checked={hideDisabled} /> {t("Masquer les désactivés")}</label>
        <label class="row small" title={t("Masque les comptes sans connexion depuis N jours (0 = tous)")}>{t("Actifs depuis")}
          <input type="number" class="days" min="0" bind:value={staleDays} /> {t("j")}</label>
      </div>
      <div class="tree">
        {#each byOu as [ou, list] (ou)}
          {@const isOpen = !!openOu[ou] || !!filter}
          {@const selectable = list.filter((c) => !isKnown(c))}
          {@const n = selectable.filter((c) => picked.has(c.name)).length}
          <div class="ou">
            <button class="ghost icon" onclick={() => (openOu[ou] = !openOu[ou])}><Icon name={isOpen ? "chevron-down" : "chevron-right"} size={12} /></button>
            <input type="checkbox" checked={!!selectable.length && n === selectable.length} indeterminate={n > 0 && n < selectable.length}
              disabled={!selectable.length} onchange={() => toggle(selectable.map((c) => c.name), n < selectable.length)} />
            <Icon name="folder" size={14} /> <span class="grow">{ou || t("(racine)")}</span>
            <span class="muted small">{n}/{list.length}</span>
          </div>
          {#if isOpen}
            {#each list as c (c.name)}
              {@const already = isKnown(c)}
              <label class="pc" class:dim={already || c.disabled}>
                <input type="checkbox" checked={picked.has(c.name)} disabled={already} onchange={() => toggle([c.name], !picked.has(c.name))} />
                <Icon name={/server/i.test(c.os) ? "server" : "unknown"} size={14} />
                <span class="name">{c.name}</span>
                <span class="muted small ellipsis">{c.os}</span>
                <span class="grow"></span>
                {#if already}<span class="tag">{t("déjà présent")}</span>{/if}
                {#if c.disabled}<span class="tag">{t("désactivé")}</span>{/if}
                <span class="muted small" title={t("Dernière connexion du compte ordinateur")}>{fmtDate(c.lastLogon)}</span>
              </label>
            {/each}
          {/if}
        {/each}
      </div>

      <div class="opts">
        <label class="field">{t("Dossier racine")}<input bind:value={rootName} placeholder="CCNEB" /></label>
        <label class="row small self-end"><input type="checkbox" bind:checked={byOuFolders} /> {t("Un dossier par OU")}</label>
        <label class="field" title={t("WinRM : actif par défaut sur les serveurs Windows du domaine. SSH : OpenSSH Server requis sur les postes.")}>{t("Protocole")}
          <select bind:value={proto}><option value="winrm">WinRM</option><option value="ssh">SSH</option></select></label>
        <label class="field" title={proto === "winrm" ? t("Vide : votre compte Windows actuel") : ""}>{t("Utilisateur")}<input bind:value={username} placeholder={proto === "winrm" ? t("vide = compte courant") : "DOMAINE\admin"} /></label>
        {#if app.vault.unlocked}
          {#if proto === "ssh"}<label class="field">{t("Clé")}
            <select bind:value={keyId}><option value={null}>—</option>{#each app.credentials.filter((c) => c.kind === "sshKey") as k (k.id)}<option value={k.id}>{k.name}</option>{/each}</select></label>{/if}
          <label class="field">{t("Mot de passe")}
            <select bind:value={passwordId}><option value={null}>—</option>{#each passwords as p (p.id)}<option value={p.id}>{p.name}</option>{/each}</select></label>
        {/if}
      </div>
      {#if report}
        <div class="report row">
          <span class="grow">{report}</span>
          <button onclick={collect} title={t("Sélectionne les ordinateurs importés dans Actions de masse (onglet Parc : collecte matériel / logiciel)")}><Icon name="layers" size={13} /> {t("Actions de masse")}</button>
        </div>
      {/if}
      <div class="row">
        <span class="grow"></span>
        <button onclick={close}>{t("Fermer")}</button>
        <button class="primary" disabled={busy || !toImport} onclick={doImport}><Icon name="import" size={14} /> {t("Importer {n} ordinateur(s)", { n: toImport })}</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
    z-index: 50;
  }
  .modal {
    width: min(1000px, 94vw);
    max-height: 90vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
    box-shadow: var(--shadow);
  }
  .head h2 {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .src,
  .opts {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: flex-end;
  }
  .src .field,
  .opts .field {
    flex: 1 1 170px;
  }
  .self-end {
    align-self: flex-end;
  }
  .filters {
    flex-wrap: wrap;
    gap: 10px;
  }
  .days {
    width: 64px;
  }
  .tree {
    max-height: 45vh;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 4px;
  }
  .ou {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
    padding: 2px 4px;
  }
  .pc {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 2px 4px 2px 46px;
    border-radius: 6px;
    min-width: 0;
  }
  .pc:hover {
    background: var(--bg-hover);
  }
  .pc.dim {
    opacity: 0.55;
  }
  .name {
    font-weight: 600;
  }
  .ellipsis {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }
  .tag {
    font-size: 10px;
    padding: 0 6px;
    border-radius: 8px;
    background: var(--bg-3);
  }
  .report {
    background: var(--accent-soft);
    padding: 10px 12px;
    border-radius: 8px;
  }
</style>
