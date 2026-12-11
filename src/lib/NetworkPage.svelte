<script lang="ts">
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import { api, errMsg, newHost, type DriftReport, type HostResult, type LocalSubnet, type MachineType } from "./api";
  import { app, HOST_ICONS, refreshInventory } from "./state.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { openMenu } from "./menu.svelte";
  import { t } from "./i18n.svelte";
  import { net, reclassifyAll, setContinuous, startPortScan, startSweep, stopPortScan, stopSweep } from "./net.svelte";

  let subnets: LocalSubnet[] = $state([]);
  let ouiInfo = $state("");
  let showOpts = $state(false);
  let sortKey = $state<"ip" | "type" | "vendor">("ip");

  const portPresets: [string, string][] = [
    ["Courants", "21,22,23,25,53,80,110,135,139,143,443,445,502,515,554,631,993,1433,3306,3389,5060,5900,5985,8080,8443,9100"],
    ["Windows", "22,135,139,445,3389,5985,5986"],
    ["Web", "80,443,8000,8080,8081,8443"],
    ["Industriel (Modbus, S7, DNP3, EtherNet/IP, MQTT, OPC UA)", "102,502,1883,4840,20000,44818"],
    ["Ports 1 à 1024", "1-1024"],
    ["Tous (1-65535)", "1-65535"],
  ];
  const kinds: [string, string][] = [
    ["windows", "Windows"], ["linux", "Linux / Unix"], ["network", "Équipement réseau"], ["printer", "Imprimante"],
    ["phone", "Téléphone IP"], ["camera", "Caméra IP"], ["plc", "Automate / industriel"], ["iot", "Objet connecté"],
    ["nas", "NAS"], ["virtual", "Machine virtuelle"],
  ];

  /** Ports demandés pendant le balayage (pour la mise en évidence et le filtre). */
  const wanted = $derived.by(() => {
    const out = new Set<number>();
    for (const part of (net.options.ports ?? "").split(/[ ,;]+/).filter(Boolean)) {
      const [a, b] = part.split("-").map(Number);
      if (a > 0 && (!b || b >= a)) for (let p = a; p <= (b || a) && p <= 65535 && out.size < 4096; p++) out.add(p);
    }
    return out;
  });
  let onlyWanted = $state(false);
  const shown = $derived(
    (sortKey === "ip"
      ? net.hosts
      : [...net.hosts].sort((a, b) =>
          sortKey === "type" ? a.estimate.label.localeCompare(b.estimate.label) : (a.vendor ?? "~").localeCompare(b.vendor ?? "~"),
        )
    ).filter((h) => !onlyWanted || !wanted.size || h.openPorts.some((p) => wanted.has(p.port))),
  );
  // Une même MAC derrière beaucoup d'IP = proxy ARP, routeur/pare-feu ou VM multi-adresses :
  // ces « hôtes » ne sont probablement pas des machines distinctes.
  const macCount = $derived(
    net.hosts.reduce((m, h) => (h.mac ? m.set(h.mac, (m.get(h.mac) ?? 0) + 1) : m), new Map<string, number>()),
  );
  const proxied = $derived(net.hosts.filter((h) => h.mac && (macCount.get(h.mac) ?? 0) > 2).length);
  const pct = $derived(net.progress.total ? Math.round((net.progress.done / net.progress.total) * 100) : 0);
  const scanPct = $derived(net.scan.progress.total ? Math.round((net.scan.progress.done / net.scan.progress.total) * 100) : 0);

  // Horloge pour le compte à rebours du balayage continu.
  let now = $state(Date.now());
  $effect(() => {
    const timer = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(timer);
  });
  const nextIn = $derived(net.continuous.nextAt ? Math.max(0, Math.round((net.continuous.nextAt - now) / 1000)) : null);
  const fmtTime = (ms: number) => new Date(ms).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  onMount(async () => {
    subnets = await api.netLocalSubnets().catch(() => []);
    if (!net.cidr && subnets.length) net.cidr = subnets[0].cidr;
    ouiInfo = await api.netOuiInfo().catch(() => "");
  });

  async function sweep() {
    try {
      const c = await api.netCheckRange(net.cidr);
      if (c.hosts > 4096) {
        await alertBox(t("Plage trop grande"), t("{cidr} contient {n} adresses : limitez-vous à un /20 (4096) au maximum.", { cidr: c.cidr, n: c.hosts }));
        return;
      }
      if (!c.private) {
        const ok = await confirm(
          t("Plage publique"),
          t("{cidr} n'est PAS une plage privée (RFC 1918). Scanner un réseau qui n'est pas sous votre responsabilité peut être illégal. Ne continuez que si ce réseau vous appartient ou si vous avez une autorisation écrite.", { cidr: c.cidr }),
          true,
          t("Je suis autorisé, scanner"),
        );
        if (!ok) return;
      } else if (!c.known) {
        const ok = await confirm(
          t("Nouvelle plage"),
          t("Première analyse de {cidr} ({n} adresses). Confirmez que ce réseau est sous votre responsabilité.", { cidr: c.cidr, n: c.hosts }),
          false,
          t("Scanner"),
        );
        if (!ok) return;
      }
      net.cidr = c.cidr;
      await startSweep(c.cidr, !c.private);
    } catch (e) {
      await alertBox(t("Balayage impossible"), errMsg(e));
    }
  }

  async function portScan(ip?: string) {
    if (ip) net.scan.ip = ip;
    if (!net.scan.ip) return;
    try {
      const c = await api.netCheckRange(net.scan.ip);
      if (!c.private && !(await confirm(t("Adresse publique"), t("{ip} n'est pas une adresse privée. Continuer uniquement si vous êtes autorisé à scanner cette machine.", { ip: net.scan.ip }), true, t("Je suis autorisé")))) return;
      await startPortScan();
    } catch (e) {
      await alertBox(t("Scan impossible"), errMsg(e));
    }
  }

  async function exportResults() {
    const picked = await api.pickPath("save", t("Exporter le balayage"), `scan-${net.cidr.replace(/[/.]/g, "_")}.csv`, [
      { name: t("CSV (Excel)"), extensions: ["csv"] },
      { name: "JSON", extensions: ["json"] },
    ]);
    if (!picked) return;
    try {
      await api.netExport(picked.token, $state.snapshot(net.hosts) as HostResult[]);
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }

  async function importOui() {
    const picked = await api.pickPath("open", t("Base OUI (oui.csv IEEE ou manuf Wireshark)"));
    if (!picked) return;
    try {
      ouiInfo = await api.netOuiImport(picked.token);
      await reclassifyAll();
    } catch (e) {
      await alertBox(t("Import OUI impossible"), errMsg(e));
    }
  }

  // ── Dérives (F10) ──
  let drift = $state<DriftReport | null>(null);
  let adding = $state(false);
  const unknownSet = $derived(new Set(drift?.unknown ?? []));
  async function compareInventory() {
    try {
      drift = await api.netDrift($state.snapshot(net.hosts) as HostResult[], net.cidr || null);
    } catch (e) {
      await alertBox(t("Comparaison impossible"), errMsg(e));
    }
  }
  function hostFromScan(h: HostResult) {
    const host = newHost(app.folderFilter);
    const map: Record<string, MachineType> = { windows: "windows", linux: "linux", network: "network" };
    host.address = h.ip;
    host.name = h.netbios || (h.hostname ? h.hostname.split(".")[0] : h.ip);
    host.machineType = map[h.estimate.kind] ?? "unknown";
    if (HOST_ICONS.some(([id]) => id === h.estimate.kind)) host.icon = h.estimate.kind;
    const has = (p: number) => h.openPorts.some((x) => x.port === p);
    host.protocol = has(22) ? "ssh" : has(5985) || has(5986) ? "winrm" : has(23) ? "telnet" : "ssh";
    if (host.protocol === "winrm" && !has(5985)) host.winrm.https = true;
    host.tags = ["scan"];
    host.mac = h.mac ?? null;
    host.notes = [h.vendor && t("Constructeur : {v}", { v: h.vendor }), h.mac && `MAC : ${h.mac}`, t("Estimation : {label} ({n} %)", { label: h.estimate.label, n: h.estimate.confidence })].filter(Boolean).join("\n");
    return host;
  }
  async function addAllUnknown() {
    if (!drift?.unknown.length) return;
    if (!(await confirm(t("Ajouter à l'inventaire"), t("Ajouter {n} appareil(s) inconnu(s) à l'inventaire (étiquette « scan ») ?", { n: drift.unknown.length }), false, t("Ajouter")))) return;
    adding = true;
    let n = 0;
    for (const ip of drift.unknown) {
      const h = net.hosts.find((x) => x.ip === ip);
      if (!h) continue;
      try {
        await api.hostSave(hostFromScan(h));
        n++;
      } catch {
        /* hôte ignoré */
      }
    }
    adding = false;
    await refreshInventory();
    await compareInventory();
    await alertBox(t("Inventaire"), t("{n} hôte(s) ajouté(s).", { n }));
  }
  // Référence de ports de l'hôte scanné (s'il est dans l'inventaire).
  const scanHost = $derived(app.inventory.hosts.find((h) => h.address.trim() === net.scan.ip.trim()));
  const scanOpen = $derived(net.scan.results.map((p) => p.port));
  const portNew = $derived(scanHost?.expectedPorts.length ? scanOpen.filter((p) => !scanHost!.expectedPorts.includes(p)) : []);
  const portClosed = $derived(scanHost?.expectedPorts.length && !net.scan.running ? scanHost.expectedPorts.filter((p) => !scanOpen.includes(p)) : []);
  async function saveBaseline() {
    if (!scanHost) return;
    await api.hostSetExpectedPorts(scanHost.id, scanOpen);
    await refreshInventory();
  }

  function addToInventory(h: HostResult) {
    const host = newHost(app.folderFilter);
    const map: Record<string, MachineType> = { windows: "windows", linux: "linux", network: "network" };
    host.address = h.ip;
    host.name = h.netbios || (h.hostname ? h.hostname.split(".")[0] : h.ip);
    host.machineType = map[h.estimate.kind] ?? "unknown";
    const has = (p: number) => h.openPorts.some((x) => x.port === p);
    host.protocol = has(22) ? "ssh" : has(5985) || has(5986) ? "winrm" : has(23) ? "telnet" : "ssh";
    if (host.protocol === "winrm" && !has(5985)) host.winrm.https = true;
    host.tags = ["scan"];
    host.mac = h.mac ?? null;
    host.notes = [h.vendor && t("Constructeur : {v}", { v: h.vendor }), h.mac && `MAC : ${h.mac}`, t("Estimation : {label} ({n} %)", { label: h.estimate.label, n: h.estimate.confidence })]
      .filter(Boolean)
      .join("\n");
    app.editing = host;
    app.page = "hosts";
  }

  function correctMenu(e: MouseEvent, h: HostResult) {
    if (!h.mac) return;
    openMenu(e, [
      ...kinds.map(([k, l]) => ({
        label: t(l),
        icon: k,
        action: async () => {
          await api.netCorrect(h.mac!, k);
          await reclassifyAll();
        },
      })),
      "sep" as const,
      { label: t("Retirer la correction"), icon: "close", action: async () => { await api.netCorrect(h.mac!, ""); await reclassifyAll(); } },
    ]);
  }
</script>

<div class="page">
  <div class="head">
    <div class="grow">
      <h1>{t("Moniteur réseau")}</h1>
      <span class="muted small">{t("Balayage ICMP (+ ARP et sondes TCP pour les postes protégés par pare-feu), noms, MAC, constructeur, services et estimation du type. À n'utiliser que sur des réseaux sous votre responsabilité.")}</span>
    </div>
  </div>

  <div class="card controls">
    <div class="row">
      <label class="field grow">{t("Plage (CIDR)")}
        <input class="mono" bind:value={net.cidr} placeholder="192.168.1.0/24" disabled={net.running}
          onkeydown={(e) => e.key === "Enter" && !net.running && sweep()} /></label>
      {#if subnets.length}
        <label class="field">{t("Réseaux locaux")}
          <select onchange={(e) => (net.cidr = (e.target as HTMLSelectElement).value)} disabled={net.running}>
            {#each subnets as s}<option value={s.cidr}>{s.cidr} ({s.interface})</option>{/each}
          </select></label>
      {/if}
      <label class="field ports-in" title={t("Vérifiés sur chaque machine pendant le balayage, en plus de la détection des services. Ex. 22,3389,8000-8010 (256 ports max).")}>{t("Ports à vérifier")}
        <input class="mono" bind:value={net.options.ports} placeholder="22,3389,443" disabled={net.running}
          onkeydown={(e) => e.key === "Enter" && !net.running && sweep()} /></label>
      <label class="row small self-end cont" title={t("Relance le balayage automatiquement et signale les machines qui apparaissent ou disparaissent")}>
        <input type="checkbox" checked={net.continuous.enabled} onchange={(e) => setContinuous((e.target as HTMLInputElement).checked)} />
        {t("Continu, toutes les")}
        <input type="number" class="sec" min="10" max="86400" bind:value={net.continuous.intervalSec} /> s
      </label>
      <button class="ghost self-end" onclick={() => (showOpts = !showOpts)}><Icon name="settings" size={14} /> {t("Options")}</button>
      {#if net.running}
        <button class="danger self-end" onclick={stopSweep}><Icon name="stop" size={14} /> {t("Arrêter")}</button>
      {:else}
        <button class="primary self-end" disabled={!net.cidr} onclick={sweep}><Icon name="radar" size={14} /> {t("Balayer")}</button>
      {/if}
    </div>
    {#if showOpts}
      <div class="row opts">
        <label class="field">{t("Délai ICMP (ms)")}<input type="number" min="100" max="5000" bind:value={net.options.timeoutMs} /></label>
        <label class="field">{t("Parallélisme")}<input type="number" min="1" max="256" bind:value={net.options.concurrency} /></label>
        <label class="row small"><input type="checkbox" bind:checked={net.options.tcpFallback} /> {t("Sonde TCP si pas de réponse ICMP")}</label>
        <label class="row small"><input type="checkbox" bind:checked={net.options.services} /> {t("Détection des services (ports caractéristiques, bannières)")}</label>
        <label class="row small"><input type="checkbox" bind:checked={net.options.resolveNames} /> {t("Résolution DNS inverse / NetBIOS")}</label>
      </div>
    {/if}
    {#if net.running || net.progress.total}
      <div class="progress"><div class="fill" style="width:{pct}%"></div></div>
      <div class="row small muted">
        <span class="grow">{net.running ? t("{done}/{total} adresses testées · {n} active(s)", { done: net.progress.done, total: net.progress.total, n: net.hosts.length }) : net.summary}
          {#if nextIn !== null && !net.running}<span> · {t("prochain balayage dans {n} s", { n: nextIn })}</span>
            <button class="ghost small" onclick={() => setContinuous(false)}>{t("Arrêter le mode continu")}</button>{/if}
          {#if proxied}<span class="warn-text"> {t("· dont {n} adresse(s) répondant avec une MAC partagée (proxy ARP / routeur / VM multi-IP probable)", { n: proxied })}</span>{/if}</span>
        {#if net.hosts.length && !net.running}
          <button class="ghost small" onclick={exportResults}><Icon name="download" size={13} /> {t("Exporter CSV/JSON")}</button>
        {/if}
      </div>
    {/if}
  </div>

  {#if net.hosts.length && !net.running}
    <div class="card drift">
      <div class="row">
        <strong class="grow">{t("Comparaison avec l'inventaire")}</strong>
        <button onclick={compareInventory}><Icon name="search" size={14} /> {t("Comparer")}</button>
        {#if drift?.unknown.length}<button class="primary" disabled={adding} onclick={addAllUnknown}><Icon name="plus" size={14} /> {t("Ajouter les {n} inconnu(s)", { n: drift.unknown.length })}</button>{/if}
      </div>
      {#if drift}
        <div class="small">
          <span class:warn-text={drift.unknown.length}>{t("{n} appareil(s) inconnu(s)", { n: drift.unknown.length })}</span> ·
          <span class:warn-text={drift.macChanged.length}>{t("{n} changement(s) de MAC", { n: drift.macChanged.length })}</span> ·
          <span>{t("{n} hôte(s) de l'inventaire absent(s) du balayage", { n: drift.missing.length })}</span>
        </div>
        {#each drift.macChanged as [ip, a, b]}
          <div class="small warn-text">⚠ {ip} : MAC {a} → {b} {t("(matériel remplacé, conflit d'adresse ou usurpation ARP ?)")}</div>
        {/each}
        {#each drift.macOnSeveralIps as [mac, ips]}
          <div class="small muted">{t("{mac} répond pour {ips}", { mac, ips: ips.join(t(" et ")) })}</div>
        {/each}
        {#if drift.missing.length}<div class="small muted">{t("Absents :")} {drift.missing.slice(0, 20).join(", ")}{drift.missing.length > 20 ? "…" : ""}</div>{/if}
      {/if}
    </div>
  {/if}

  {#if net.hosts.length}
    <div class="card tablewrap">
      <table class="list">
        <thead>
          <tr>
            <th></th>
            <th><button class="ghost th" onclick={() => (sortKey = "ip")}>IP</button></th>
            <th>{t("Nom")}</th>
            <th>MAC</th>
            <th><button class="ghost th" onclick={() => (sortKey = "vendor")}>{t("Constructeur")}</button></th>
            <th class="num">TTL</th>
            <th class="num">{t("Latence")}</th>
            <th>{t("Ports")}{#if wanted.size}<label class="onlyw" title={t("N'afficher que les machines dont un des ports demandés est ouvert")}><input type="checkbox" bind:checked={onlyWanted} /> {[...wanted].slice(0, 4).join(",")}{wanted.size > 4 ? "…" : ""}</label>{/if}</th>
            <th><button class="ghost th" onclick={() => (sortKey = "type")}>{t("Type estimé")}</button></th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {#each shown as h (h.ip)}
            {@const seen = net.continuous.seen[h.ip]}
            <tr class:pending={!h.complete} class:missing={seen?.missing}>
              <td class="ticon"><Icon name={h.estimate.kind} size={16} /></td>
              <td class="mono">{h.ip}{#if unknownSet.has(h.ip)}<span class="tagm new" title={t("Absent de l'inventaire")}>{t("inconnu")}</span>{/if}
                {#if seen?.missing}<span class="tagm gone" title={t("Ne répond plus depuis le balayage de {time}", { time: fmtTime(seen.last) })}>{t("absent")}</span>
                {:else if seen?.isNew}<span class="tagm new" title={t("Apparu à {time}", { time: fmtTime(seen.first) })}>{t("nouveau")}</span>{/if}</td>
              <td class="ellipsis" title={[h.hostname, h.netbios && `NetBIOS ${h.netbios}`, h.workgroup && t("groupe {name}", { name: h.workgroup })].filter(Boolean).join(" · ")}>
                {h.hostname ?? h.netbios ?? ""}</td>
              <td class="mono small nowrap">{h.mac ?? ""}
                {#if h.mac && (macCount.get(h.mac) ?? 0) > 1}
                  <span class="shared" title={t("Cette adresse MAC répond pour {n} IP : proxy ARP, routeur/pare-feu ou machine multi-adresses.", { n: macCount.get(h.mac) ?? 0 })}>×{macCount.get(h.mac)}</span>
                {/if}</td>
              <td class="ellipsis small">{h.vendor ?? ""}</td>
              <td class="num">{h.ttl ?? ""}</td>
              <td class="num small">{h.latencyMs != null ? `${h.latencyMs.toFixed(0)} ms` : ""}</td>
              <td class="small ports" title={h.openPorts.map((p) => `${p.port}/${p.service}${p.banner ? " — " + p.banner : ""}`).join("\n")}>
                {#each h.openPorts as p, i (p.port)}<span class:hit={wanted.has(p.port)}>{p.port}</span>{i < h.openPorts.length - 1 ? ", " : ""}{/each}
                {#if h.aliveBy !== "icmp"}<span class="muted">({h.aliveBy})</span>{/if}
              </td>
              <td title={h.estimate.reasons.join("\n")}>
                <span class="est">{t(h.estimate.label)}</span>
                {#if h.estimate.confidence}<span class="conf" class:low={h.estimate.confidence < 50}>{h.estimate.confidence} %</span>{/if}
              </td>
              <td class="actions">
                <button class="ghost icon" title={t("Ajouter à l'arborescence")} onclick={() => addToInventory(h)}><Icon name="plus" size={14} /></button>
                <button class="ghost icon" title={t("Scanner les ports")} onclick={() => portScan(h.ip)}><Icon name="search" size={14} /></button>
                <button class="ghost icon" title={h.mac ? t("Corriger le type (mémorisé pour cette MAC et ce constructeur)") : t("Correction impossible sans adresse MAC")}
                  disabled={!h.mac} onclick={(e) => correctMenu(e, h)}><Icon name="edit" size={14} /></button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if net.continuous.log.length}
    <div class="card changes">
      <div class="row"><h3 class="grow">{t("Changements détectés (balayage continu)")}</h3>
        <button class="ghost small" onclick={() => (net.continuous.log = [])}>{t("Effacer")}</button></div>
      {#each net.continuous.log.slice(0, 50) as c (c.at + c.ip + c.kind)}
        <div class="chg small">
          <span class="muted mono">{fmtTime(c.at)}</span>
          <span class="tagm {c.kind === 'disparu' ? 'gone' : 'new'}">{t(c.kind)}</span>
          <span class="mono">{c.ip}</span>
          <span class="muted ellipsis">{c.label}</span>
        </div>
      {/each}
    </div>
  {/if}

  <div class="cols">
    <div class="card scan">
      <h3>{t("Scan de ports TCP")}</h3>
      <div class="row">
        <label class="field grow">{t("Adresse IP")}<input class="mono" bind:value={net.scan.ip} placeholder="192.168.1.10" disabled={net.scan.running} /></label>
        <label class="field grow">{t("Ports")}
          <select onchange={(e) => (net.scan.spec = (e.target as HTMLSelectElement).value)} disabled={net.scan.running}>
            {#each portPresets as [l, s]}<option value={s} selected={net.scan.spec === s}>{t(l)}</option>{/each}
          </select></label>
      </div>
      <input class="mono" bind:value={net.scan.spec} disabled={net.scan.running} placeholder="22,80,8000-8100" />
      <div class="row">
        <label class="field">{t("Délai (ms)")}<input type="number" min="100" max="10000" bind:value={net.scan.timeoutMs} /></label>
        <label class="field">{t("Parallélisme")}<input type="number" min="1" max="1000" bind:value={net.scan.concurrency} /></label>
        <label class="row small self-end"><input type="checkbox" bind:checked={net.scan.banner} /> {t("Bannières")}</label>
        <span class="grow"></span>
        {#if net.scan.running}
          <button class="danger self-end" onclick={stopPortScan}><Icon name="stop" size={14} /> {t("Arrêter")}</button>
        {:else}
          <button class="primary self-end" disabled={!net.scan.ip} onclick={() => portScan()}><Icon name="search" size={14} /> {t("Scanner")}</button>
        {/if}
      </div>
      {#if net.scan.running || net.scan.summary}
        <div class="progress"><div class="fill" style="width:{scanPct}%"></div></div>
        <p class="small muted">{net.scan.running ? `${net.scan.progress.done}/${net.scan.progress.total}` : net.scan.summary}</p>
      {/if}
      {#each net.scan.results as p (p.port)}
        <div class="prow"><span class="mono port">{p.port}</span><span class="svc">{p.service}</span><span class="mono small grow ellipsis">{p.banner ?? ""}</span></div>
      {/each}
      {#if scanHost && !net.scan.running && net.scan.summary}
        <div class="small">
          {#if scanHost.expectedPorts.length}
            {#if portNew.length || portClosed.length}
              {#if portNew.length}<div class="warn-text">{t("⚠ Nouveaux ports ouverts sur {name} : {list}", { name: scanHost.name, list: portNew.join(", ") })}</div>{/if}
              {#if portClosed.length}<div class="warn-text">{t("⚠ Ports attendus fermés : {list}", { list: portClosed.join(", ") })}</div>{/if}
            {:else}
              <div class="ok-text">{t("Conforme à la référence de {name} ({list}).", { name: scanHost.name, list: scanHost.expectedPorts.join(", ") })}</div>
            {/if}
          {/if}
          <button class="ghost small" onclick={saveBaseline}>{t("Enregistrer ces ports comme référence de {name}", { name: scanHost.name })}</button>
        </div>
      {/if}
      <p class="muted small">{t("Scan « connect » (sans privilèges). Le scan SYN exigerait Npcap et des droits administrateur.")}</p>
    </div>

    <div class="card">
      <h3>{t("Base constructeurs (OUI)")}</h3>
      <p class="small">{t("À quoi ça sert ? Les 6 premiers caractères d'une adresse MAC identifient le fabricant de la carte réseau (ex.")} <span class="mono">00:1B:21</span> = Intel, <span class="mono">BC:24:11</span> = Proxmox). {t("Cette base remplit la colonne")}
        <strong>{t("Constructeur")}</strong> {t("et aide à deviner le type (imprimante HP, caméra Hikvision, switch Cisco, VM…).")}</p>
      <p class="small">{t("Base actuelle : {info}. Elle est", { info: ouiInfo })} <strong>{t("déjà incluse")}</strong> {t(": rien à faire, importez seulement une version plus récente du fichier IEEE (")}<span class="mono">standards-oui.ieee.org/oui/oui.csv</span>) {t("ou le fichier")} <span class="mono">manuf</span>
        {t("de Wireshark si des constructeurs récents manquent.")}</p>
      <p class="muted small"><Icon name="warning" size={11} /> {t("L'adresse MAC (donc le constructeur) n'est visible que pour les machines du")}
        <strong>{t("même réseau local")}</strong> {t("que ce poste : derrière un routeur, la colonne reste vide.")}</p>
      <button onclick={importOui}><Icon name="import" size={14} /> {t("Mettre à jour la base OUI…")}</button>
      <p class="muted small">{t("Les estimations sont des suggestions : corrigez-les avec")} <Icon name="edit" size={11} />{t(", la correction est mémorisée (par adresse MAC et par constructeur) et prioritaire lors des balayages suivants.")}</p>
    </div>
  </div>
</div>

<style>
  .drift {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .ok-text {
    color: var(--ok);
  }
  .cont .sec {
    width: 64px;
    padding: 2px 4px;
  }
  tr.missing td {
    opacity: 0.45;
  }
  .tagm {
    display: inline-block;
    margin-left: 6px;
    padding: 0 6px;
    border-radius: 8px;
    font-size: 10px;
    font-family: inherit;
  }
  .tagm.new {
    background: rgba(63, 185, 80, 0.15);
    color: var(--ok);
  }
  .tagm.gone {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .changes {
    display: flex;
    flex-direction: column;
    gap: 2px;
    max-height: 260px;
    overflow: auto;
  }
  .chg {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .page {
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .head {
    display: flex;
    gap: 8px;
  }
  .controls {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .opts {
    flex-wrap: wrap;
    gap: 14px;
  }
  .opts input[type="number"] {
    width: 100px;
  }
  .self-end {
    align-self: flex-end;
  }
  .progress {
    height: 5px;
    background: var(--bg-3);
    border-radius: 3px;
    overflow: hidden;
  }
  .fill {
    height: 100%;
    background: var(--accent);
    transition: width 0.2s;
  }
  .tablewrap {
    padding: 0;
    overflow: auto;
    max-height: 55vh;
  }
  tr.pending td {
    opacity: 0.65;
  }
  .ticon {
    color: var(--accent);
    width: 24px;
  }
  .num {
    text-align: right;
  }
  .ellipsis {
    max-width: 200px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ports .hit {
    color: var(--ok);
    font-weight: 700;
  }
  .onlyw {
    display: inline-flex;
    gap: 4px;
    align-items: center;
    margin-left: 8px;
    font-weight: 400;
    font-size: 11px;
  }
  .ports-in input {
    width: 150px;
  }
  .ports {
    max-width: 200px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .nowrap {
    white-space: nowrap;
  }
  .shared {
    font-size: 10px;
    margin-left: 4px;
    padding: 0 4px;
    border-radius: 4px;
    color: var(--warn);
    background: rgba(227, 160, 8, 0.15);
  }
  .warn-text {
    color: var(--warn);
  }
  .est {
    white-space: nowrap;
  }
  .conf {
    font-size: 11px;
    margin-left: 6px;
    color: var(--ok);
  }
  .conf.low {
    color: var(--warn);
  }
  .actions {
    white-space: nowrap;
    text-align: right;
  }
  .th {
    padding: 0;
    font-weight: 500;
    color: var(--text-3);
  }
  .cols {
    display: grid;
    grid-template-columns: 3fr 2fr;
    gap: 14px;
    align-items: start;
  }
  .scan,
  .cols > .card {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .prow {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 3px 0;
    border-bottom: 1px solid var(--border);
  }
  .port {
    width: 56px;
    color: var(--accent);
  }
  .svc {
    width: 110px;
    color: var(--text-2);
  }
  p {
    margin: 0;
  }
</style>
