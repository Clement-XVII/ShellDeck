<script lang="ts">
  import Icon from "./Icon.svelte";
  import SecretPicker from "./SecretPicker.svelte";
  import PasswordTools from "./PasswordTools.svelte";
  import { onMount } from "svelte";
  import { api, errMsg, isRemoteExec, normalizeHost, type Host, type MachineType, type SerialPortInfo, isNetworkDevice } from "./api";
  import { hostIcon, HOST_ICONS, app, folderPath, openLive, openSftp, openTerminal, refreshInventory } from "./state.svelte";
  import { deleteHost, external, openRdp, rdpMenu, systemRdpLabel } from "./actions.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  let { host = $bindable() }: { host: Host } = $props();

  let error = $state("");
  let saving = $state(false);
  let tagsText = $state(host.tags.join(", "));
  const isNew = $derived(!app.inventory.hosts.some((h) => h.id === host.id));
  const keys = $derived(app.credentials.filter((c) => c.kind === "sshKey"));
  const passwords = $derived(app.credentials.filter((c) => c.kind === "password"));
  /** Un paramètre avancé diffère des valeurs par défaut (affiché sur la section repliée). */
  const advancedSet = $derived(
    !!host.ssh.jumpHostId || (host.ssh.keepaliveSecs != null && host.ssh.keepaliveSecs !== 30) || !!host.ssh.extraOptions?.trim() ||
      (!!host.ssh.term && host.ssh.term !== "xterm-256color") || host.ssh.allowLegacyFallback ||
      host.ssh.allowUnauthenticatedExec || host.ssh.massKeyboardInteractive,
  );
  const jumpCandidates = $derived(app.inventory.hosts.filter((h) => h.id !== host.id && h.protocol === "ssh"));
  const folders = $derived(
    app.inventory.folders
      .map((f) => ({ id: f.id, label: folderPath(f.id) }))
      .sort((a, b) => a.label.localeCompare(b.label)),
  );

  const machineTypes: [MachineType, string][] = [
    ["unknown", "Générique"], ["windows", "Windows"], ["linux", "Linux"], ["ubuntu", "Ubuntu"],
    ["debian", "Debian"], ["cisco", "Cisco"], ["stormshield", "Stormshield"], ["network", "Équipement réseau"],
    ["serial", "Série"],
  ];

  const filesSet = $derived(
    !!host.files && (!!host.files.smbUser || host.files.ftpsPort != null || host.files.ftpsImplicit || !!host.files.nfsExport || host.files.nfsUid != null || host.files.nfsGid != null),
  );

  function numOrNull(v: string): number | null {
    const n = parseInt(v, 10);
    return Number.isFinite(n) ? n : null;
  }

  let serialPorts: SerialPortInfo[] = $state([]);
  async function loadSerialPorts() {
    serialPorts = await api.serialListPorts().catch(() => []);
  }
  onMount(() => {
    normalizeHost(host);
    if (host.protocol === "serial") loadSerialPorts();
  });
  $effect(() => {
    if (host.protocol === "serial" && !serialPorts.length) loadSerialPorts();
  });

  function presetPwsh() {
    host.ssh.mode = "command";
    host.ssh.command = "pwsh.exe -NoLogo";
  }

  let optError = $state("");
  let optOk = $state(false);
  async function checkOptions() {
    optOk = false;
    try {
      await api.sshOptionsCheck(host.ssh.extraOptions);
      optError = "";
      optOk = true;
    } catch (e) {
      optError = errMsg(e);
    }
  }
  let macBusy = $state(false);
  async function lookupMac() {
    macBusy = true;
    try {
      const m = await api.hostLookupMac(host.address);
      if (m) host.mac = m;
      else error = t("Adresse MAC introuvable : la machine doit être allumée et sur le même réseau local que ce poste.");
    } catch (e) {
      error = errMsg(e);
    } finally {
      macBusy = false;
    }
  }

  async function presetLegacy(veryOld = false) {
    if (veryOld && !(await confirm(
      t("Algorithmes très anciens"),
      t("Le préréglage « très ancien » active DH group1 (1024 bits) et 3DES, considérés comme cassables. À n'utiliser que si l'équipement ne propose rien d'autre. Continuer ?"),
      true,
      t("Activer"),
    ))) return;
    const preset = await api.sshOptionsCheck("", veryOld);
    const cur = host.ssh.extraOptions.trim();
    host.ssh.extraOptions = cur ? `${cur}\n${preset}` : preset;
    checkOptions();
  }

  async function wake() {
    try {
      await api.hostWake(host.id);
      await alertBox("Wake-on-LAN", t("Paquet magique envoyé à {mac}.", { mac: host.mac ?? "" }));
    } catch (e) {
      await alertBox(t("Réveil impossible"), errMsg(e));
    }
  }
  /** Étoile : enregistrée tout de suite pour un hôte existant. */
  async function toggleFav() {
    host.favorite = !host.favorite;
    if (isNew) return;
    const saved = app.inventory.hosts.find((h) => h.id === host.id);
    if (!saved) return;
    try {
      await api.hostSave({ ...($state.snapshot(saved) as Host), favorite: host.favorite });
      await refreshInventory();
    } catch (e) {
      error = errMsg(e);
    }
  }

  async function save(connectAfter = false) {
    error = "";
    saving = true;
    try {
      host.tags = tagsText.split(/[,;\s]+/).filter(Boolean);
      const saved = await api.hostSave($state.snapshot(host) as Host);
      await refreshInventory();
      host = normalizeHost(structuredClone(saved));
      if (connectAfter) openTerminal(saved.id);
    } catch (e) {
      error = errMsg(e);
    } finally {
      saving = false;
    }
  }
</script>

<div class="editor">
  <div class="head">
    <span class="mt"><Icon name={hostIcon(host)} size={22} /></span>
    <div class="grow">
      <h1 class="title">{host.name || (isNew ? t("Nouvel hôte") : host.address)}
        <button class="ghost icon star" class:on={host.favorite} title={host.favorite ? t("Retirer des favoris") : t("Ajouter aux favoris")} onclick={toggleFav}>
          <Icon name={host.favorite ? "star-fill" : "star"} size={17} /></button>
      </h1>
      <span class="muted small">{folderPath(host.folderId) || t("Racine")}</span>
    </div>
    {#if !isNew}
      <div class="quick">
        {#if host.protocol !== "serial"}
          <button class="ghost icon" title={host.mac ? t("Réveiller (Wake-on-LAN, {mac})", { mac: host.mac }) : t("Wake-on-LAN : adresse MAC à renseigner (Avancé)")} disabled={!host.mac} onclick={wake}><Icon name="power" size={15} /></button>
          <button title={host.webUrl ? t("Ouvrir {url}", { url: host.webUrl }) : t("Interface web (HTTPS)")} onclick={() => external(() => api.openWebUi(host.id, true, null))}><Icon name="globe" size={14} /> HTTPS</button>
          <button title={(host.rdpTarget ? t("Bureau à distance vers {target}", { target: host.rdpTarget }) : app.prefs.rdpClient === "system" ? systemRdpLabel() : t("Bureau à distance (intégré)")) + " — " + t("clic droit : autre client")}
            onclick={() => openRdp(host)} oncontextmenu={(e) => rdpMenu(e, host)}><Icon name="desktop" size={14} /> RDP</button>
        {/if}
        {#if isRemoteExec(host)}
          <button title={t("Supervision en direct et gestionnaire de tâches")} onclick={() => openLive(host.id)}><Icon name="activity" size={14} /> {t("Supervision")}</button>
        {/if}
        {#if host.protocol === "ssh"}
          <button title={t("Fichiers via SFTP")} onclick={() => openSftp(host.id)}><Icon name="files" size={14} /> SFTP</button>
        {/if}
        {#if !isNetworkDevice(host)}
          <button title={t("Partages Windows (SMB) : C$, D$, partages réseau. Utile quand SFTP n'est pas disponible.")} onclick={() => openSftp(host.id, "smb")}><Icon name="files" size={14} /> SMB</button>
        {/if}
        <button class="primary" title={t("Ouvrir un terminal")} onclick={() => openTerminal(host.id)}><Icon name="terminal" size={14} /> {t("Connecter")}</button>
      </div>
    {/if}
    <button class="ghost icon" title={t("Fermer (retour à la liste)")} onclick={() => (app.editing = null)}><Icon name="close" /></button>
  </div>

  {#if host.protocol === "telnet"}
    <div class="banner warn"><Icon name="warning" size={16} /> {t("Telnet ne chiffre rien : identifiants et commandes circulent en clair sur le réseau.")}</div>
  {/if}

  <div class="grid">
    <section class="card">
      <h3>{t("Général")}</h3>
      <label class="field">{t("Nom affiché")}<input bind:value={host.name} placeholder="PC-ACCUEIL-01" /></label>
      <div class="two">
        <label class="field">{t("Adresse / IP")}<input bind:value={host.address} placeholder="192.168.1.10 ou pc01.domaine.local" /></label>
        <label class="field small-field">{t("Protocole")}
          <select bind:value={host.protocol}>
            <option value="ssh">SSH</option><option value="telnet">Telnet</option>
            <option value="winrm">WinRM</option><option value="raw">{t("TCP brut")}</option><option value="serial">{t("Série")}</option>
          </select>
        </label>
        <label class="field small-field">{t("Port")}
          <input type="number" min="1" max="65535" value={host.port ?? ""}
            placeholder={host.protocol === "telnet" ? "23" : host.protocol === "ssh" ? "22" : host.protocol === "winrm" ? (host.winrm.https ? "5986" : "5985") : ""}
            oninput={(e) => (host.port = numOrNull((e.target as HTMLInputElement).value))} />
        </label>
      </div>
      <div class="two">
        <label class="field">{t("Dossier")}
          <select bind:value={host.folderId}>
            <option value={null}>{t("— Racine —")}</option>
            {#each folders as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
          </select>
        </label>
        <label class="field">{t("Type de machine")}
          <select bind:value={host.machineType}>
            {#each machineTypes as [v, l]}<option value={v}>{t(l)}</option>{/each}
          </select>
        </label>
      </div>
      <div class="field">
        <span>{t("Icône")}</span>
        <div class="icons">
          <button class="ic" class:on={!host.icon} title={t("Selon le type de machine")} onclick={() => (host.icon = "")}><Icon name={host.machineType} size={16} /></button>
          {#each HOST_ICONS as [id, label] (id)}
            <button class="ic" class:on={host.icon === id} title={t(label)} onclick={() => (host.icon = id)}><Icon name={id} size={16} /></button>
          {/each}
        </div>
      </div>
      <label class="field">{t("Tags (séparés par des virgules)")}<input bind:value={tagsText} placeholder="prod, critique" /></label>
      <label class="row fav" title={t("Confirmation renforcée avant les commandes dangereuses (shutdown, Restart-Computer, rm -rf, reload…)")}>
        <input type="checkbox" bind:checked={host.production} /> {t("Hôte de production (garde-fous)")}</label>
      {#if host.protocol !== "serial"}
        <div class="two">
          <label class="field" title={t("Si l'interface web n'est pas sur l'adresse de l'hôte en HTTPS : nom DNS, port, chemin. Ex. support.exemple.fr ou https://192.168.1.1:983")}>{t("Adresse web")}
            <input class="mono" bind:value={host.webUrl} placeholder="https://{host.address || t('hôte')}" /></label>
          <label class="field" title={t("Si le Bureau à distance n'est pas sur l'adresse de l'hôte : nom[:port]")}>{t("Cible RDP")}
            <input class="mono" bind:value={host.rdpTarget} placeholder="{host.address || t('hôte')}:3389" /></label>
        </div>
        <label class="field">{t("Adresse MAC (Wake-on-LAN)")}
          <div class="row">
            <input class="grow mono" placeholder="AA:BB:CC:DD:EE:FF" value={host.mac ?? ""}
              oninput={(e) => (host.mac = (e.target as HTMLInputElement).value.trim() || null)} />
            <button class="small-btn" disabled={!host.address.trim() || macBusy} onclick={lookupMac}
              title={t("Interroge la table ARP (machine allumée et sur le même réseau local)")}>{macBusy ? "…" : t("Détecter")}</button>
          </div>
        </label>
      {/if}
      <label class="field">{t("Notes")}<textarea rows="3" bind:value={host.notes}></textarea></label>
      <label class="field">{t("Lien de documentation / ticket")}<input class="mono" bind:value={host.docUrl} placeholder="https://wiki.lan/srv-01" /></label>
      <div class="field">
        <span>{t("Champs personnalisés (emplacement, baie, garantie…)")}</span>
        {#each Object.entries(host.custom) as [k, v] (k)}
          <div class="row">
            <input class="grow" value={k} onchange={(e) => { const n = (e.target as HTMLInputElement).value.trim(); const c = { ...host.custom }; delete c[k]; if (n) c[n] = v; host.custom = c; }} />
            <input class="grow" value={v} oninput={(e) => (host.custom = { ...host.custom, [k]: (e.target as HTMLInputElement).value })} />
            <button class="ghost icon danger" title={t("Retirer")} onclick={() => { const c = { ...host.custom }; delete c[k]; host.custom = c; }}><Icon name="trash" size={13} /></button>
          </div>
        {/each}
        <button class="small-btn" onclick={() => { let n = t("Champ"); let i = 1; while (host.custom[n]) n = `${t("Champ")} ${++i}`; host.custom = { ...host.custom, [n]: "" }; }}>
          <Icon name="plus" size={12} /> {t("Ajouter un champ")}</button>
      </div>
    </section>

    {#if host.protocol === "winrm"}
      <section class="card">
        <h3>WinRM</h3>
        <label class="field" title={t("Vide : votre compte Windows actuel (authentification unique Kerberos/NTLM)")}>{t("Utilisateur")}
          <input bind:value={host.username} placeholder={t("DOMAINE\\admin (vide = compte courant)")} /></label>
        {#if !app.vault.unlocked}
          <p class="muted small"><Icon name="lock" size={12} /> {t("Coffre verrouillé")}{#if host.passwordId} {t("(mot de passe associé conservé)")}{/if}.</p>
        {:else}
          <div class="field">{t("Mot de passe")}
            <PasswordTools id={host.passwordId}>
              <select bind:value={host.passwordId}>
                <option value={null}>{t("— Aucun —")}</option>
                {#each passwords as p (p.id)}<option value={p.id}>{p.name}{p.username ? ` (${p.username})` : ""}</option>{/each}
              </select>
            </PasswordTools>
          </div>
        {/if}
        <div class="two">
          <label class="field" title={t("Negotiate : Kerberos, sinon NTLM (recommandé). Basic : HTTPS obligatoire. CredSSP : délégation des identifiants (double saut), à activer sur les deux postes.")}>{t("Authentification")}
            <select bind:value={host.winrm.auth}>
              <option value="negotiate">{t("Negotiate (recommandé)")}</option>
              <option value="kerberos">Kerberos</option>
              <option value="basic">Basic</option>
              <option value="credssp">CredSSP</option>
            </select>
          </label>
          <label class="field" title={t("Point de terminaison PowerShell (ex. PowerShell.7). Vide : Windows PowerShell 5.1.")}>{t("Configuration")}
            <input class="mono" bind:value={host.winrm.configuration} placeholder={t("défaut")} /></label>
        </div>
        <label class="row" title={t("Port 5986. En HTTP (5985), Negotiate/Kerberos chiffrent déjà les échanges.")}><input type="checkbox" bind:checked={host.winrm.https} /> HTTPS</label>
        {#if host.winrm.https}
          <label class="row" title={t("Certificat auto-signé ou nom différent de l'adresse : la connexion reste chiffrée mais l'identité du poste n'est pas vérifiée.")}>
            <input type="checkbox" bind:checked={host.winrm.skipCertCheck} /> {t("Ignorer le certificat")}</label>
        {:else if host.winrm.auth === "basic"}
          <p class="muted small warnline"><Icon name="warning" size={12} /> {t("Basic en HTTP : mot de passe en clair, refusé par défaut par Windows.")}</p>
        {/if}
      </section>
    {/if}

    {#if host.protocol === "ssh"}
      <section class="card">
        <h3>{t("Authentification")}</h3>
        <label class="field">{t("Utilisateur")}<input bind:value={host.username} placeholder={t("DOMAINE\\admin ou admin")} /></label>
        {#if !app.vault.unlocked}
          <p class="muted small"><Icon name="lock" size={12} /> {t("Déverrouillez le coffre pour choisir une clé ou un mot de passe.")}
            {#if host.keyId || host.passwordId}{t("(Identifiants déjà associés : conservés.)")}{/if}</p>
        {:else}
          <label class="field">{t("Clé SSH (prioritaire)")}
            <select bind:value={host.keyId}>
              <option value={null}>{t("— Aucune —")}</option>
              {#each keys as k (k.id)}<option value={k.id}>{k.name} · {k.algorithm}</option>{/each}
            </select>
          </label>
          <div class="field">{t("Mot de passe de secours")}
            <PasswordTools id={host.passwordId}>
              <select bind:value={host.passwordId}>
                <option value={null}>{t("— Aucun (demander si nécessaire) —")}</option>
                {#each passwords as p (p.id)}<option value={p.id}>{p.name}{p.username ? ` (${p.username})` : ""}</option>{/each}
              </select>
            </PasswordTools>
          </div>
          <div class="field" title={t("Proposés en premier par le bouton clé du terminal (raccourci réglable dans Paramètres). Cochez un dossier du coffre pour proposer tous ses mots de passe. Saisie directe, sans presse-papiers.")}>
            <span>{t("Mots de passe à coller dans le terminal")}</span>
            {#if passwords.length}
              <SecretPicker bind:secretIds={host.pasteSecretIds} bind:folderIds={host.pasteFolderIds} />
            {:else}
              <span class="muted small">{t("Aucun mot de passe dans le coffre.")}</span>
            {/if}
          </div>
        {/if}

        <h3 class="mt16">{t("Session")}</h3>
        <label class="field" title={host.ssh.mode === "shell"
            ? t("Comme ssh utilisateur@machine : l'invite habituelle du serveur (cmd/PowerShell, bash, Switch#…). Le bon choix dans 99 % des cas.")
            : host.ssh.mode === "command"
              ? t("Commande lancée à la place du shell ; la session se ferme à sa fin. Ex. pwsh.exe -NoLogo, sudo -i, tmux attach || tmux, htop.")
              : t("Usage technique : service SSH nommé parlant un protocole machine (ex. netconf), sans invite.")}>{t("Que lancer à la connexion ?")}
          <select bind:value={host.ssh.mode}>
            <option value="shell">{t("Le shell habituel du serveur (recommandé)")}</option>
            <option value="command">{t("Une commande précise à la place du shell")}</option>
            <option value="subsystem">{t("Un service SSH spécialisé (avancé)")}</option>
          </select>
        </label>
        {#if host.ssh.mode === "command"}
          <div class="row">
            <label class="field grow">{t("Commande")}<input class="mono" bind:value={host.ssh.command} placeholder="pwsh.exe -NoLogo" /></label>
            <button class="small-btn self-end" onclick={presetPwsh} title={t("Console PowerShell 7")}>pwsh</button>
          </div>
        {:else if host.ssh.mode === "subsystem"}
          <label class="field">{t("Nom du service (subsystem)")}<input class="mono" bind:value={host.ssh.subsystem} placeholder="netconf" /></label>
        {/if}

        <details class="adv mt16">
          <summary>
            <Icon name="settings" size={13} /> {t("Paramètres avancés")}
            {#if advancedSet}<span class="badge">{t("personnalisés")}</span>{/if}
          </summary>
          <div class="advbody">
        <div class="two">
          <label class="field">{t("Hôte de rebond (jump host)")}
            <select bind:value={host.ssh.jumpHostId}>
              <option value={null}>{t("— Connexion directe —")}</option>
              {#each jumpCandidates as j (j.id)}<option value={j.id}>{j.name} ({j.address})</option>{/each}
            </select>
          </label>
          <label class="field small-field">Keep-alive (s)
            <input type="number" min="0" value={host.ssh.keepaliveSecs ?? ""} placeholder={t("0 = off")}
              oninput={(e) => (host.ssh.keepaliveSecs = numOrNull((e.target as HTMLInputElement).value))} />
          </label>
        </div>
        <label class="field">TERM<input class="mono" bind:value={host.ssh.term} placeholder="xterm-256color" /></label>

        <label class="field" title={t("Gérées : HostKeyAlgorithms, PubkeyAcceptedAlgorithms, KexAlgorithms, Ciphers, MACs (préfixes +, -, ^), ServerAliveInterval. Les algorithmes anciens ne sont activés que pour cet hôte.")}>{t("Options SSH (format OpenSSH)")}
          <textarea rows="3" class="mono" bind:value={host.ssh.extraOptions} oninput={() => (optError = "")}
            placeholder="-o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1"></textarea>
        </label>
        {#if optError}<p class="error small">{optError}</p>{/if}
        <div class="row">
          <button class="small-btn" onclick={() => presetLegacy(false)}>{t("Préréglage : ancien (Cisco, Stormshield…)")}</button>
          <button class="small-btn" onclick={() => presetLegacy(true)}>{t("Préréglage : très ancien…")}</button>
          <button class="small-btn" onclick={checkOptions}>{t("Vérifier")}</button>
          {#if optOk}<span class="small ok-text">{t("Options valides")}</span>{/if}
        </div>

          <label class="row small"><input type="checkbox" bind:checked={host.ssh.allowLegacyFallback} />
            {t("Autoriser les algorithmes anciens si la négociation échoue (repli automatique, signalé sur la session)")}</label>
          {#if host.ssh.allowLegacyFallback}
            <label class="row small indent"><input type="checkbox" bind:checked={host.ssh.allowVeryOldAlgorithms} />
              {t("… y compris très anciens (DH group1 1024 bits, 3DES) — dernier recours")}</label>
          {/if}
          <label class="row small"><input type="checkbox" bind:checked={host.ssh.allowUnauthenticatedExec} />
            {t("Actions de masse même si le serveur n'exige pas d'authentification SSH (méthode « none », ex. Cisco SG)")}</label>
          <label class="row small"><input type="checkbox" bind:checked={host.ssh.massKeyboardInteractive} />
            {t("Actions de masse : autoriser « keyboard-interactive » (risque de verrouillage de compte)")}</label>
          <label class="row small" title={t("Pour les équipements qui acceptent SSH sans authentification puis demandent Username: / Password: dans leur console (Cisco SG…). Réponse unique à chaque invite, jamais sur Telnet.")}>
            <input type="checkbox" bind:checked={host.ssh.cliLogin} />
            {t("Identification console automatique (Cisco SG…) avec l'utilisateur et le mot de passe de secours")}</label>
          {#if app.vault.unlocked}
            <label class="field">{t("Mot de passe « enable » (scripts CLI, sauvegarde de configuration)")}
              <select bind:value={host.ssh.enablePasswordId}>
                <option value={null}>{t("— Aucun —")}</option>
                {#each passwords as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
              </select>
            </label>
          {/if}
          </div>
        </details>

        <details class="adv">
          <summary>
            <Icon name="split-h" size={13} /> <span title={t("Tunnels -L et proxy SOCKS -D, actifs pendant la session terminal. Écoute sur la boucle locale sauf autorisation.")}>{t("Redirections de ports")}</span>
            {#if host.ssh.forwards.length}<span class="badge">{host.ssh.forwards.length}</span>{/if}
          </summary>
          <div class="advbody">
        {#each host.ssh.forwards as f, i}
          <div class="fwd">
            <select bind:value={f.kind}>
              <option value="local">{t("Locale (-L)")}</option>
              <option value="dynamic">SOCKS5 (-D)</option>
            </select>
            <input class="addr mono" placeholder="127.0.0.1" title={t("Adresse d'écoute locale (boucle locale par défaut)")}
              value={f.bindAddress ?? ""} oninput={(e) => (f.bindAddress = (e.target as HTMLInputElement).value.trim() || null)} />
            <input class="port" type="number" min="1" max="65535" placeholder={t("port local")} value={f.bindPort || ""}
              oninput={(e) => (f.bindPort = numOrNull((e.target as HTMLInputElement).value) ?? 0)} />
            {#if f.kind === "local"}
              <span class="muted">→</span>
              <input class="grow mono" placeholder={t("hôte vu du serveur")} bind:value={f.destHost} />
              <input class="port" type="number" min="1" max="65535" placeholder={t("port")} value={f.destPort ?? ""}
                oninput={(e) => (f.destPort = numOrNull((e.target as HTMLInputElement).value))} />
            {:else}
              <span class="grow muted small">{t("proxy SOCKS5 sur 127.0.0.1:{port}", { port: f.bindPort || "?" })}</span>
            {/if}
            <button class="ghost icon danger" title={t("Retirer")} onclick={() => host.ssh.forwards.splice(i, 1)}><Icon name="trash" size={14} /></button>
          </div>
          {#if f.bindAddress && !["127.0.0.1", "localhost", "::1"].includes(f.bindAddress)}
            <label class="row small warn-text indent"><input type="checkbox" bind:checked={f.allowNonLoopback} />
              {t("Autoriser l'écoute hors boucle locale ({addr}) : le tunnel sera accessible depuis le réseau", { addr: f.bindAddress })}</label>
          {/if}
        {/each}
        <button class="small-btn" onclick={() => host.ssh.forwards.push({ kind: "local", bindAddress: null, bindPort: 0, destHost: "127.0.0.1", destPort: null })}>
          <Icon name="plus" size={12} /> {t("Ajouter une redirection")}</button>
          </div>
        </details>
      </section>
    {:else if host.protocol !== "winrm"}
      <section class="card">
        {#if host.protocol === "serial"}
          <h3>{t("Port série")}</h3>
          <div class="two">
            <label class="field">{t("Port")}
              <select bind:value={host.serial.port}>
                <option value={null}>{t("— choisir —")}</option>
                {#each serialPorts as p (p.name)}<option value={p.name}>{p.name}{p.description ? ` — ${p.description}` : ""}</option>{/each}
                {#if host.serial.port && !serialPorts.some((p) => p.name === host.serial.port)}
                  <option value={host.serial.port}>{t("{port} (absent)", { port: host.serial.port })}</option>
                {/if}
              </select>
            </label>
            <button class="small-btn self-end" onclick={loadSerialPorts}><Icon name="refresh" size={12} /> {t("Détecter")}</button>
          </div>
          <div class="two">
            <label class="field">{t("Vitesse (bauds)")}
              <select bind:value={host.serial.baudRate}>
                {#each [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600] as b}<option value={b}>{b}</option>{/each}
              </select>
            </label>
            <label class="field small-field">{t("Bits de données")}
              <select bind:value={host.serial.dataBits}>{#each [5, 6, 7, 8] as b}<option value={b}>{b}</option>{/each}</select>
            </label>
          </div>
          <div class="two">
            <label class="field">{t("Parité")}
              <select bind:value={host.serial.parity}><option value="none">{t("Aucune")}</option><option value="even">{t("Paire")}</option><option value="odd">{t("Impaire")}</option></select>
            </label>
            <label class="field small-field">{t("Bits de stop")}
              <select bind:value={host.serial.stopBits}><option value={1}>1</option><option value={2}>2</option></select>
            </label>
            <label class="field">{t("Contrôle de flux")}
              <select bind:value={host.serial.flowControl}><option value="none">{t("Aucun")}</option><option value="software">XON/XOFF</option><option value="hardware">RTS/CTS</option></select>
            </label>
          </div>
        {:else}
          <h3>{host.protocol === "telnet" ? "Telnet" : t("TCP brut")}</h3>
          <p class="muted small">{host.protocol === "telnet"
            ? t("Négociation Telnet gérée (taille de fenêtre, type de terminal, écho).")
            : t("Octets transmis tels quels sur IP:port (le port est obligatoire).")}</p>
        {/if}
        <h3 class="mt16">{t("Terminal")}</h3>
        <label class="field">{t("Touche Entrée envoie")}
          <select bind:value={host.term.enter}>
            <option value="cr">{t("CR (\\r) — équipements réseau")}</option>
            <option value="lf">{t("LF (\\n) — Linux, Arduino « nouvelle ligne »")}</option>
            <option value="crlf">{t("CR+LF (\\r\\n) — protocoles texte, Arduino « les deux »")}</option>
          </select>
        </label>
        <label class="row fav"><input type="checkbox" bind:checked={host.term.localEcho} /> {t("Écho local (si l'équipement ne renvoie pas les caractères)")}</label>
      </section>
    {/if}
    {#if !isNetworkDevice(host)}
      <section class="card">
        <details class="adv flat">
          <summary>
            <Icon name="files" size={13} /> <span title={t("SMB utilise l'utilisateur et le mot de passe de l'hôte (vide = votre compte Windows). FTPS et NFS : réglages ci-dessous.")}>{t("Accès aux fichiers")}</span>
            {#if filesSet}<span class="badge">{t("personnalisés")}</span>{/if}
          </summary>
          <div class="advbody">
            <label class="field" title={t("Compte pour les partages SMB, avec le domaine si le poste n'est pas sur le domaine. Vide : utilisateur de la fiche. Le mot de passe est celui du coffre, sinon il est demandé.")}>{t("Utilisateur SMB")}
              <input class="mono" placeholder={host.username?.trim() || "DOMAINE\\utilisateur"} value={host.files.smbUser ?? ""}
                oninput={(e) => (host.files.smbUser = (e.target as HTMLInputElement).value.trim() || null)} />
            </label>
            <div class="two">
              <label class="field small-field" title={t("21 par défaut (TLS explicite), 990 en TLS implicite")}>{t("Port FTPS")}
                <input type="number" min="1" max="65535" placeholder={host.files.ftpsImplicit ? "990" : "21"} value={host.files.ftpsPort ?? ""}
                  oninput={(e) => (host.files.ftpsPort = numOrNull((e.target as HTMLInputElement).value))} />
              </label>
              <label class="row small" title={t("FTPS implicite : TLS dès la connexion (ancien mode, port 990)")}>
                <input type="checkbox" bind:checked={host.files.ftpsImplicit} /> {t("TLS implicite")}</label>
            </div>
            <div class="two">
              <label class="field" title={t("Vide : liste des exports du serveur")}>{t("Export NFS")}
                <input class="mono" placeholder="/srv/partage" value={host.files.nfsExport ?? ""}
                  oninput={(e) => (host.files.nfsExport = (e.target as HTMLInputElement).value.trim() || null)} />
              </label>
              <label class="field small-field" title={t("Identité NFS (AUTH_SYS) : doit avoir les droits sur l'export")}>UID
                <input type="number" min="0" placeholder="1000" value={host.files.nfsUid ?? ""}
                  oninput={(e) => (host.files.nfsUid = numOrNull((e.target as HTMLInputElement).value))} />
              </label>
              <label class="field small-field" title={t("Identité NFS (AUTH_SYS) : doit avoir les droits sur l'export")}>GID
                <input type="number" min="0" placeholder="1000" value={host.files.nfsGid ?? ""}
                  oninput={(e) => (host.files.nfsGid = numOrNull((e.target as HTMLInputElement).value))} />
              </label>
            </div>
          </div>
        </details>
      </section>
    {/if}
  </div>

  {#if error}<p class="error">{error}</p>{/if}
  <div class="actions">
    {#if !isNew}<button class="danger" onclick={() => deleteHost(host)}><Icon name="trash" size={14} /> {t("Supprimer")}</button>{/if}
    <span class="grow"></span>
    <button onclick={() => (app.editing = null)}>{t("Annuler")}</button>
    <button disabled={saving} onclick={() => save(false)}>{t("Enregistrer")}</button>
    <button class="primary" disabled={saving} onclick={() => save(true)}>{t("Enregistrer et connecter")}</button>
  </div>
</div>

<style>
  .editor {
    max-width: 1100px;
    margin: 0 auto;
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .title {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .star {
    color: var(--text-3);
  }
  .star.on {
    color: var(--warn);
  }
  .icons {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .ic {
    padding: 5px;
    line-height: 0;
    color: var(--text-2);
  }
  .ic.on {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--accent);
  }
  .quick {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .mt {
    width: 42px;
    height: 42px;
    border-radius: 10px;
    background: var(--bg-3);
    display: grid;
    place-items: center;
    color: var(--accent);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
    gap: 14px;
    align-items: start;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .two {
    display: flex;
    gap: 10px;
  }
  .two > .field {
    flex: 1;
  }
  /* Case à cocher placée à côté d’un champ : alignée sur la zone de saisie, pas sur le libellé. */
  .two > label.row {
    align-self: flex-end;
    min-height: 32px;
  }
  .two > .small-field {
    flex: 0 0 120px;
  }
  .fav {
    color: var(--text-2);
  }
  .ok-text {
    color: var(--ok);
  }
  .fwd {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .fwd .port {
    width: 90px;
  }
  .self-end {
    align-self: flex-end;
    margin-bottom: 2px;
  }
  .mt16 {
    margin-top: 8px;
  }
  .small-btn {
    align-self: flex-start;
    font-size: 12px;
    padding: 4px 10px;
  }
  .banner {
    display: flex;
    gap: 8px;
    align-items: center;
    padding: 9px 12px;
    border-radius: 8px;
  }
  .banner.warn {
    background: rgba(227, 160, 8, 0.12);
    color: var(--warn);
    border: 1px solid rgba(227, 160, 8, 0.4);
  }
  .actions {
    display: flex;
    gap: 8px;
  }
  .adv {
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-top: 10px;
  }
  .adv > summary {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    cursor: pointer;
    font-weight: 600;
    list-style: none;
  }
  .adv > summary::-webkit-details-marker {
    display: none;
  }
  .adv > summary::before {
    content: "▸";
    color: var(--text-3);
  }
  .adv[open] > summary::before {
    content: "▾";
  }
  .adv .badge {
    font-size: 10px;
    font-weight: 400;
    padding: 0 6px;
    border-radius: 8px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  /* Section repliable qui occupe toute une carte : pas de second cadre. */
  .adv.flat {
    border: none;
    margin-top: 0;
  }
  .adv.flat > summary {
    padding: 0 0 4px;
  }
  .adv.flat > .advbody {
    padding: 6px 0 0;
  }
  .advbody {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 4px 12px 12px;
  }
  .indent {
    padding-left: 22px;
  }
  .fwd .addr {
    width: 110px;
  }
  .warn-text {
    color: var(--warn);
  }
</style>
