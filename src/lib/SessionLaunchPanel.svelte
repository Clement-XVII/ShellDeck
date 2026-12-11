<script lang="ts">
  // Lancer un programme dans la session de l'utilisateur connecté.
  // Windows : tâche planifiée éphémère au nom de l'utilisateur, démarrée puis supprimée.
  // Linux : session graphique active (loginctl), systemd-run --user, sinon sudo -u + setsid.
  import { writeText } from "@tauri-apps/plugin-clipboard-manager";
  import { invoke } from "@tauri-apps/api/core";
  import Icon from "./Icon.svelte";
  import { errMsg, isRemoteExec, type Host, type Interpreter } from "./api";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { runCapture, startJob } from "./mass.svelte";
  import { t } from "./i18n.svelte";
  import { LIST_APPS_SCRIPT, launchScript, parseAppList, type LaunchKind, type LaunchOptions, type UserApp } from "./winscripts";

  let {
    selected,
    trustUnknown,
    ensureVault,
    live = null,
  }: {
    selected: Host[];
    trustUnknown: boolean;
    ensureVault: () => Promise<boolean>;
    /** Vue de supervision : exécution sur sa connexion, résultat affiché ici. */
    live?: { id: string; windows: boolean } | null;
  } = $props();

  interface LinuxScript { script: string; command: string }
  interface ExecResult { exitCode: number | null; output: string }
  const LINUX_TYPES = ["linux", "ubuntu", "debian"];

  const targets = $derived(selected.filter((h) => isRemoteExec(h)));
  const isLinux = (h: Host) => (live ? !live.windows : h.protocol === "ssh" && LINUX_TYPES.includes(h.machineType));
  const linTargets = $derived(targets.filter(isLinux));
  const winTargets = $derived(targets.filter((h) => !isLinux(h)));
  const onlyLinux = $derived(linTargets.length > 0 && winTargets.length === 0);

  let kind = $state<LaunchKind>("app");
  let target = $state("");
  let args = $state("");
  let workDir = $state("");
  let userMode = $state<"console" | "all" | "named">("console");
  let userName = $state("");
  let elevated = $state(false);
  let busy = $state(false);
  let result = $state<{ ok: boolean; text: string } | null>(null);

  $effect(() => {
    if (onlyLinux && kind === "app") kind = "cmd";
  });

  // Liste des applications (Windows) lue sur un poste de référence.
  let refHost = $state("");
  let apps = $state<UserApp[]>([]);
  let users = $state<string[]>([]);
  let loading = $state(false);
  let appFilter = $state("");
  let appKey = $state("");
  const picked = $derived(apps.find((a) => a.k + "|" + a.t === appKey) ?? null);
  const shownApps = $derived(
    apps.filter((a) => (a.n + " " + a.s).toLowerCase().includes(appFilter.toLowerCase())).slice(0, 500),
  );
  $effect(() => {
    if (!winTargets.some((h) => h.id === refHost)) refHost = winTargets[0]?.id ?? "";
  });

  /** Exécution sur la connexion de la vue de supervision. */
  function liveExec(interpreter: Interpreter, script: string, timeoutSecs: number, label: string): Promise<ExecResult> {
    return invoke<ExecResult>("live_exec", { id: live!.id, interpreter, script, timeoutSecs, label });
  }

  async function loadApps() {
    if (!refHost || !(await ensureVault())) return;
    loading = true;
    try {
      // Délai large : la lecture des applications du Store est lente, et plus encore via un VPN.
      const r = live
        ? await liveExec("powershell", LIST_APPS_SCRIPT, 300, "liste des applications").then((x) => ({ output: x.output, error: null as string | null }))
        : await runCapture(refHost, { kind: "command", interpreter: "powershell", script: LIST_APPS_SCRIPT, timeoutSecs: 300 }, trustUnknown);
      const parsed = parseAppList(r.output);
      if (!parsed) throw new Error(r.error ?? (r.output.trim().slice(-400) || t("réponse illisible")));
      apps = parsed.apps;
      users = parsed.users;
      if (!apps.some((a) => a.k + "|" + a.t === appKey)) appKey = "";
    } catch (e) {
      await alertBox(t("Liste des applications"), errMsg(e));
    } finally {
      loading = false;
    }
  }

  const opts = $derived<LaunchOptions>({
    kind, app: picked, target, args, workDir, elevated,
    user: userMode === "named" ? userName.trim() : userMode,
  });
  /** Postes Linux concernés (pas de liste d'applications sous Linux). */
  const linRun = $derived(kind === "app" ? [] : linTargets);
  const runCount = $derived(winTargets.length + linRun.length);
  const ready = $derived(
    runCount > 0 && (kind === "app" ? !!picked : !!target.trim()) && (userMode !== "named" || !!userName.trim()),
  );
  const what = $derived(kind === "app" ? (picked?.n ?? "") : target.trim());

  function linuxScript(): Promise<LinuxScript> {
    return invoke<LinuxScript>("live_linux_launch_script", {
      options: { kind, target, args, workDir, user: opts.user },
    });
  }

  async function copyScript() {
    try {
      const parts: string[] = [];
      if (winTargets.length) parts.push(launchScript(opts));
      if (linRun.length) parts.push((await linuxScript()).script);
      await writeText(parts.join("\n\n# ─────────\n\n"));
    } catch (e) {
      await alertBox(t("Lancer dans la session utilisateur"), errMsg(e));
    }
  }

  async function launch() {
    if (!ready || !(await ensureVault())) return;
    const who = userMode === "all" ? t("tous les utilisateurs connectés") : userMode === "named" ? userName.trim() : t("l'utilisateur de la console");
    if (!(await confirm(t("Lancer dans la session utilisateur"), t("Lancer « {what} » pour {who} sur {n} poste(s) ?", { what, who, n: runCount }), false, t("Lancer")))) return;
    busy = true;
    result = null;
    try {
      const lin = linRun.length ? await linuxScript() : null;
      if (live) {
        const r = live.windows
          ? await liveExec("powershell", launchScript(opts), 180, `lancement : ${what}`)
          : await liveExec("raw", lin!.command, 180, `lancement : ${what}`);
        result = { ok: r.exitCode === 0, text: r.output || (r.exitCode === 0 ? t("Lancé.") : t("échec (code {c})", { c: r.exitCode ?? "?" })) };
        return;
      }
      const label = `${t("Session utilisateur")} : ${what}`;
      if (winTargets.length) await startJob(label, winTargets.map((h) => h.id), { kind: "command", interpreter: "powershell", script: launchScript(opts), timeoutSecs: 180 }, trustUnknown);
      if (lin) await startJob(`${label} (Linux)`, linRun.map((h) => h.id), { kind: "command", interpreter: "raw", script: lin.command, timeoutSecs: 180 }, trustUnknown);
    } catch (e) {
      if (live) result = { ok: false, text: errMsg(e) };
      else await alertBox(t("Lancer dans la session utilisateur"), errMsg(e));
    } finally {
      busy = false;
    }
  }

  const placeholder = $derived(
    onlyLinux
      ? kind === "exe" ? "/usr/bin/firefox" : kind === "cmd" ? "gnome-text-editor /tmp/info.txt" : "https://intranet.lan  ou  /home/user/doc.pdf"
      : kind === "exe" ? "C:\\Program Files\\Appli\\appli.exe" : kind === "cmd" ? "notepad C:\\temp\\info.txt" : "https://intranet.lan  ou  \\\\serveur\\partage\\doc.pdf",
  );
</script>

<div class="card form">
  <div class="row kinds">
    {#if winTargets.length}
      <label class="row" title={t("Raccourcis du menu Démarrer (tous les utilisateurs ou l'utilisateur), applications du Store et alias winget")}>
        <input type="radio" name="lk" checked={kind === "app"} onchange={() => (kind = "app")} /> {t("Application")}</label>
    {/if}
    <label class="row" title={onlyLinux ? t("Chemin d'un exécutable sur le poste") : t("Chemin d'un .exe sur le poste")}><input type="radio" name="lk" checked={kind === "exe"} onchange={() => (kind = "exe")} /> {t("Programme")}</label>
    <label class="row" title={onlyLinux ? t("Ligne de commande exécutée par sh dans la session graphique") : t("Ligne de commande exécutée par cmd.exe dans la session")}><input type="radio" name="lk" checked={kind === "cmd"} onchange={() => (kind = "cmd")} /> {t("Commande")}</label>
    <label class="row" title={onlyLinux ? t("Fichier ou URL ouvert avec l'application associée (xdg-open)") : t("Fichier, dossier ou URL ouvert avec l'application associée")}><input type="radio" name="lk" checked={kind === "open"} onchange={() => (kind = "open")} /> {t("Fichier / URL")}</label>
    {#if linTargets.length && winTargets.length}
      <span class="muted small" title={t("Session graphique active des postes Linux (systemd-run, sinon sudo -u + setsid)")}><Icon name="linux" size={12} /> {t("{w} Windows · {l} Linux", { w: winTargets.length, l: linTargets.length })}{kind === "app" ? " · " + t("Linux ignorés") : ""}</span>
    {/if}
  </div>

  {#if kind === "app"}
    <div class="row">
      <select class="grow" bind:value={refHost} title={t("Poste sur lequel lire la liste des applications")}>
        {#each winTargets as h (h.id)}<option value={h.id}>{h.name}</option>{:else}<option value="">{t("— aucune cible SSH —")}</option>{/each}
      </select>
      <button disabled={!refHost || loading} onclick={loadApps}><Icon name="refresh" size={13} /> {loading ? t("Lecture…") : apps.length ? t("Recharger") : t("Lire les applications")}</button>
    </div>
    {#if apps.length}
      <input placeholder={t("Filtrer les {n} applications…", { n: apps.length })} bind:value={appFilter} />
      <select size="8" bind:value={appKey} class="applist">
        {#each shownApps as a (a.k + "|" + a.t)}<option value={a.k + "|" + a.t}>{a.n} · {a.s}</option>{/each}
      </select>
    {/if}
  {:else}
    <input class="mono" bind:value={target} {placeholder} />
  {/if}

  {#if kind !== "open"}
    <div class="row">
      {#if kind !== "cmd"}<input class="grow mono" bind:value={args} placeholder={t("Arguments (facultatif)")} title={onlyLinux ? t("Ajoutés à la ligne de commande, interprétés par le shell de la session") : t("Ajoutés aux arguments du raccourci. Ignorés pour les applications du Store.")} />{/if}
      <input class="grow mono" bind:value={workDir} placeholder={t("Dossier de travail (facultatif)")} />
    </div>
  {/if}

  <div class="row">
    <select bind:value={userMode} title={onlyLinux ? t("Session graphique locale (loginctl) ; les sessions SSH et l'écran de connexion sont ignorés") : ""}>
      <option value="console">{onlyLinux ? t("Session graphique active") : t("Utilisateur de la console")}</option>
      <option value="all">{t("Tous les utilisateurs connectés")}</option>
      <option value="named">{t("Utilisateur précis…")}</option>
    </select>
    {#if userMode === "named"}
      <input class="grow" list="sd-users" bind:value={userName} placeholder={onlyLinux ? t("utilisateur") : "DOMAINE\\utilisateur"} />
      <datalist id="sd-users">{#each users as u}<option value={u}></option>{/each}</datalist>
    {/if}
    {#if winTargets.length}
      <label class="row small" title={t("Droits les plus élevés de l'utilisateur (sans effet si l'utilisateur n'est pas administrateur)")}><input type="checkbox" bind:checked={elevated} /> {t("Élevé")}</label>
    {/if}
    <span class="grow"></span>
    <button class="ghost icon" title={onlyLinux ? t("Copier le script shell généré") : t("Copier le script PowerShell généré")} disabled={!ready} onclick={copyScript}><Icon name="copy" size={14} /></button>
    <button class="primary" disabled={!ready || busy} onclick={launch}
      title={onlyLinux
        ? t("Session graphique de l'utilisateur : systemd-run --user, sinon sudo -u + setsid (root ou sudo sans mot de passe requis pour un autre utilisateur)")
        : t("Tâche planifiée éphémère au nom de l'utilisateur (compte administrateur requis)")}><Icon name="play" size={14} /> {live ? t("Lancer") : t("Lancer sur {n} poste(s)", { n: runCount })}</button>
  </div>

  {#if result}
    <pre class="mono small result" class:bad={!result.ok}>{result.text}</pre>
  {/if}
</div>

<style>
  .form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .kinds {
    gap: 14px;
    flex-wrap: wrap;
  }
  .applist {
    width: 100%;
    font-size: 13px;
  }
  .result {
    margin: 0;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 160px;
    overflow: auto;
    color: var(--text-2);
  }
  .result.bad {
    color: var(--danger);
  }
</style>
