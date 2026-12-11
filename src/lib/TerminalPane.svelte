<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { Terminal, type ITheme } from "@xterm/xterm";
  import { FitAddon } from "@xterm/addon-fit";
  import { SearchAddon } from "@xterm/addon-search";
  import { WebglAddon } from "@xterm/addon-webgl";
  import "@xterm/xterm/css/xterm.css";
  import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";
  import { api, Channel, errMsg, isCoreError, type SessionEvent } from "./api";
  import { app, displayName, hostById, isLocalPseudo, keepSessions, linkedSecretIds, goHome } from "./state.svelte";
  import { ask, confirm, withConnectPrompts } from "./dialogs.svelte";
  import { dangerous, strongConfirm } from "./guard";
  import { openMenu, type MenuItem } from "./menu.svelte";
  import Icon from "./Icon.svelte";
  import { registerTerm, termState } from "./termreg.svelte";
  import { t } from "./i18n.svelte";
  import { comboLabel, matchesCombo } from "./shortcuts";

  let {
    hostId,
    visible,
    focused,
    broadcast = false,
    tabBroadcast = false,
    onfocus,
    onsplit,
    onclose,
    onbroadcast,
    ontogglebroadcast,
    register,
    attachId,
    onsession,
    ondetach,
    broadcastCount = 1,
    paneId,
    deferred = false,
  }: {
    hostId: string;
    visible: boolean;
    focused: boolean;
    broadcast?: boolean;
    /** Diffusion active dans l'onglet (ce panneau peut en être exclu). */
    tabBroadcast?: boolean;
    onfocus: () => void;
    onsplit: (dir: "row" | "column") => void;
    onclose: () => void;
    /** Frappe à répliquer dans tous les panneaux de l'onglet. */
    onbroadcast?: (data: string) => void;
    ontogglebroadcast?: () => void;
    /** Enregistre la fonction d'écriture de ce panneau (null à la destruction). */
    register?: (writer: ((data: string) => void) | null) => void;
    /** Session existante à reprendre au montage (fenêtre détachée, rattachement). */
    attachId?: string;
    /** Signale la session ouverte (null quand elle se termine). */
    onsession?: (id: string | null) => void;
    /** Détacher ce panneau dans sa propre fenêtre. */
    ondetach?: () => void;
    /** Nombre de terminaux qui reçoivent la frappe synchronisée. */
    broadcastCount?: number;
    /** Identifiant du panneau (registre des terminaux : recherche globale, extraits). */
    paneId?: string;
    /** Onglet restauré au démarrage : pas de connexion avant Entrée. */
    deferred?: boolean;
  } = $props();

  const host = $derived(hostById(hostId));
  /** Shell local / OpenSSH système plutôt qu'un hôte de l'inventaire. */
  const local = $derived(isLocalPseudo(hostId));
  let el: HTMLDivElement;
  let barEl: HTMLDivElement | undefined = $state();
  /** Barre étroite (mosaïque chargée) : nom seul + menu ⋮ regroupant les boutons. */
  let barWidth = $state(1000);
  const compact = $derived(barWidth < 440);
  $effect(() => {
    if (!barEl) return;
    const obs = new ResizeObserver(() => (barWidth = barEl?.clientWidth ?? 1000));
    obs.observe(barEl);
    return () => obs.disconnect();
  });
  function barMenu(e: MouseEvent) {
    const items: MenuItem[] = [];
    if (host?.protocol !== "serial") items.push({ label: t("Coller un mot de passe ({k})", { k: comboLabel(app.prefs.pasteSecretShortcut) }), icon: "key", disabled: status !== "connected", action: () => secretMenu() });
    if (ontogglebroadcast) items.push({ label: tabBroadcast ? (broadcast ? t("Exclure de la diffusion") : t("Réintégrer dans la diffusion")) : t("Activer la diffusion"), icon: "broadcast", action: ontogglebroadcast });
    items.push(
      { label: stamp ? t("Masquer l'horodatage") : t("Horodatage des lignes"), icon: "history", action: () => (stamp = !stamp) },
      { label: capturing ? t("Arrêter la capture") : t("Capturer la sortie dans un fichier"), icon: "download", disabled: status !== "connected", action: toggleCapture },
      { label: t("Rechercher (Ctrl+Maj+F)"), icon: "search", action: openSearch },
      "sep",
      { label: t("Diviser verticalement"), icon: "split-h", action: () => onsplit("row") },
      { label: t("Diviser horizontalement"), icon: "split-v", action: () => onsplit("column") },
    );
    if (ondetach) items.push({ label: t("Détacher dans une fenêtre"), icon: "external", action: ondetach });
    openMenu(e, items);
  }
  let term: Terminal;
  let fit: FitAddon;
  let search: SearchAddon;
  let ro: ResizeObserver;
  let sessionId: string | null = null;
  let status = $state<"connecting" | "connected" | "closed" | "error">("connecting");
  /** Avertissements de la session (algorithmes anciens, connexion sans authentification SSH…). */
  let notices = $state<{ level: "info" | "warn"; text: string }[]>([]);
  /** Session enregistrée (F14) : badge visible. */
  let recording = $state(false);
  /** Capture de la sortie dans un fichier (F18). */
  let capturing = $state(false);
  /** Horodatage des lignes (F18). */
  let stamp = $state(false);

  // ── Coloration par expressions régulières (F18) : décorations xterm, le flux n'est pas modifié ──
  const rules = $derived(
    app.prefs.highlightRules
      .filter((r) => r.enabled && r.pattern.trim() && /^#[0-9a-fA-F]{6}$/.test(r.color))
      .flatMap((r) => {
        try {
          return [{ re: new RegExp(r.pattern, "gi"), color: r.color }];
        } catch {
          return [];
        }
      }),
  );
  let pendingLines = 0;
  let scanQueued = false;
  function scheduleScan() {
    if (scanQueued) return;
    scanQueued = true;
    requestAnimationFrame(() => {
      scanQueued = false;
      scanHighlights();
    });
  }
  function scanHighlights() {
    const n = Math.min(pendingLines, 300);
    pendingLines = 0;
    if (!n || !rules.length || !term || !term.options.allowProposedApi) return;
    const buf = term.buffer.active;
    if (buf.type !== "normal") return;
    const cur = buf.baseY + buf.cursorY;
    for (let y = Math.max(0, cur - n); y < cur; y++) {
      const text = buf.getLine(y)?.translateToString(true);
      if (!text) continue;
      for (const r of rules) {
        r.re.lastIndex = 0;
        let m: RegExpExecArray | null;
        let guard = 0;
        while ((m = r.re.exec(text)) && guard++ < 20) {
          if (!m[0].length) {
            r.re.lastIndex++;
            continue;
          }
          const marker = term.registerMarker(y - cur);
          if (!marker) break;
          term.registerDecoration({ marker, x: m.index, width: m[0].length, foregroundColor: r.color });
        }
      }
    }
  }

  // ── Horodatage (lignes du tampon normal uniquement : vim, top… ne sont pas touchés) ──
  const decoder = new TextDecoder();
  let atLineStart = true;
  function stamped(bytes: Uint8Array): string {
    const s = decoder.decode(bytes, { stream: true });
    const now = new Date().toLocaleTimeString();
    let out = "";
    for (const ch of s) {
      if (atLineStart && ch !== "\n" && ch !== "\r") {
        out += `\x1b[90m[${now}]\x1b[0m `;
        atLineStart = false;
      }
      out += ch;
      if (ch === "\n") atLineStart = true;
    }
    return out;
  }
  function writeOutput(bytes: Uint8Array) {
    if (stamp && term.buffer.active.type === "normal") term.write(stamped(bytes), scheduleScan);
    else term.write(bytes, scheduleScan);
  }

  async function toggleCapture() {
    if (!sessionId) return;
    try {
      if (capturing) {
        await api.sessionCapture(sessionId, null);
        capturing = false;
        return;
      }
      const stampName = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      const picked = await api.pickPath("save", t("Capturer la sortie dans un fichier"), `capture-${(host?.name ?? "session").replace(/[^\w.-]+/g, "_")}-${stampName}.log`, [{ name: t("Journal"), extensions: ["log", "txt"] }]);
      if (!picked) return;
      await api.sessionCapture(sessionId, picked.token);
      capturing = true;
    } catch (e) {
      term.writeln(`\r\n\x1b[31m✖ ${errMsg(e)}\x1b[0m`);
    }
  }
  let searchOpen = $state(false);
  let searchText = $state("");
  let searchInput: HTMLInputElement | undefined = $state();

  const darkTheme: ITheme = {
    background: "#0e1015", foreground: "#d8dde6", cursor: "#3d8bfd", selectionBackground: "#2f4d7a",
    black: "#1b1e24", red: "#f07178", green: "#a5d86f", yellow: "#ffcb6b", blue: "#6cb6ff",
    magenta: "#c792ea", cyan: "#89ddff", white: "#d8dde6", brightBlack: "#5c6370", brightRed: "#ff8b92",
    brightGreen: "#c3e88d", brightYellow: "#ffe08a", brightBlue: "#9ccfff", brightMagenta: "#ddb3ff",
    brightCyan: "#b2ecff", brightWhite: "#ffffff",
  };
  const lightTheme: ITheme = {
    background: "#fbfbfc", foreground: "#1f2430", cursor: "#2563eb", selectionBackground: "#bcd3fb",
    black: "#1f2430", red: "#c8313e", green: "#3b8a1f", yellow: "#9a6b00", blue: "#1f5fd1",
    magenta: "#8b3fc4", cyan: "#0f7b8a", white: "#d0d4dc", brightBlack: "#6b7383", brightRed: "#e0444f",
    brightGreen: "#4ea52b", brightYellow: "#b88400", brightBlue: "#3478f0", brightMagenta: "#a35be0",
    brightCyan: "#1795a8", brightWhite: "#ffffff",
  };

  function b64ToBytes(s: string): Uint8Array {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function safeFit() {
    if (!el || el.offsetWidth < 20 || el.offsetHeight < 20) return;
    try {
      fit.fit();
    } catch {
      /* conteneur pas encore dimensionné */
    }
  }

  async function paste() {
    const text = await readText().catch(() => "");
    if (!text || !sessionId) return;
    const body = text.replace(/\r?\n$/, "");
    const multi = /[\r\n]/.test(body);
    const lines = body.split(/\r?\n/).length;
    const fanout = broadcast && onbroadcast ? Math.max(1, broadcastCount) : 1;
    // Confirmation : plusieurs lignes (exécutées aussitôt), texte long, ou diffusion.
    if (multi || text.length > 500 || fanout > 1) {
      const what = multi ? t("{n} lignes", { n: lines }) : t("{n} caractères", { n: text.length });
      const where = fanout > 1 ? t("dans {n} terminaux (frappe synchronisée)", { n: fanout }) : t("dans ce terminal");
      const preview = text.length > 300 ? text.slice(0, 300) + "…" : text;
      if (!(await confirm(t("Coller"), t("Coller {what} {where} ?", { what, where }) + `\n\n${preview}`, fanout > 1 || multi, t("Coller")))) {
        term.focus();
        return;
      }
    }
    // term.paste : collage « bracketed » si le shell distant le gère et fins de ligne normalisées ;
    // il passe par onData, donc aussi par la diffusion quand elle est active.
    term.paste(text);
    term.focus();
  }

  /** Menu des mots de passe du coffre : ceux associés à l'hôte d'abord. */
  async function secretMenu(e?: MouseEvent) {
    if (!sessionId) return;
    if (!app.vault.unlocked) {
      const ok = await ask<boolean>({ kind: "unlock" });
      if (!ok) return;
    }
    const pwds = app.credentials.filter((c) => c.kind === "password");
    const linked = linkedSecretIds(host);
    const first = pwds.filter((c) => linked.has(c.id));
    const others = pwds.filter((c) => !linked.has(c.id));
    const item = (c: (typeof pwds)[number]): MenuItem => ({
      label: c.name + (c.username ? ` (${c.username})` : ""),
      icon: linked.has(c.id) ? "star" : "key",
      action: () => pasteSecret(c.id),
    });
    const items: MenuItem[] = first.map(item);
    // Les autres, regroupés par dossier du coffre.
    const groups = [
      ...app.vaultFolders.map((f) => ({ name: f.name, list: others.filter((c) => c.folderId === f.id) })),
      { name: t("Sans dossier"), list: others.filter((c) => !c.folderId || !app.vaultFolders.some((f) => f.id === c.folderId)) },
    ].filter((g) => g.list.length);
    for (const g of groups) {
      if (items.length) items.push("sep");
      if (app.vaultFolders.length) items.push({ label: g.name, icon: "folder", action: () => {}, disabled: true });
      items.push(...g.list.map(item));
    }
    if (!pwds.length) items.push({ label: t("Aucun mot de passe dans le coffre"), action: () => {}, disabled: true });
    items.push("sep", {
      label: t("Gérer les mots de passe…"),
      icon: "lock",
      action: () => {
        app.page = "vault";
        goHome();
      },
    });
    const r = barEl?.getBoundingClientRect();
    openMenu(e ?? new MouseEvent("contextmenu", { clientX: (r?.right ?? 300) - 230, clientY: r?.bottom ?? 40 }), items);
  }

  async function pasteSecret(credentialId: string) {
    if (!sessionId) return;
    try {
      try {
        await api.sessionPasteSecret(sessionId, credentialId, false);
      } catch (err) {
        if (!(isCoreError(err) && err.message.includes("cleartext:"))) throw err;
        const ok = await confirm(
          t("Session non chiffrée"),
          t("Cette session ({proto}) n'est pas chiffrée : le mot de passe circulera en clair sur le réseau et pourra être intercepté. Le coller quand même ?", { proto: host?.protocol === "telnet" ? "Telnet" : t("TCP brut") }),
          true,
          t("Coller en clair"),
        );
        if (!ok) return term.focus();
        await api.sessionPasteSecret(sessionId, credentialId, false, true);
      }
      term.focus();
    } catch (err) {
      term.writeln(`\r\n\x1b[31m✖ ${errMsg(err)}\x1b[0m`);
    }
  }

  // Un canal neuf par tentative : quand une tentative échoue (clé d'hôte à confirmer,
  // mot de passe, coffre verrouillé), Tauri ferme le canal côté Rust et le canal JS
  // devient inutilisable. Le réutiliser donnait un terminal muet à la 1re connexion.
  function makeChannel() {
    const ch = new Channel<SessionEvent>();
    ch.onmessage = (ev) => {
      if (ev.type === "data") {
        writeOutput(b64ToBytes(ev.data));
      } else if (ev.type === "notice") {
        if (!notices.some((n) => n.text === ev.text)) notices.push({ level: ev.level, text: ev.text });
      } else {
        setSession(null);
        status = "closed";
        capturing = false;
        const code = ev.exitStatus != null ? ` ${t("code")} ${ev.exitStatus}` : "";
        term.writeln(`\r\n\x1b[90m[${t("Session terminée")}${code}${ev.reason ? " — " + ev.reason : ""}] ${t("Entrée pour reconnecter.")}\x1b[0m`);
      }
    };
    return ch;
  }

  function setSession(id: string | null) {
    sessionId = id;
    onsession?.(id);
  }

  /** Reprise d'une session ouverte dans une autre fenêtre. */
  async function attach(id: string) {
    status = "connecting";
    safeFit();
    try {
      await api.sessionAttach(id, makeChannel());
      setSession(id);
      keepSessions.delete(id);
      status = "connected";
      api.sessionResize(id, term.cols, term.rows).catch(() => {});
      if (focused) term.focus();
    } catch (e) {
      setSession(null);
      status = "closed";
      term.writeln(`\x1b[90m[${errMsg(e)}] ${t("Entrée pour reconnecter.")}\x1b[0m`);
    }
  }

  // ── Mode production (F16) : suivi approximatif de la ligne en cours ──
  let lineBuf = "";
  /** Renvoie false si l'envoi doit être bloqué (commande dangereuse non confirmée). */
  async function guardLine(d: string): Promise<boolean> {
    if (d.startsWith("\x1b")) {
      lineBuf = ""; // flèches / historique : ligne inconnue (garde-fou, pas une barrière)
      return true;
    }
    let pending = "";
    for (const ch of d) {
      if (ch === "\r" || ch === "\n") {
        const line = lineBuf + pending;
        lineBuf = "";
        pending = "";
        const why = dangerous(line);
        if (why) {
          const name = host?.name ?? "";
          const ok = await strongConfirm(
            t("Commande dangereuse en production"),
            t("« {line} » ({why}) sur l'hôte de production {name}{sync}.", { line: line.trim().slice(0, 120), why, name, sync: broadcast ? t(" et les terminaux synchronisés") : "" }),
            name,
          );
          term.focus();
          if (!ok) {
            // Efface la ligne saisie (Ctrl+U) au lieu de l'exécuter.
            if (sessionId) api.sessionWrite(sessionId, "\x15").catch(() => {});
            return false;
          }
        }
      } else if (ch === "\x7f" || ch === "\b") {
        if (pending) pending = pending.slice(0, -1);
        else lineBuf = lineBuf.slice(0, -1);
      } else if (ch === "\x03" || ch === "\x15") {
        lineBuf = "";
        pending = "";
      } else if (ch >= " ") {
        pending += ch;
      }
    }
    lineBuf += pending;
    return true;
  }

  /** Shell local ou OpenSSH système (pseudo-hôte « local:… » / « sshsys:… »). */
  async function connectLocal() {
    status = "connecting";
    safeFit();
    notices = [];
    const sys = hostId.startsWith("sshsys:");
    const profileId = sys ? "ssh-system" : hostId.slice(6);
    const hid = sys ? hostId.slice(7) : null;
    term.writeln(`\x1b[90m${sys ? t("OpenSSH système") : t("Shell local")} : ${displayName(hostId)}…\x1b[0m`);
    try {
      recording = app.prefs.recordSessions;
      setSession(await api.localShellOpen(profileId, hid, term.cols, term.rows, recording, makeChannel()));
      status = "connected";
      if (focused) term.focus();
    } catch (e) {
      status = "error";
      term.writeln(`\x1b[31m✖ ${errMsg(e)}\x1b[0m`);
      term.writeln(`\x1b[90m${t("Entrée pour réessayer.")}\x1b[0m`);
    }
  }

  async function connect() {
    if (local) return connectLocal();
    if (!host) {
      term.writeln(`\x1b[31m${t("Hôte introuvable (supprimé ?)")}\x1b[0m`);
      status = "error";
      return;
    }
    status = "connecting";
    safeFit();
    const target =
      host.protocol === "serial"
        ? `${host.serial.port ?? "?"} @ ${host.serial.baudRate} ${t("bauds")} ${host.serial.dataBits}${host.serial.parity[0].toUpperCase()}${host.serial.stopBits}`
        : host.protocol === "ssh"
          ? `${host.username ?? "?"}@${host.address}:${host.port ?? 22}`
          : host.protocol === "winrm"
            ? `${host.username || t("compte courant")}@${host.address}:${host.port ?? (host.winrm?.https ? 5986 : 5985)}${host.winrm?.https ? " HTTPS" : ""}`
          : `${host.address}:${host.port ?? (host.protocol === "telnet" ? 23 : "?")}`;
    term.writeln(`\x1b[90m${t("Connexion {proto} à {name} ({target})…", { proto: host.protocol.toUpperCase(), name: host.name, target })}\x1b[0m`);
    if (host.protocol === "telnet") {
      term.writeln(`\x1b[33m${t("⚠ Telnet : aucune confidentialité, les identifiants circulent en clair.")}\x1b[0m`);
    }
    notices = [];
    try {
      recording = app.prefs.recordSessions;
      setSession(await withConnectPrompts(host, (x) => api.sessionOpen(hostId, term.cols, term.rows, { ...x, record: recording }, makeChannel())));
      if (host.protocol !== "ssh") term.writeln(`\x1b[90m[${t("connecté")}]\x1b[0m`);
      status = "connected";
      if (focused) term.focus();
    } catch (e) {
      status = "error";
      term.writeln(`\x1b[31m✖ ${errMsg(e)}\x1b[0m`);
      term.writeln(`\x1b[90m${t("Entrée pour réessayer.")}\x1b[0m`);
    }
  }

  onMount(() => {
    term = new Terminal({
      fontFamily: '"Cascadia Mono", "Cascadia Code", Consolas, "Courier New", monospace',
      fontSize: app.prefs.fontSize,
      cursorBlink: true,
      scrollback: 20000,
      // API « proposée » nécessaire aux décorations (coloration F18) : activée seulement si une
      // règle de coloration est active (S7 : ne pas l'activer sans besoin).
      allowProposedApi: rules.length > 0,
      theme: app.prefs.theme === "light" ? lightTheme : darkTheme,
    });
    fit = new FitAddon();
    search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.open(el);
    try {
      const gl = new WebglAddon();
      gl.onContextLoss(() => gl.dispose());
      term.loadAddon(gl);
    } catch {
      /* WebGL indisponible : rendu DOM par défaut */
    }

    term.onData(async (d) => {
      if (sessionId) {
        // Hôte de production (F16) : la ligne tapée est vérifiée avant d'envoyer Entrée.
        if (host?.production && !(await guardLine(d))) return;
        if (broadcast && onbroadcast) onbroadcast(d);
        else api.sessionWrite(sessionId, d).catch(() => {});
      } else if ((status === "closed" || status === "error") && d === "\r") connect();
    });
    register?.((d) => {
      if (sessionId) api.sessionWrite(sessionId, d).catch(() => {});
    });
    term.onLineFeed(() => pendingLines++);
    if (paneId) {
      unregister = registerTerm({
        paneId,
        hostId,
        title: () => (local ? displayName(hostId) : (host?.name ?? "?")),
        term,
        search,
        send: (text) => {
          if (!sessionId) return false;
          api.sessionWrite(sessionId, text).catch(() => {});
          return true;
        },
        focus: () => term.focus(),
      });
    }
    term.onResize(({ cols, rows }) => {
      if (sessionId) api.sessionResize(sessionId, cols, rows).catch(() => {});
    });
    term.onSelectionChange(() => {
      if (app.prefs.copyOnSelect && term.hasSelection()) writeText(term.getSelection()).catch(() => {});
    });
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type !== "keydown") return true;
      const k = ev.key.toLowerCase();
      if (ev.ctrlKey && ev.shiftKey && k === "c") {
        if (term.hasSelection()) writeText(term.getSelection());
        return false;
      }
      if (ev.ctrlKey && ev.shiftKey && k === "v") {
        paste();
        return false;
      }
      if (ev.ctrlKey && ev.shiftKey && k === "f") {
        openSearch();
        return false;
      }
      if (matchesCombo(ev, app.prefs.pasteSecretShortcut)) {
        secretMenu();
        return false;
      }
      if (ev.ctrlKey && k === "k") return false; // palette globale
      return true;
    });
    el.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      paste(); // façon PuTTY : clic droit = coller
    });
    term.textarea?.addEventListener("focus", () => {
      if (paneId) termState.lastPane = paneId;
      onfocus();
    });

    ro = new ResizeObserver(() => safeFit());
    ro.observe(el);
    const initialAttach = attachId;
    requestAnimationFrame(() => {
      safeFit();
      if (initialAttach) attach(initialAttach);
      else if (deferred) {
        status = "closed";
        term.writeln(`\x1b[90m${local ? displayName(hostId) : (host?.name ?? "?")} — ${t("Entrée pour se connecter.")}\x1b[0m`);
      } else connect();
    });
  });

  let unregister: (() => void) | null = null;
  onDestroy(() => {
    unregister?.();
    register?.(null);
    ro?.disconnect();
    // Session transférée vers une autre fenêtre : surtout ne pas la fermer.
    if (sessionId && !keepSessions.has(sessionId)) api.sessionClose(sessionId).catch(() => {});
    term?.dispose();
  });

  $effect(() => {
    if (visible && focused && term) requestAnimationFrame(() => { safeFit(); term.focus(); });
  });
  $effect(() => {
    if (!term) return;
    term.options.theme = app.prefs.theme === "light" ? lightTheme : darkTheme;
    term.options.fontSize = app.prefs.fontSize;
    safeFit();
  });

  function openSearch() {
    searchOpen = true;
    requestAnimationFrame(() => searchInput?.focus());
  }
  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "Enter") {
      e.shiftKey ? search.findPrevious(searchText) : search.findNext(searchText);
    } else if (e.key === "Escape") {
      searchOpen = false;
      search.clearDecorations();
      term.focus();
    }
  }
</script>

<div class="pane" class:focused class:broadcast>
  <div class="bar" bind:this={barEl}>
    <span class="dot {status}"></span>
    <span class="title" title={local ? displayName(hostId) : `${host?.name ?? "?"} — ${host?.address ?? ""}`}>{local ? displayName(hostId) : (host?.name ?? "?")}</span>
    {#if compact}
      {#if capturing}<span class="notice info" title={t("Sortie capturée dans un fichier")}>●</span>{/if}
      {#if recording && status === "connected"}<span class="notice warn" title={t("Session enregistrée")}>●</span>{/if}
      {#if ontogglebroadcast && tabBroadcast}<span class="mini" class:bcast={broadcast} class:excluded={!broadcast} title={broadcast ? t("Diffusion : inclus") : t("Diffusion : exclu")}><Icon name="broadcast" size={12} /></span>{/if}
      <span class="grow"></span>
      <button class="ghost icon" title={t("Actions")} onclick={barMenu}><Icon name="menu" size={14} /></button>
      <button class="ghost icon" title={t("Fermer ce panneau")} onclick={onclose}><Icon name="close" size={14} /></button>
    {:else}
    {#if capturing}<span class="notice info" title={t("Sortie capturée dans un fichier")}>● {t("CAPTURE")}</span>{/if}
    {#if recording && status === "connected"}<span class="notice warn" title={t("Cette session est enregistrée (sortie du terminal)")}>● REC</span>{/if}
    {#each notices as n (n.text)}<span class="notice {n.level}" title={n.text}>{n.level === "warn" ? t("⚠ algorithmes anciens") : t("ℹ sans auth. SSH")}</span>{/each}
    <span class="muted small addr">{local ? (hostId.startsWith("sshsys:") ? "ssh.exe" : "local") : host?.protocol === "serial" ? host?.serial.port : host?.address}</span>
    {#if host && host.protocol !== "ssh"}<span class="proto" class:warn={host.protocol === "telnet"}>{host.protocol}</span>{/if}
    <span class="grow"></span>
    {#if host?.protocol !== "serial"}
      <button class="ghost icon" title={t("Coller un mot de passe du coffre ({k}) — dans ce panneau uniquement", { k: comboLabel(app.prefs.pasteSecretShortcut) })}
        disabled={status !== "connected"} onclick={(e) => secretMenu(e)}><Icon name="key" size={14} /></button>
    {/if}
    {#if ontogglebroadcast}
      <button class="ghost icon" class:bcast={broadcast} class:excluded={tabBroadcast && !broadcast}
        title={tabBroadcast ? (broadcast ? t("Exclure ce panneau de la diffusion") : t("Réintégrer ce panneau dans la diffusion")) : t("Activer la diffusion de la frappe dans cet onglet")}
        onclick={ontogglebroadcast}><Icon name="broadcast" size={14} /></button>
    {/if}
    <button class="ghost icon" class:bcast={stamp} title={t("Horodatage des lignes")} onclick={() => (stamp = !stamp)}><Icon name="history" size={14} /></button>
    <button class="ghost icon" class:bcast={capturing} title={capturing ? t("Arrêter la capture") : t("Capturer la sortie dans un fichier")} disabled={status !== "connected"} onclick={toggleCapture}><Icon name="download" size={14} /></button>
    <button class="ghost icon" title={t("Rechercher (Ctrl+Maj+F)")} onclick={openSearch}><Icon name="search" size={14} /></button>
    <button class="ghost icon" title={t("Diviser verticalement")} onclick={() => onsplit("row")}><Icon name="split-h" size={14} /></button>
    <button class="ghost icon" title={t("Diviser horizontalement")} onclick={() => onsplit("column")}><Icon name="split-v" size={14} /></button>
    {#if ondetach}
      <button class="ghost icon" title={t("Détacher ce terminal dans sa propre fenêtre (plein écran avec F11)")} onclick={ondetach}><Icon name="external" size={14} /></button>
    {/if}
    <button class="ghost icon" title={t("Fermer ce panneau")} onclick={onclose}><Icon name="close" size={14} /></button>
    {/if}
  </div>
  {#if searchOpen}
    <div class="search">
      <input bind:this={searchInput} bind:value={searchText} onkeydown={onSearchKey}
        placeholder={t("Rechercher dans l'historique (Entrée / Maj+Entrée, Échap)")} />
    </div>
  {/if}
  <!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
  <div class="term" bind:this={el} onmousedown={onfocus}></div>
</div>

<style>
  .notice {
    font-size: 10px;
    padding: 0 6px;
    border-radius: 8px;
    white-space: nowrap;
  }
  .notice.warn {
    background: rgba(227, 160, 8, 0.15);
    color: var(--warn);
  }
  .notice.info {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .pane {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    border: 1px solid transparent;
    background: var(--term-bg);
  }
  .pane.focused {
    border-color: var(--accent-soft);
  }
  .pane.broadcast {
    border-color: var(--warn);
  }
  .pane.broadcast.focused {
    border-width: 2px;
  }
  .excluded {
    opacity: 0.45;
    text-decoration: line-through;
  }
  .bcast {
    color: var(--warn);
    background: rgba(227, 160, 8, 0.15);
  }
  .proto {
    font-size: 10px;
    text-transform: uppercase;
    padding: 0 5px;
    border-radius: 4px;
    background: var(--bg-3);
    color: var(--text-2);
  }
  .proto.warn {
    background: rgba(227, 160, 8, 0.15);
    color: var(--warn);
  }
  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 2px 6px 2px 10px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--border);
    height: 28px;
    flex: none;
    overflow: hidden;
    min-width: 0;
  }
  .title {
    font-weight: 600;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 0 1 auto;
  }
  .addr {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 0 1 auto;
  }
  .mini {
    display: inline-flex;
    padding: 2px;
    border-radius: 4px;
  }
  .bar > :global(button) {
    flex: none;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--text-3);
  }
  .dot.connecting {
    background: var(--warn);
  }
  .dot.connected {
    background: var(--ok);
  }
  .dot.error {
    background: var(--danger);
  }
  .search {
    position: absolute;
    right: 12px;
    top: 34px;
    z-index: 5;
    box-shadow: var(--shadow);
  }
  .search input {
    width: 320px;
  }
  .term {
    flex: 1;
    min-height: 0;
    padding: 4px 0 0 6px;
  }
</style>
