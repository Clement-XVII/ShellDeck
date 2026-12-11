<script lang="ts">
  // Bureau à distance intégré (IronRDP) : image, clavier (codes de touches physiques), souris,
  // taille ajustée à l'onglet.
  import { onDestroy, onMount } from "svelte";
  import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import Icon from "./Icon.svelte";
  import { api, Channel, errMsg } from "./api";
  import { app, hostById } from "./state.svelte";
  import { ask, withConnectPrompts } from "./dialogs.svelte";
  import { scancode } from "./rdpkeys";
  import { t } from "./i18n.svelte";

  let { hostId, visible }: { hostId: string; visible: boolean } = $props();
  const host = $derived(hostById(hostId));

  let box: HTMLDivElement;
  let canvas: HTMLCanvasElement;
  let ctx: CanvasRenderingContext2D | null = null;
  let phase = $state<"connecting" | "live" | "ended">("connecting");
  let message = $state("");
  let id: string | null = null;
  let size = $state({ w: 0, h: 0 });
  let cursor = $state("default");
  /** Dernier texte échangé avec le presse-papiers distant (évite les allers-retours). */
  let lastClip = "";
  /** Transfert de fichiers déposés : nom et progression. */
  let fileXfer = $state<{ name: string; done: number; total: number } | null>(null);
  let notice = $state("");
  let noticeTimer: ReturnType<typeof setTimeout> | undefined;
  function flash(msg: string, ms = 6000) {
    notice = msg;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => (notice = ""), ms);
  }

  /** Presse-papiers local → distant, quand l'image reprend le focus. */
  async function pushClipboard() {
    if (!id) return;
    const text = (await readText().catch(() => "")) ?? "";
    if (!text || text === lastClip || text.length > 1_000_000) return;
    lastClip = text;
    send({ t: "clipText", text });
  }

  // ── Entrées : regroupées par image affichée ──
  let queue: object[] = [];
  let pendingMove: object | null = null;
  let scheduled = false;
  function send(ev: object) {
    queue.push(ev);
    flushSoon();
  }
  function flushSoon() {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      if (pendingMove) {
        queue.push(pendingMove);
        pendingMove = null;
      }
      if (!id || !queue.length) return void (queue = []);
      const events = queue;
      queue = [];
      api.rdpInput(id, events).catch(() => {});
    });
  }

  function onFrame(buf: ArrayBuffer) {
    const b = new Uint8Array(buf);
    const dv = new DataView(buf);
    if (b[0] === 1) {
      const [x, y, w, h] = [dv.getUint16(1, true), dv.getUint16(3, true), dv.getUint16(5, true), dv.getUint16(7, true)];
      if (!ctx || !w || !h) return;
      ctx.putImageData(new ImageData(new Uint8ClampedArray(buf, 9, w * h * 4), w, h), x, y);
    } else if (b[0] === 2) {
      const ev = JSON.parse(new TextDecoder().decode(b.subarray(1)));
      if (ev.t === "connected" || ev.t === "size") {
        resizeCanvas(ev.w, ev.h);
        phase = "live";
      } else if (ev.t === "pointer") {
        cursor = ev.visible ? "default" : "none";
      } else if (ev.t === "clipText" && typeof ev.text === "string") {
        // Copie faite sur le bureau distant → presse-papiers local.
        lastClip = ev.text;
        writeText(ev.text).catch(() => {});
      } else if (ev.t === "fileProgress") {
        fileXfer = { name: ev.name, done: ev.done, total: ev.total };
      } else if (ev.t === "warning") {
        // Problème de presse-papiers ou de fichiers : la session continue.
        fileXfer = null;
        flash(ev.message ?? "");
      } else if (ev.t === "clipFilesDone") {
        fileXfer = null;
        flash(t("Fichiers copiés sur le bureau distant"), 3000);
      } else if (ev.t === "closed" || ev.t === "error") {
        phase = "ended";
        message = ev.reason ?? ev.message ?? "";
        id = null;
      }
    } else if (b[0] === 3) {
      const [hx, hy, w, h] = [dv.getUint16(1, true), dv.getUint16(3, true), dv.getUint16(5, true), dv.getUint16(7, true)];
      if (!w || !h || w > 256 || h > 256) return;
      const c = document.createElement("canvas");
      c.width = w;
      c.height = h;
      c.getContext("2d")!.putImageData(new ImageData(new Uint8ClampedArray(buf.slice(9, 9 + w * h * 4)), w, h), 0, 0);
      cursor = `url(${c.toDataURL()}) ${hx} ${hy}, default`;
    }
  }

  function resizeCanvas(w: number, h: number) {
    size = { w, h };
    canvas.width = w;
    canvas.height = h;
    ctx = canvas.getContext("2d", { alpha: false });
  }

  /** Taille disponible (largeur paire, comme l'exige le protocole). */
  function available() {
    const r = box.getBoundingClientRect();
    return { w: Math.max(640, Math.floor(r.width) & ~1), h: Math.max(480, Math.floor(r.height)) };
  }

  async function connect() {
    phase = "connecting";
    message = "";
    const h = host;
    if (!h) return;
    if (h.passwordId && !app.vault.unlocked && !(await ask<boolean>({ kind: "unlock" }))) {
      phase = "ended";
      message = t("coffre verrouillé");
      return;
    }
    const ch = new Channel<ArrayBuffer>();
    ch.onmessage = onFrame;
    const { w, h: hh } = available();
    try {
      id = await withConnectPrompts(h, (x) => api.rdpOpen(hostId, w, hh, x, ch));
      lastClip = "";
      canvas.focus();
      pushClipboard();
    } catch (e) {
      phase = "ended";
      message = errMsg(e);
    }
  }

  async function disconnect() {
    if (!id) return;
    const i = id;
    id = null;
    await api.rdpClose(i).catch(() => {});
  }

  // Taille de l'onglet → résolution du bureau distant (après une pause).
  let resizeTimer: ReturnType<typeof setTimeout> | null = null;
  let ro: ResizeObserver | null = null;
  let unlistenDrop: (() => void) | null = null;
  let dropOver = $state(false);
  function overScreen(pos: { x: number; y: number }) {
    const scale = window.devicePixelRatio || 1;
    const r = box?.getBoundingClientRect();
    return !!r && pos.x / scale >= r.left && pos.x / scale <= r.right && pos.y / scale >= r.top && pos.y / scale <= r.bottom;
  }
  onMount(() => {
    connect();
    // Fichiers glissés depuis l'Explorateur : mis dans le presse-papiers distant, à coller (Ctrl+V).
    getCurrentWebview()
      .onDragDropEvent((ev) => {
        if (!visible || phase !== "live" || !id) return void (dropOver = false);
        const p = ev.payload;
        if (p.type === "over") dropOver = overScreen(p.position);
        else if (p.type === "leave") dropOver = false;
        else if (p.type === "drop") {
          dropOver = false;
          if (!overScreen(p.position) || !p.paths.length) return;
          send({ t: "clipFiles", paths: p.paths });
          flash(t("{n} élément(s) prêt(s) : collez (Ctrl+V) dans l'explorateur du bureau distant", { n: p.paths.length }));
          canvas.focus();
        }
      })
      .then((f) => (unlistenDrop = f));
    ro = new ResizeObserver(() => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (!id || !visible) return;
        const a = available();
        if (Math.abs(a.w - size.w) > 8 || Math.abs(a.h - size.h) > 8) send({ t: "resize", w: a.w, h: a.h });
      }, 700);
    });
    ro.observe(box);
  });
  onDestroy(() => {
    unlistenDrop?.();
    clearTimeout(noticeTimer);
    ro?.disconnect();
    disconnect();
  });

  // ── Clavier ──
  function key(e: KeyboardEvent, down: boolean) {
    if (!id) return;
    e.preventDefault();
    e.stopPropagation();
    const code = scancode(e.code);
    if (code != null) send({ t: "key", code, down });
    else if (e.key.length === 1) send({ t: "unicode", ch: e.key, down });
  }

  // ── Souris ──
  function pos(e: MouseEvent) {
    const r = canvas.getBoundingClientRect();
    const x = Math.round(((e.clientX - r.left) / r.width) * size.w);
    const y = Math.round(((e.clientY - r.top) / r.height) * size.h);
    return { x: Math.min(Math.max(x, 0), size.w - 1), y: Math.min(Math.max(y, 0), size.h - 1) };
  }
  function move(e: MouseEvent) {
    if (!id) return;
    pendingMove = { t: "move", ...pos(e) };
    flushSoon();
  }
  function button(e: MouseEvent, down: boolean) {
    if (!id) return;
    e.preventDefault();
    if (down) canvas.focus();
    send({ t: "move", ...pos(e) });
    send({ t: "button", b: e.button, down });
  }
  function wheel(e: WheelEvent) {
    if (!id) return;
    e.preventDefault();
    const vertical = Math.abs(e.deltaY) >= Math.abs(e.deltaX);
    const d = vertical ? -e.deltaY : e.deltaX;
    const units = Math.max(-255, Math.min(255, Math.round(d === 0 ? 0 : Math.sign(d) * Math.max(Math.abs(d), 120))));
    if (units) send({ t: "wheel", vertical, units });
  }

  // ── Barre d'outils ──
  function ctrlAltDel() {
    for (const code of [0x1d, 0x38, 0xe053]) send({ t: "key", code, down: true });
    for (const code of [0xe053, 0x38, 0x1d]) send({ t: "key", code, down: false });
  }
  async function typeClipboard() {
    const text = (await readText().catch(() => "")) ?? "";
    for (const ch of text.slice(0, 4000)) {
      if (ch === "\r") continue;
      if (ch === "\n") {
        send({ t: "key", code: 0x1c, down: true });
        send({ t: "key", code: 0x1c, down: false });
      } else {
        send({ t: "unicode", ch, down: true });
        send({ t: "unicode", ch, down: false });
      }
    }
    canvas.focus();
  }
  function fullscreen() {
    box.requestFullscreen?.().catch(() => {});
    canvas.focus();
  }
</script>

<div class="rdp">
  <div class="bar">
    <Icon name="desktop" size={14} />
    <span class="name">{host?.name}</span>
    {#if phase === "live"}<span class="muted small">{size.w}×{size.h}</span>{/if}
    {#if fileXfer}
      <span class="xfer small" title={fileXfer.name}><Icon name="copy" size={12} /> {fileXfer.total ? Math.floor((fileXfer.done / fileXfer.total) * 100) : 0} %</span>
    {/if}
    {#if notice}<span class="notice small">{notice}</span>{/if}
    <span class="grow"></span>
    {#if phase === "live"}
      <button class="ghost icon" title={t("Envoyer Ctrl+Alt+Suppr")} onclick={ctrlAltDel}><Icon name="shield" size={14} /></button>
      <button class="ghost icon" title={t("Taper le texte du presse-papiers")} onclick={typeClipboard}><Icon name="copy" size={14} /></button>
      <button class="ghost icon" title={t("Plein écran (Échap pour quitter)")} onclick={fullscreen}><Icon name="fullscreen" size={14} /></button>
      <button class="ghost icon" title={t("Se déconnecter")} onclick={disconnect}><Icon name="close" size={14} /></button>
    {:else if phase === "ended"}
      <button class="small-btn" onclick={connect}><Icon name="refresh" size={13} /> {t("Se reconnecter")}</button>
    {/if}
  </div>
  <div class="screen" class:drop={dropOver} bind:this={box}>
    <canvas
      bind:this={canvas}
      tabindex="0"
      class:hidden={phase !== "live"}
      style:cursor
      onkeydown={(e) => key(e, true)}
      onkeyup={(e) => key(e, false)}
      onmousemove={move}
      onmousedown={(e) => button(e, true)}
      onmouseup={(e) => button(e, false)}
      oncontextmenu={(e) => e.preventDefault()}
      onwheel={wheel}
      onblur={() => id && send({ t: "releaseAll" })}
      onfocus={pushClipboard}
    ></canvas>
    {#if phase === "connecting"}
      <p class="state muted">{t("Connexion…")}</p>
    {:else if phase === "ended"}
      <p class="state" class:error={!!message}>{message || t("Session terminée")}</p>
    {/if}
  </div>
</div>

<style>
  .rdp {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }
  .bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 4px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-2);
  }
  .name {
    font-weight: 600;
  }
  .screen {
    flex: 1;
    min-height: 0;
    position: relative;
    display: grid;
    place-items: center;
    background: #000;
    overflow: hidden;
  }
  canvas {
    max-width: 100%;
    max-height: 100%;
    outline: none;
    image-rendering: auto;
  }
  .screen.drop {
    outline: 3px dashed var(--accent);
    outline-offset: -3px;
  }
  .xfer {
    color: var(--accent);
    white-space: nowrap;
  }
  .notice {
    color: var(--text-2);
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  canvas.hidden {
    display: none;
  }
  .state {
    position: absolute;
    color: #ccc;
    max-width: 80%;
    text-align: center;
    white-space: pre-wrap;
  }
  .state.error {
    color: var(--danger);
  }
</style>
