<script lang="ts">
  import Icon from "./Icon.svelte";
  import { hostIcon, app, openTerminal } from "./state.svelte";
  import { clickOrDouble, dropHost, editHost, hostMenu } from "./actions.svelte";
  import { dnd, startDrag, wasDragging } from "./dnd.svelte";
  import type { Host } from "./api";
  import { status, statusTitle } from "./status.svelte";
  import { t } from "./i18n.svelte";

  let { host, depth = 0, showPath = "" }: { host: Host; depth?: number; showPath?: string } = $props();
</script>

<div
  class="host"
  class:active={app.editing?.id === host.id}
  style="padding-left:{26 + depth * 14}px"
  role="treeitem"
  aria-selected={app.editing?.id === host.id}
  tabindex="-1"
  title={t("{addr} — double-clic pour se connecter", { addr: host.address })}
  data-drop={"host:" + host.id}
  class:over={dnd.active && dnd.over === "host:" + host.id}
  onpointerdown={(e) => startDrag(e, host.name, (t) => dropHost(host.id, t))}
  onclick={(e) => !wasDragging() && clickOrDouble(() => editHost(host), () => openTerminal(host.id), e)}
  oncontextmenu={(e) => hostMenu(e, host)}
  onkeydown={(e) => e.key === "Enter" && openTerminal(host.id)}
>
  <span class="mt {host.machineType}"><Icon name={hostIcon(host)} size={15} /></span>
  <span class="name">{host.name}</span>
  {#if showPath}<span class="path">{showPath}</span>{/if}
  {#if host.protocol === "telnet"}<span class="warn" title={t("Telnet : non chiffré")}>!</span>{/if}
  <span class="dot {status.map[host.id]?.state ?? 'unknown'}" title={statusTitle(host.id)}></span>
  {#if host.favorite}<span class="fav"><Icon name="star-fill" size={11} /></span>{/if}
</div>

<style>
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex: none;
    background: var(--text-3);
    opacity: 0.5;
  }
  .dot.up {
    background: var(--ok);
    opacity: 1;
  }
  .dot.down {
    background: var(--danger);
    opacity: 1;
  }
  .host {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 28px;
    padding-right: 8px;
    border-radius: 6px;
    cursor: pointer;
  }
  .host:hover {
    background: var(--bg-hover);
  }
  .host.over {
    box-shadow: inset 0 2px 0 var(--accent);
  }
  .host.active {
    background: var(--accent-soft);
  }
  .name {
    flex: 1;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .path {
    font-size: 11px;
    color: var(--text-3);
    max-width: 40%;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .mt {
    display: inline-flex;
    color: var(--text-2);
  }
  .mt.windows { color: #4aa3ff; }
  .mt.linux, .mt.ubuntu, .mt.debian { color: #f0b429; }
  .mt.ubuntu { color: #e95420; }
  .mt.debian { color: #d70a53; }
  .mt.cisco { color: #1ba0d7; }
  .mt.stormshield { color: #3fb950; }
  .mt.network { color: #a78bfa; }
  .fav {
    color: var(--warn);
    display: inline-flex;
  }
  .warn {
    color: var(--warn);
    font-weight: 700;
  }
</style>
