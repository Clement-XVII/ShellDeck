<script lang="ts">
  import Icon from "./Icon.svelte";
  import { hostIcon, app, folderPath, hostById, matchesSearch, openSftp, openTerminal, type Snippet } from "./state.svelte";
  import { activeTerm } from "./termreg.svelte";
  import { dangerous, strongConfirm } from "./guard";
  import { t } from "./i18n.svelte";

  let q = $state("");
  let idx = $state(0);
  let input: HTMLInputElement | undefined = $state();

  const results = $derived(
    app.inventory.hosts
      .filter((h) => matchesSearch(h, q))
      .sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.name.localeCompare(b.name))
      .slice(0, 50),
  );

  // Extraits (F18) applicables au terminal actif : globaux, du type de machine ou de l'hôte.
  const target = activeTerm();
  const targetHost = target ? hostById(target.hostId) : undefined;
  const snippets = $derived(
    target
      ? app.prefs.snippets
          .filter((s) => (!s.hostId || s.hostId === target.hostId) && (!s.machineType || s.machineType === targetHost?.machineType))
          .filter((s) => !q.trim() || `${s.name} ${s.text}`.toLowerCase().includes(q.trim().toLowerCase()))
          .slice(0, q.trim() ? 20 : 6)
      : [],
  );
  const total = $derived(snippets.length + results.length);

  async function sendSnippet(s: Snippet) {
    if (!target) return;
    app.paletteOpen = false;
    const text = s.text.replace(/\r?\n/g, "\r") + (s.enter ? "\r" : "");
    const why = dangerous(s.text);
    if (why && targetHost?.production && !(await strongConfirm(t("Commande dangereuse en production"), t("« {line} » ({why}) sur l'hôte de production {name}.", { line: s.name, why, name: targetHost.name }), targetHost.name))) return;
    target.send(text);
    target.focus();
  }

  $effect(() => {
    input?.focus();
  });
  $effect(() => {
    q;
    idx = 0;
  });

  function go(i: number, sftp = false) {
    if (i < snippets.length) return sendSnippet(snippets[i]);
    const h = results[i - snippets.length];
    if (!h || (sftp && h.protocol !== "ssh")) return;
    app.paletteOpen = false;
    sftp ? openSftp(h.id) : openTerminal(h.id);
  }

  function key(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      idx = Math.min(idx + 1, total - 1);
      e.preventDefault();
    } else if (e.key === "ArrowUp") {
      idx = Math.max(idx - 1, 0);
      e.preventDefault();
    } else if (e.key === "Enter") {
      go(idx, e.shiftKey);
    } else if (e.key === "Escape") {
      app.paletteOpen = false;
    }
  }
</script>

<div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (app.paletteOpen = false)}>
  <div class="palette" role="dialog" aria-modal="true" aria-label={t("Connexion rapide")}>
    <div class="input">
      <Icon name="search" />
      <input bind:this={input} bind:value={q} onkeydown={key} placeholder={t("Se connecter à… (nom, IP, #tag) — Entrée : terminal, Maj+Entrée : SFTP")} />
    </div>
    <div class="results">
      {#if snippets.length}
        <div class="section muted small">{t("Extraits")} — {t("Envoyer au terminal actif")} ({target?.title()})</div>
        {#each snippets as s, i (s.id)}
          <button class="item" class:on={i === idx} onmouseenter={() => (idx = i)} onclick={() => go(i)}>
            <Icon name="terminal" />
            <span class="name">{s.name}</span>
            <span class="muted small mono snip">{s.text.split("\n")[0]}</span>
          </button>
        {/each}
        <div class="section muted small">{t("Hôtes")}</div>
      {/if}
      {#each results as h, j (h.id)}
        {@const i = j + snippets.length}
        <button class="item" class:on={i === idx} onmouseenter={() => (idx = i)} onclick={() => go(i)}>
          <Icon name={hostIcon(h)} />
          <span class="name">{h.name}</span>
          <span class="muted small mono">{h.address}</span>
          <span class="grow"></span>
          <span class="muted small">{folderPath(h.folderId)}</span>
        </button>
      {:else}
        <p class="muted empty">{t("Aucun hôte correspondant.")}</p>
      {/each}
    </div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.35);
    z-index: 60;
    display: flex;
    justify-content: center;
    padding-top: 12vh;
  }
  .palette {
    width: min(640px, 92vw);
    max-height: 60vh;
    display: flex;
    flex-direction: column;
    background: var(--bg-2);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .input {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 0 14px;
    border-bottom: 1px solid var(--border);
    color: var(--text-3);
  }
  .input input {
    flex: 1;
    border: none;
    background: transparent;
    padding: 14px 0;
    font-size: 15px;
  }
  .results {
    overflow: auto;
    padding: 6px;
  }
  .item {
    display: flex;
    width: 100%;
    align-items: center;
    gap: 10px;
    background: transparent;
    border: none;
    text-align: left;
    padding: 8px 10px;
  }
  .item.on {
    background: var(--accent-soft);
  }
  .name {
    font-weight: 600;
  }
  .empty {
    padding: 14px;
  }
  .section {
    padding: 6px 10px 2px;
  }
  .snip {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 360px;
  }
</style>
