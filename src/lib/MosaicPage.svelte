<script lang="ts">
  // Construction d'une mosaïque : on coche les machines, on ouvre, la frappe est synchronisée.
  import Icon from "./Icon.svelte";
  import HostTreePicker from "./HostTreePicker.svelte";
  import { app, displayName, folderPath, GRID_MAX, hostById, isLocalPseudo, isPanel, layoutRects, panelId, savePref, shells, type PaneNode } from "./state.svelte";
  import { mon } from "./monitor.svelte";
  import { prompt, confirm } from "./dialogs.svelte";
  import { openMosaic } from "./detach.svelte";
  import { t } from "./i18n.svelte";

  const MAX = GRID_MAX;
  let filter = $state("");
  let broadcast = $state(true);

  const sel = $derived(app.mosaicSelection);
  const usable = $derived(app.inventory.hosts.filter((h) => h.protocol !== "serial"));
  const shown = $derived(
    usable.filter((h) => (h.name + " " + h.address + " " + h.tags.join(" ") + " " + folderPath(h.folderId)).toLowerCase().includes(filter.toLowerCase())),
  );
  const tags = $derived([...new Set(usable.flatMap((h) => h.tags))].sort());
  /** Nombre de mosaïques nécessaires (16 panneaux maximum chacune). */
  const windows = $derived(Math.max(1, Math.ceil(sel.length / MAX)));

  /** Hôte de l'inventaire ou shell local (pseudo-hôte « local:… »). */
  const valid = (id: string) => isLocalPseudo(id) || isPanel(id) || !!hostById(id);

  // Panneaux non-terminal (F3).
  let pingTarget = $state("");
  let checkSel = $state("");
  let tailHost = $state("");
  let tailPath = $state("");
  const sshHosts = $derived(app.inventory.hosts.filter((h) => h.protocol === "ssh"));

  function toggle(id: string, on?: boolean) {
    const has = sel.includes(id);
    const want = on ?? !has;
    if (want && !has) app.mosaicSelection.push(id);
    else if (!want && has) app.mosaicSelection.splice(sel.indexOf(id), 1);
  }
  function addMany(ids: string[]) {
    ids.filter((id) => hostById(id)?.protocol !== "serial").forEach((id) => toggle(id, true));
  }
  function move(i: number, d: number) {
    const j = i + d;
    if (j < 0 || j >= sel.length) return;
    const a = app.mosaicSelection;
    [a[i], a[j]] = [a[j], a[i]];
  }

  // Aperçu de la disposition (même algorithme que l'ouverture).
  const preview = $derived.by(() => {
    if (!sel.length) return [];
    let n = 0;
    const build = (list: string[], dir: "row" | "column"): PaneNode => {
      if (list.length === 1) return { type: "leaf", id: String(n++), hostId: list[0] };
      const k = Math.ceil(list.length / 2);
      const next = dir === "row" ? "column" : "row";
      return { type: "split", id: "s" + n++, dir, ratio: k / list.length, a: build(list.slice(0, k), next), b: build(list.slice(k), next) };
    };
    return layoutRects(build(sel.slice(0, MAX), "row"));
  });

  async function open() {
    // Frappe synchronisée entre shells locaux et sessions distantes : confirmation explicite.
    const mixed = sel.some(isLocalPseudo) && sel.some((id) => !isLocalPseudo(id));
    if (broadcast && mixed && !(await confirm(
      t("Frappe synchronisée mixte"),
      t("Cette mosaïque mélange des shells locaux (ce poste) et des sessions distantes : ce que vous tapez sera exécuté sur ce poste ET sur les serveurs. Continuer ?"),
      true,
      t("Ouvrir"),
    ))) return;
    await openMosaic([...sel], broadcast);
  }
  async function saveMosaic() {
    const name = await prompt(t("Enregistrer la mosaïque"), t("Nom (ex. « Switches cœur », « Postes accueil »)"));
    if (!name?.trim()) return;
    app.mosaics = [...app.mosaics.filter((m) => m.name !== name.trim()), { name: name.trim(), hostIds: [...sel], broadcast }];
    savePref("mosaics", app.mosaics);
  }
  async function deleteMosaic(name: string) {
    if (!(await confirm(t("Supprimer la mosaïque"), t("Supprimer la mosaïque enregistrée « {name} » ? (les hôtes ne sont pas touchés)", { name }), true, t("Supprimer")))) return;
    app.mosaics = app.mosaics.filter((m) => m.name !== name);
    savePref("mosaics", app.mosaics);
  }
</script>

<div class="page">
  <div class="head">
    <div class="grow">
      <h1 title={t("Cochez des machines puis ouvrez-les côte à côte ({n} par fenêtre). Frappe synchronisée : ce que vous tapez ou collez part vers tous les terminaux (un panneau peut être exclu).", { n: MAX })}>{t("Mosaïque")}</h1>
    </div>
  </div>

  {#if app.mosaics.length}
    <div class="saved">
      {#each app.mosaics as m (m.name)}
        <div class="savedcard card">
          <Icon name="grid" size={16} />
          <div class="grow">
            <strong>{m.name}</strong>
            <span class="muted small">{t("{n} machine(s)", { n: m.hostIds.filter(valid).length })}</span>
          </div>
          <button class="ghost icon" title={t("Charger dans la sélection")} onclick={() => (app.mosaicSelection = m.hostIds.filter(valid))}><Icon name="edit" size={14} /></button>
          <button class="primary small-btn" onclick={() => openMosaic(m.hostIds.filter(valid), m.broadcast, m.name)}>{t("Ouvrir")}</button>
          <button class="ghost icon danger" title={t("Supprimer")} onclick={() => deleteMosaic(m.name)}><Icon name="trash" size={14} /></button>
        </div>
      {/each}
    </div>
  {/if}

  <div class="cols">
    <section class="card picker">
      <div class="row">
        <input class="grow" placeholder={t("Filtrer (nom, IP, tag, dossier)…")} bind:value={filter} />
        <button class="ghost small" title={t("Cocher toutes les machines affichées")} onclick={() => addMany(shown.map((h) => h.id))}>{t("Tout cocher")}</button>
      </div>
      <div class="row wrap">
        {#each tags as t}
          <button class="tagbtn" onclick={() => addMany(usable.filter((h) => h.tags.includes(t)).map((h) => h.id))}>#{t}</button>
        {/each}
      </div>
      {#if shells.profiles.length}
        <select title={t("Ajouter (ou retirer) un shell de ce poste : PowerShell, cmd, WSL…")}
          onchange={(e) => { const v = (e.target as HTMLSelectElement).value; if (v) toggle(v); (e.target as HTMLSelectElement).value = ""; }}>
          <option value="">{t("+ Shell local…")}</option>
          {#each shells.profiles as p (p.id)}
            {@const id = "local:" + p.id}
            <option value={id}>{sel.includes(id) ? "✓ " : ""}{p.name}</option>
          {/each}
        </select>
      {/if}
      <details class="panels">
        <summary>{t("Ajouter un panneau (ping, statut, suivi de fichier)")}</summary>
        <div class="prow">
          <input class="mono grow" placeholder={t("Cible à pinguer")} bind:value={pingTarget} />
          <button class="small-btn" disabled={!pingTarget.trim()} onclick={() => { toggle(panelId.ping(pingTarget), true); pingTarget = ""; }}>{t("+ Ping continu")}</button>
        </div>
        {#if mon.checks.length}
          <div class="prow">
            <select class="grow" bind:value={checkSel}>
              <option value="">{t("— contrôle de la page Statut —")}</option>
              {#each mon.checks as c (c.id)}<option value={c.id}>{c.name}</option>{/each}
            </select>
            <button class="small-btn" disabled={!checkSel} onclick={() => toggle(panelId.check(checkSel), true)}>{t("+ Carte de statut")}</button>
          </div>
        {/if}
        <div class="prow">
          <select bind:value={tailHost}>
            <option value="">{t("— hôte SSH —")}</option>
            {#each sshHosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}
          </select>
          <input class="mono grow" placeholder={"/var/log/syslog ou C:\\logs\\app.log"} bind:value={tailPath} />
          <button class="small-btn" disabled={!tailHost || !tailPath.trim()} onclick={() => { toggle(panelId.tail(tailHost, tailPath.trim()), true); tailPath = ""; }}>{t("+ Suivi de fichier")}</button>
        </div>
      </details>
      <div class="list">
        <HostTreePicker selected={sel} {filter} ontoggle={(ids, on) => ids.forEach((id) => toggle(id, on))} />
      </div>
    </section>

    <section class="card side">
      <div class="row"><h3 class="grow">{t("Sélection")} ({sel.length}){#if windows > 1} <span class="warn-text small" title={t("Une mosaïque par tranche de {n} machines", { n: MAX })}>· {t("{n} fenêtres", { n: windows })}</span>{/if}</h3>
        <button class="ghost small" disabled={!sel.length} onclick={() => (app.mosaicSelection = [])}>{t("Vider")}</button></div>
      <div class="previewbox">
        {#each preview as r (r.id)}
          <div class="pv" style="left:{r.x}%;top:{r.y}%;width:{r.w}%;height:{r.h}%"><span>{displayName(r.hostId)}</span></div>
        {:else}
          <p class="muted small empty">{t("Cochez des machines à gauche.")}</p>
        {/each}
      </div>
      <div class="order">
        {#each sel as id, i (id)}
          <div class="orow">
            <span class="num">{i + 1}</span><span class="grow ellipsis">{displayName(id)}</span>
            <button class="ghost icon" title={t("Monter")} disabled={i === 0} onclick={() => move(i, -1)}><Icon name="up" size={12} /></button>
            <button class="ghost icon" title={t("Retirer")} onclick={() => toggle(id, false)}><Icon name="close" size={12} /></button>
          </div>
        {/each}
      </div>
      <label class="row"><input type="checkbox" bind:checked={broadcast} /> {t("Frappe synchronisée dès l'ouverture")}</label>
      <div class="row">
        <button disabled={!sel.length} onclick={saveMosaic}>{t("Enregistrer…")}</button>
        <span class="grow"></span>
        <button class="primary" disabled={!sel.length} onclick={open}><Icon name="grid" size={14} /> {t("Ouvrir la mosaïque")}</button>
      </div>
    </section>
  </div>
</div>

<style>
  .page {
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .head {
    display: flex;
  }
  .saved {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
    gap: 10px;
  }
  .savedcard {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    color: var(--accent);
  }
  .savedcard strong {
    color: var(--text);
    display: block;
  }
  .small-btn {
    padding: 4px 12px;
  }
  .cols {
    display: grid;
    grid-template-columns: 1fr 380px;
    gap: 14px;
    align-items: start;
  }
  .picker,
  .side {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .wrap {
    flex-wrap: wrap;
  }
  .panels {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .panels summary {
    cursor: pointer;
    color: var(--text-2);
  }
  .prow {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 6px;
  }
  .prow > :global(*) {
    min-width: 0;
  }
  .warn-text {
    color: var(--warn);
    font-weight: 400;
  }
  .tagbtn {
    font-size: 11px;
    padding: 2px 8px;
    color: var(--accent);
    background: var(--accent-soft);
    border: none;
  }
  .list {
    max-height: 60vh;
    overflow: auto;
  }
  .previewbox {
    position: relative;
    height: 200px;
    background: var(--term-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .pv {
    position: absolute;
    padding: 2px;
  }
  .pv span {
    display: flex;
    align-items: center;
    justify-content: center;
    height: 100%;
    font-size: 11px;
    background: var(--bg-3);
    border: 1px solid var(--accent);
    border-radius: 4px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    padding: 0 4px;
  }
  .empty {
    text-align: center;
    padding-top: 80px;
  }
  .order {
    max-height: 200px;
    overflow: auto;
  }
  .orow {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .num {
    width: 20px;
    color: var(--text-3);
    font-size: 11px;
  }
  .ellipsis {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
