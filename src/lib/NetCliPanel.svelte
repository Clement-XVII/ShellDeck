<script lang="ts">
  // Scripts CLI d'équipements réseau (F4) et sauvegarde / comparaison des configurations (F5).
  import Icon from "./Icon.svelte";
  import { api, errMsg, type ConfigVersion, type DiffLine, type Host } from "./api";
  import { app } from "./state.svelte";
  import { alertBox, confirm } from "./dialogs.svelte";
  import { dangerous, strongConfirm } from "./guard";
  import { mass, startJob } from "./mass.svelte";
  import { t } from "./i18n.svelte";

  let { mode, selected, trustUnknown, ensureVault }: {
    mode: "cli" | "configs";
    selected: Host[];
    trustUnknown: boolean;
    ensureVault: () => Promise<boolean>;
  } = $props();

  // ── Script CLI ──
  let script = $state("show version\nshow ip interface brief");
  let stopOnError = $state(true);
  let timeoutSecs = $state(30);
  const ssh = $derived(selected.filter((h) => h.protocol === "ssh"));
  const notCisco = $derived(ssh.filter((h) => h.machineType !== "cisco" && h.machineType !== "stormshield" && h.machineType !== "network").length);

  async function runCli() {
    const lines = script.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l.trim() && !l.trim().startsWith("!"));
    if (!lines.length || !ssh.length) return;
    if (!(await ensureVault())) return;
    if (!(await confirm(t("Script CLI"), `${t("Envoyer {n} commande(s) à {h} équipement(s) ?", { n: lines.length, h: ssh.length })}\n\n${lines.slice(0, 12).join("\n")}`, false, t("Exécuter")))) return;
    const prod = ssh.filter((h) => h.production);
    const danger = lines.map(dangerous).find((d) => d);
    const strong = !!(prod.length && danger);
    if (strong && !(await strongConfirm(t("Commande dangereuse en production"), t("{danger} sur {n} équipement(s) de production.", { danger, n: prod.length }), String(ssh.length)))) return;
    await startJob(`${t("CLI")} : ${lines[0]}${lines.length > 1 ? " (+" + (lines.length - 1) + ")" : ""}`, ssh.map((h) => h.id),
      { kind: "cli", lines, stopOnError, timeoutSecs }, trustUnknown, mass.waves, strong);
  }

  // ── Configurations ──
  let hostId = $state<string>("");
  let versions = $state<ConfigVersion[]>([]);
  let viewA = $state("");
  let viewB = $state("");
  let content = $state("");
  let diff = $state<DiffLine[] | null>(null);
  const configHosts = $derived(app.inventory.hosts.filter((h) => h.protocol === "ssh" && h.machineType === "cisco"));

  async function backup() {
    const targets = ssh.filter((h) => h.machineType === "cisco");
    if (!targets.length) {
      await alertBox(t("Sauvegarde"), t("Sélectionnez des équipements de type « Cisco » (type de machine dans la fiche de l'hôte)."));
      return;
    }
    if (!(await ensureVault())) return;
    await startJob(t("Sauvegarde de configuration"), targets.map((h) => h.id), { kind: "configBackup" }, trustUnknown);
  }

  async function loadVersions() {
    diff = null;
    content = "";
    versions = hostId ? await api.configVersions(hostId).catch(() => []) : [];
    viewA = versions.length > 1 ? versions[versions.length - 2].id : "";
    viewB = versions.length ? versions[versions.length - 1].id : "";
  }
  async function show(id: string) {
    diff = null;
    try {
      content = await api.configRead(hostId, id);
    } catch (e) {
      content = errMsg(e);
    }
  }
  async function compare() {
    if (!viewA || !viewB) return;
    content = "";
    diff = await api.configDiff(hostId, viewA, viewB).catch(() => null);
  }
  async function exportVersion(id: string) {
    const h = app.inventory.hosts.find((x) => x.id === hostId);
    const p = await api.pickPath("save", t("Exporter la configuration (secrets masqués)"), `${h?.name ?? "config"}-${id}.txt`, [{ name: t("Texte"), extensions: ["txt", "cfg"] }]);
    if (!p) return;
    try {
      await api.configExport(hostId, id, p.token);
    } catch (e) {
      await alertBox(t("Export impossible"), errMsg(e));
    }
  }
  const fmt = (t: string) => new Date(t).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
</script>

{#if mode === "cli"}
  <div class="card form">
    <p class="muted small">{t("Envoie les commandes comme dans un terminal, en attendant l'invite entre chaque ligne (pagination désactivée, « enable » si un mot de passe est défini). Idéal pour les Cisco SG où le canal « exec » ne fonctionne pas. Les lignes commençant par « ! » sont ignorées.")}</p>
    {#if notCisco}<p class="small warn-text">{t("{n} hôte(s) sans type « Cisco / réseau » : l'invite générique sera utilisée.", { n: notCisco })}</p>{/if}
    <textarea rows="8" class="mono" bind:value={script}></textarea>
    <div class="row">
      <label class="row small"><input type="checkbox" bind:checked={stopOnError} /> {t("Arrêter à la première erreur (« % Invalid input »…)")}</label>
      <label class="field" style="width:150px">{t("Délai par ligne (s)")}<input type="number" min="5" max="600" bind:value={timeoutSecs} /></label>
      <span class="grow"></span>
      <button class="primary self-end" disabled={!ssh.length} onclick={runCli}><Icon name="play" size={14} /> {t("Exécuter sur {n} équipement(s)", { n: ssh.length })}</button>
    </div>
  </div>
{:else}
  <div class="card form">
    <div class="row">
      <span class="grow small muted">{t("Sauvegarde « show running-config » des équipements Cisco sélectionnés : une version par changement, comparaison et export avec secrets masqués.")}</span>
      <button class="primary" onclick={backup}><Icon name="download" size={14} /> {t("Sauvegarder maintenant")}</button>
    </div>
    <label class="field">{t("Équipement")}
      <select bind:value={hostId} onchange={loadVersions}>
        <option value="">{t("— choisir —")}</option>
        {#each configHosts as h (h.id)}<option value={h.id}>{h.name}</option>{/each}
      </select></label>
    {#if hostId}
      {#if !versions.length}
        <p class="muted small">{t("Aucune sauvegarde pour cet équipement.")}</p>
      {:else}
        <div class="versions">
          {#each [...versions].reverse() as v (v.id)}
            <div class="vrow">
              <span class="mono small">{fmt(v.time)}</span>
              <span class="muted small">{t("{n} lignes", { n: v.lines })} · {v.sha256.slice(0, 10)}</span>
              <span class="grow"></span>
              <button class="ghost small" onclick={() => show(v.id)}>{t("Voir")}</button>
              <button class="ghost small" onclick={() => exportVersion(v.id)}>{t("Exporter")}</button>
            </div>
          {/each}
        </div>
        {#if versions.length > 1}
          <div class="row">
            <select bind:value={viewA}>{#each versions as v (v.id)}<option value={v.id}>{fmt(v.time)}</option>{/each}</select>
            <span>→</span>
            <select bind:value={viewB}>{#each versions as v (v.id)}<option value={v.id}>{fmt(v.time)}</option>{/each}</select>
            <button onclick={compare}>{t("Comparer")}</button>
          </div>
        {/if}
        {#if diff}
          <pre class="diff mono">{#each diff.filter((d, i, a) => d.op !== "same" || a.slice(Math.max(0, i - 3), i + 4).some((x) => x.op !== "same")) as d}<span class={d.op}>{d.op === "add" ? "+ " : d.op === "del" ? "- " : "  "}{d.text}
</span>{/each}</pre>
          {#if !diff.some((d) => d.op !== "same")}<p class="muted small">{t("Aucune différence.")}</p>{/if}
        {:else if content}
          <pre class="diff mono">{content}</pre>
        {/if}
      {/if}
    {/if}
  </div>
{/if}

<style>
  .versions {
    max-height: 200px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .vrow {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 4px 8px;
    border-bottom: 1px solid var(--border);
  }
  .diff {
    max-height: 420px;
    overflow: auto;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px;
    margin: 0;
  }
  .diff .add {
    color: var(--ok);
  }
  .diff .del {
    color: var(--danger);
  }
  .warn-text {
    color: var(--warn);
  }
</style>
