<script lang="ts">
  // Import des sessions d'autres outils (F12) : ~/.ssh/config, PuTTY, MobaXterm, mRemoteNG,
  // et des clés d'hôte d'un known_hosts OpenSSH. Les mots de passe ne sont jamais importés.
  import Icon from "./Icon.svelte";
  import { api, errMsg, type ImportedHost } from "./api";
  import { app, refreshInventory } from "./state.svelte";
  import { alertBox } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";

  type Source = "sshConfig" | "putty" | "mobaxterm" | "mremoteng";
  const sources: { id: Source; label: string; hint: string; file: boolean }[] = [
    { id: "sshConfig", label: "OpenSSH (~/.ssh/config)", hint: "Hôtes, ports, utilisateurs, ProxyJump", file: true },
    { id: "putty", label: "PuTTY", hint: "Sessions enregistrées (registre Windows)", file: false },
    { id: "mobaxterm", label: "MobaXterm", hint: "MobaXterm.ini (%APPDATA%\\MobaXterm ou dossier portable)", file: true },
    { id: "mremoteng", label: "mRemoteNG", hint: "confCons.xml (non chiffré entièrement)", file: true },
  ];

  let source = $state<Source>("sshConfig");
  let token = $state<string | null>(null);
  let fileLabel = $state("");
  let rows = $state<(ImportedHost & { on: boolean })[]>([]);
  let root = $state("Import");
  let busy = $state(false);
  let error = $state("");
  const current = $derived(sources.find((s) => s.id === source)!);

  async function pick() {
    const p = await api.pickPath("open", t("Fichier {name}", { name: current.label }));
    if (p) {
      token = p.token;
      fileLabel = p.path;
    }
  }

  async function analyse() {
    error = "";
    busy = true;
    try {
      const list = await api.importPreview(source, token);
      rows = list.map((h) => ({ ...h, on: true }));
      root = t("Import {name}", { name: current.label.split(" ")[0] });
      if (!list.length) error = t("Aucune session SSH / Telnet / série trouvée dans cette source.");
    } catch (e) {
      rows = [];
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function doImport() {
    const chosen = rows.filter((r) => r.on).map(({ on: _on, ...h }) => h);
    if (!chosen.length) return;
    busy = true;
    try {
      const r = await api.importApply(chosen, root);
      await refreshInventory();
      const pw = chosen.filter((h) => h.hasPassword).length;
      await alertBox(
        t("Import terminé"),
        t("{added} hôte(s) ajouté(s), {skipped} déjà présent(s).", { added: r.added, skipped: r.skipped }) +
          (pw ? "\n" + t("{n} session(s) avaient un mot de passe dans la source : il n'a pas été importé, rangez-le dans le coffre.", { n: pw }) : "") +
          (r.errors.length ? "\n" + t("Erreurs :") + "\n" + r.errors.join("\n") : ""),
      );
      app.importToolsOpen = false;
    } catch (e) {
      error = errMsg(e);
    } finally {
      busy = false;
    }
  }

  async function importKnown(withFile: boolean) {
    let tok: string | null = null;
    if (withFile) {
      const p = await api.pickPath("open", t("Fichier known_hosts"));
      if (!p) return;
      tok = p.token;
    }
    try {
      const r = await api.importKnownHosts(tok);
      await alertBox(
        t("Clés d'hôte importées"),
        t("{n} clé(s) ajoutée(s).", { n: r.added }) +
          (r.hashed ? "\n" + t("{n} entrée(s) hachées (HashKnownHosts) : impossibles à associer à une adresse, ignorées.", { n: r.hashed }) : "") +
          (r.invalid ? "\n" + t("{n} entrée(s) illisibles ignorées.", { n: r.invalid }) : "") +
          "\n" + t("Les clés déjà connues de ShellDeck n'ont pas été modifiées."),
      );
    } catch (e) {
      await alertBox(t("Import impossible"), errMsg(e));
    }
  }
</script>

<div class="backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (app.importToolsOpen = false)}>
  <div class="dialog card" role="dialog" aria-modal="true">
    <div class="row"><h2 class="grow">{t("Importer depuis d'autres outils")}</h2>
      <button class="ghost icon" onclick={() => (app.importToolsOpen = false)}><Icon name="close" size={14} /></button></div>

    <div class="sources">
      {#each sources as s (s.id)}
        <label class="src" class:on={source === s.id}>
          <input type="radio" name="src" checked={source === s.id} onchange={() => { source = s.id; token = null; fileLabel = ""; rows = []; error = ""; }} />
          <span><strong>{s.label}</strong><br /><span class="muted small">{t(s.hint)}</span></span>
        </label>
      {/each}
    </div>
    <div class="row">
      {#if current.file}
        <button class="small-btn" onclick={pick}>{t("Choisir un fichier…")}</button>
        <span class="muted small mono grow ellipsis">{fileLabel || t("emplacement habituel")}</span>
      {:else}<span class="grow"></span>{/if}
      <button class="primary" disabled={busy} onclick={analyse}>{busy ? t("Analyse…") : t("Analyser")}</button>
    </div>
    {#if error}<p class="err small">{error}</p>{/if}

    {#if rows.length}
      <div class="list">
        <table class="list">
          <thead><tr><th><input type="checkbox" checked={rows.every((r) => r.on)} onchange={(e) => rows.forEach((r) => (r.on = (e.target as HTMLInputElement).checked))} /></th>
            <th>{t("Nom")}</th><th>{t("Adresse")}</th><th>{t("Utilisateur")}</th><th>{t("Dossier")}</th><th></th></tr></thead>
          <tbody>
            {#each rows as r, i (i)}
              <tr>
                <td><input type="checkbox" bind:checked={r.on} /></td>
                <td>{r.name}</td>
                <td class="mono small">{r.protocol}://{r.address}{r.port ? ":" + r.port : ""}</td>
                <td class="small">{r.username ?? ""}</td>
                <td class="muted small">{r.folder}{r.jump ? ` · ${t("via {name}", { name: r.jump })}` : ""}</td>
                <td>{#if r.hasPassword}<span class="pw" title={t("Mot de passe présent dans la source : non importé")}>🔑</span>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <div class="row">
        <label class="field grow">{t("Dossier de destination")}<input bind:value={root} /></label>
        <button class="primary self-end" disabled={busy || !rows.some((r) => r.on)} onclick={doImport}>
          <Icon name="import" size={14} /> {t("Importer {n} hôte(s)", { n: rows.filter((r) => r.on).length })}</button>
      </div>
      <p class="muted small">{t("Les doublons (même adresse, port et utilisateur) sont ignorés. Les mots de passe ne sont jamais importés.")}</p>
    {/if}

    <hr />
    <div class="row">
      <span class="grow small"><strong>{t("Clés d'hôte")}</strong> {t("d'un known_hosts OpenSSH (évite de reconfirmer chaque empreinte).")}</span>
      <button class="small-btn" onclick={() => importKnown(false)}>~/.ssh/known_hosts</button>
      <button class="small-btn" onclick={() => importKnown(true)}>{t("Autre fichier…")}</button>
    </div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: grid;
    place-items: center;
    z-index: 60;
  }
  .dialog {
    width: min(900px, 94vw);
    max-height: 90vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .sources {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
    gap: 8px;
  }
  .src {
    display: flex;
    gap: 8px;
    padding: 8px;
    border: 1px solid var(--border);
    border-radius: 8px;
    cursor: pointer;
  }
  .src.on {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .list {
    max-height: 340px;
    overflow: auto;
  }
  .err {
    color: var(--danger);
    margin: 0;
  }
  hr {
    border: none;
    border-top: 1px solid var(--border);
    width: 100%;
  }
</style>
