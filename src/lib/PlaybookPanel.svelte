<script lang="ts">
  // Playbooks (F13) : suites d'étapes (à partir des modèles) avec conditions.
  import Icon from "./Icon.svelte";
  import { isRemoteExec, type Host, type Interpreter, type PlaybookStep, type StepOutcome } from "./api";
  import { toExec } from "./winscripts";
  import { app, savePref } from "./state.svelte";
  import { confirm, prompt } from "./dialogs.svelte";
  import { dangerous, strongConfirm } from "./guard";
  import { mass, startJob } from "./mass.svelte";
  import { askVars } from "./tplvars.svelte";
  import { t } from "./i18n.svelte";

  let { selected, trustUnknown, ensureVault }: { selected: Host[]; trustUnknown: boolean; ensureVault: () => Promise<boolean> } = $props();

  type Saved = { name: string; steps: PlaybookStep[] };
  const load = (): Saved[] => {
    try {
      return JSON.parse(localStorage.getItem("shelldeck.playbooks") ?? "[]");
    } catch {
      return [];
    }
  };
  let saved = $state<Saved[]>(load());
  let steps = $state<PlaybookStep[]>([]);
  let whatIf = $state(false);
  let addTpl = $state("");
  const ssh = $derived(selected.filter((h) => isRemoteExec(h)));

  function persist() {
    try {
      localStorage.setItem("shelldeck.playbooks", JSON.stringify(saved));
    } catch {
      /* stockage indisponible */
    }
    savePref("playbooks", saved);
  }
  // Identifiant stable par étape : cible des sauts, insensible au réordonnancement.
  const newId = () => crypto.randomUUID();
  /** Complète les identifiants (anciens playbooks) et convertit les sauts par index en sauts par identifiant. */
  function withIds(list: PlaybookStep[]): PlaybookStep[] {
    for (const s of list) {
      s.id ||= newId();
      // Ancien réglage « seulement si l'étape précédente a réussi » : il contredisait le choix
      // « si échec → continuer » affiché. La suite est désormais décidée par les listes ✓ / ✗ seules.
      s.onlyIfPreviousOk = false;
      if (!s.onFailure && !s.stopOnError) s.onFailure = "next";
    }
    const fix = (o: StepOutcome | undefined) => (o && typeof o === "object" && typeof o.goto === "number" ? (list[o.goto] ? { goto: list[o.goto].id! } : undefined) : o);
    for (const s of list) {
      s.onSuccess = fix(s.onSuccess);
      s.onFailure = fix(s.onFailure);
    }
    return list;
  }
  function addFromTemplate() {
    const tp = app.massTemplates.find((x) => x.id === addTpl);
    if (!tp) return;
    const ex = toExec(tp.interp, tp.script);
    steps.push({ id: newId(), name: t(tp.label), interpreter: ex.interpreter, script: ex.script, timeoutSecs: tp.timeoutSecs, onlyIfPreviousOk: false, stopOnError: true });
    addTpl = "";
  }
  function addEmpty() {
    steps.push({ id: newId(), name: t("Étape {n}", { n: steps.length + 1 }), interpreter: "pwsh" as Interpreter, script: "", timeoutSecs: 120, onlyIfPreviousOk: false, stopOnError: true });
  }
  function move(i: number, d: number) {
    const j = i + d;
    if (j < 0 || j >= steps.length) return;
    [steps[i], steps[j]] = [steps[j], steps[i]];
  }
  /** Retire une étape ; les sauts qui la visaient reviennent à la suite par défaut. */
  function remove(i: number) {
    const [gone] = steps.splice(i, 1);
    const hits = (o: StepOutcome | undefined) => !!o && typeof o === "object" && o.goto === gone.id;
    for (const s of steps) {
      if (hits(s.onSuccess)) s.onSuccess = undefined;
      if (hits(s.onFailure)) {
        s.onFailure = undefined;
        s.stopOnError = true;
      }
    }
  }
  // Valeur des listes « si succès / si échec » : "next", "stop" ou "goto:<id>".
  const encSuccess = (s: PlaybookStep) => enc(s.onSuccess ?? "next");
  const encFailure = (s: PlaybookStep) => enc(s.onFailure ?? (s.stopOnError ? "stop" : "next"));
  const enc = (o: StepOutcome) => (typeof o === "object" ? `goto:${o.goto}` : o);
  const dec = (v: string): StepOutcome => (v.startsWith("goto:") ? { goto: v.slice(5) } : (v as "next" | "stop"));
  function setSuccess(s: PlaybookStep, v: string) {
    s.onSuccess = v === "next" ? undefined : dec(v);
  }
  function setFailure(s: PlaybookStep, v: string) {
    // stopOnError reste renseigné pour les anciennes versions ; « continuer » est explicite.
    s.stopOnError = v !== "next";
    s.onFailure = v === "stop" ? undefined : dec(v);
  }
  const label = (k: number) => `${k + 1}. ${steps[k].name}`.slice(0, 40);
  async function save() {
    const name = (await prompt(t("Enregistrer le playbook"), t("Nom")))?.trim();
    if (!name) return;
    saved = [...saved.filter((x) => x.name !== name), { name, steps: $state.snapshot(steps) as PlaybookStep[] }];
    persist();
  }
  async function run() {
    if (!steps.length || !ssh.length) return;
    // Variables de chaque étape saisies avant le lancement (aperçu inclus).
    const final: PlaybookStep[] = [];
    for (const st of steps) {
      const s = await askVars(st.script);
      if (s == null) return;
      final.push({ ...$state.snapshot(st), script: s } as PlaybookStep);
    }
    if (!(await ensureVault())) return;
    if (!(await confirm(t("Playbook"), `${whatIf ? t("Exécuter {n} étape(s) sur {h} hôte(s) en simulation ?", { n: final.length, h: ssh.length }) : t("Exécuter {n} étape(s) sur {h} hôte(s) ?", { n: final.length, h: ssh.length })}${whatIf && final.some((s) => s.interpreter === "raw") ? "\n\n" + t("Les étapes « commande brute » ne seront pas exécutées (pas de simulation possible).") : ""}${whatIf ? "\n" + t("Simulation : seules les cmdlets PowerShell qui gèrent -WhatIf sont simulées ; un exécutable lancé par le script agit réellement.") : ""}\n\n${final.map((s, i) => `${i + 1}. ${s.name}`).join("\n")}`, false, t("Exécuter")))) return;
    const prod = ssh.filter((h) => h.production);
    const danger = final.map((s) => dangerous(s.script)).find((d) => d);
    // Simulation comprise : un exécutable (shutdown.exe…) ignore -WhatIf et agit vraiment.
    const strong = !!(prod.length && danger);
    if (strong && !(await strongConfirm(t("Commande dangereuse en production"), t("{danger} sur {n} hôte(s) de production.", { danger, n: prod.length }), String(ssh.length)))) return;
    await startJob(`${t("Playbook")} : ${final.map((s) => s.name).join(" → ").slice(0, 80)}`, ssh.map((h) => h.id), { kind: "playbook", steps: final, whatIf }, trustUnknown, mass.waves, strong);
  }
</script>

<div class="card form">
  <p class="muted small">{t("Un playbook enchaîne plusieurs étapes sur chaque hôte, sur la même connexion. Pour chaque étape, choisissez la suite en cas de succès ({ok}) et d'échec ({ko}) : étape suivante, arrêt, ou saut vers une autre étape. Les variables {vars} sont demandées au lancement.", { vars: "{{…}}", ok: "✓", ko: "✗" })}</p>
  {#if saved.length}
    <div class="row wrap">
      {#each saved as p (p.name)}
        <span class="chip">
          <button class="ghost small" onclick={() => (steps = withIds(structuredClone($state.snapshot(p.steps)) as PlaybookStep[]))}>{p.name}</button>
          <button class="ghost icon" title={t("Supprimer")} onclick={() => { saved = saved.filter((x) => x.name !== p.name); persist(); }}><Icon name="close" size={11} /></button>
        </span>
      {/each}
    </div>
  {/if}
  {#each steps as st, i (st.id ?? i)}
    <div class="step">
      <div class="row">
        <span class="num">{i + 1}</span>
        <input class="grow name" bind:value={st.name} />
        <select class="interp" bind:value={st.interpreter}>
          <option value="pwsh">PowerShell 7</option>
          <option value="powershell">Windows PowerShell</option>
          <option value="raw">{t("Commande brute")}</option>
        </select>
        <button class="ghost icon" title={t("Monter")} disabled={i === 0} onclick={() => move(i, -1)}><Icon name="up" size={12} /></button>
        <button class="ghost icon danger" title={t("Retirer")} onclick={() => remove(i)}><Icon name="trash" size={12} /></button>
      </div>
      <textarea class="mono" rows="3" bind:value={st.script}></textarea>
      <div class="row small opts">
        <label class="row outcome ok" title={t("Si l'étape réussit (code de sortie 0) : passer à l'étape suivante, arrêter le playbook pour cet hôte (compté comme réussi), ou aller à une autre étape.")}>
          <Icon name="check" size={12} />
          <select value={encSuccess(st)} onchange={(e) => setSuccess(st, e.currentTarget.value)}>
            <option value="next">{t("suivante")}</option>
            <option value="stop">{t("arrêter")}</option>
            {#each steps as o, k (o.id ?? k)}<option value={`goto:${o.id}`}>↪ {label(k)}</option>{/each}
          </select>
        </label>
        <label class="row outcome ko" title={t("Si l'étape échoue (code de sortie non nul, erreur ou délai dépassé) : arrêter le playbook pour cet hôte, continuer quand même (l'hôte reste en échec), ou aller à une autre étape (ex. remédiation ; l'échec est alors considéré comme traité).")}>
          <Icon name="close" size={12} />
          <select value={encFailure(st)} onchange={(e) => setFailure(st, e.currentTarget.value)}>
            <option value="stop">{t("arrêter")}</option>
            <option value="next">{t("continuer")}</option>
            {#each steps as o, k (o.id ?? k)}<option value={`goto:${o.id}`}>↪ {label(k)}</option>{/each}
          </select>
        </label>
        <label class="row" title={t("Délai maximal de l'étape, en secondes : au-delà, l'étape est en échec.")}><Icon name="history" size={12} /> <input type="number" min="5" style="width:64px" bind:value={st.timeoutSecs} /> s</label>
      </div>
    </div>
  {/each}
  <div class="row add">
    <select class="grow" bind:value={addTpl} onchange={addFromTemplate}>
      <option value="">{t("+ Ajouter une étape depuis un modèle…")}</option>
      {#each app.massTemplates as tp (tp.id)}<option value={tp.id}>{t(tp.label)}</option>{/each}
    </select>
    <button class="small-btn" onclick={addEmpty}><Icon name="plus" size={12} /> {t("Étape vide")}</button>
  </div>
  <div class="row actions">
    <label class="row small" title={t("Seules les cmdlets PowerShell qui gèrent -WhatIf sont simulées. Les étapes « commande brute » sont ignorées ; un exécutable (shutdown.exe…) lancé par un script agit réellement.")}><input type="checkbox" bind:checked={whatIf} /> {t("Simulation (-WhatIf)")}</label>
    <button disabled={!steps.length} onclick={save}>{t("Enregistrer…")}</button>
    <button class="primary" disabled={!steps.length || !ssh.length} onclick={run}><Icon name="play" size={14} /> {t("Exécuter sur {n} hôte(s)", { n: ssh.length })}</button>
  </div>
</div>

<style>
  .step {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .num {
    font-weight: 700;
    color: var(--accent);
    width: 18px;
  }
  .name {
    min-width: 0;
    flex: 1 1 200px;
  }
  .interp {
    min-width: 0;
    flex: 0 0 190px;
  }
  /* Barre du bas : ajout d'étapes, puis actions alignées à droite. */
  .add > select {
    flex: 1 1 240px;
    max-width: 420px;
  }
  .actions {
    justify-content: flex-end;
    padding-top: 4px;
    border-top: 1px solid var(--border);
  }
  .opts {
    flex-wrap: wrap;
    row-gap: 4px;
  }
  .outcome {
    gap: 3px;
    min-width: 0;
  }
  .outcome select {
    max-width: 150px;
    min-width: 0;
    padding-top: 1px;
    padding-bottom: 1px;
  }
  .outcome.ok {
    color: var(--ok, #3fb950);
  }
  .outcome.ko {
    color: var(--danger, #f85149);
  }
  .outcome select {
    color: var(--text);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    border: 1px solid var(--border);
    border-radius: 12px;
  }
</style>
