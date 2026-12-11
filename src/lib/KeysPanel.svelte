<script lang="ts">
  // Déploiement, audit et révocation de clés SSH sur le parc (F7).
  import Icon from "./Icon.svelte";
  import type { Host } from "./api";
  import { app } from "./state.svelte";
  import { ask, confirm } from "./dialogs.svelte";
  import { t } from "./i18n.svelte";
  import { startJob } from "./mass.svelte";

  let { selected, trustUnknown }: { selected: Host[]; trustUnknown: boolean } = $props();

  let keyId = $state("");
  let scope = $state<"admin" | "user">("admin");
  let verify = $state(true);
  const keys = $derived(app.credentials.filter((c) => c.kind === "sshKey"));
  const ssh = $derived(selected.filter((h) => h.protocol === "ssh"));
  const key = $derived(keys.find((k) => k.id === keyId));

  async function unlocked(): Promise<boolean> {
    return app.vault.unlocked || (await ask<boolean>({ kind: "unlock" })) === true;
  }

  async function go(op: "deploy" | "audit" | "revoke") {
    if (!ssh.length || !(await unlocked())) return;
    if (op !== "audit" && !key) return;
    const what = op === "deploy" ? t("Déployer la clé « {name} »", { name: key!.name }) : op === "revoke" ? t("RETIRER la clé « {name} »", { name: key!.name }) : t("Lister les clés autorisées");
    if (!(await confirm(t("Clés SSH"), t("{what} sur {n} hôte(s) ?", { what, n: ssh.length }) + (op === "revoke" ? t("\n\nAttention : si c'est votre seul moyen de connexion, vous perdrez l'accès.") : ""), op === "revoke", t("Lancer")))) return;
    await startJob(t("Clés SSH : {op}", { op: op === "deploy" ? t("déploiement") : op === "revoke" ? t("révocation") : t("audit") }), ssh.map((h) => h.id),
      { kind: "keys", op, keyId: key?.id ?? null, publicKey: "", scope, verify }, trustUnknown);
  }
</script>

<div class="card form">
  <p class="muted small">{t("Ajoute la clé publique au bon fichier (Windows :")} <code>administrators_authorized_keys</code> {t("avec ses ACL, ou")}
    <code>~\.ssh\authorized_keys</code> {t("; Linux :")} <code>~/.ssh/authorized_keys</code>{t("), sans doublon. L'audit liste les clés autorisées, signale celles inconnues du coffre et indique si l'authentification par mot de passe est encore active (rien n'est désactivé automatiquement : risque de perdre l'accès).")}</p>
  {#if !app.vault.unlocked}<p class="small muted"><Icon name="lock" size={12} /> {t("Déverrouillez le coffre pour choisir une clé.")}</p>{/if}
  <div class="row">
    <label class="field grow">{t("Clé du coffre")}
      <select bind:value={keyId}>
        <option value="">{t("— choisir —")}</option>
        {#each keys as k (k.id)}<option value={k.id}>{k.name} · {k.algorithm} · {k.fingerprint?.slice(0, 20)}…</option>{/each}
      </select></label>
    <label class="field">{t("Fichier (Windows)")}
      <select bind:value={scope}>
        <option value="admin">{t("Administrateurs")} (administrators_authorized_keys)</option>
        <option value="user">{t("Utilisateur")} (~\.ssh\authorized_keys)</option>
      </select></label>
  </div>
  <label class="row small"><input type="checkbox" bind:checked={verify} /> {t("Vérifier la connexion par clé après le déploiement (hôtes sans rebond)")}</label>
  <div class="row">
    <button onclick={() => go("audit")} disabled={!ssh.length}><Icon name="search" size={14} /> {t("Auditer")}</button>
    <button class="danger" onclick={() => go("revoke")} disabled={!ssh.length || !key}><Icon name="trash" size={14} /> {t("Révoquer")}</button>
    <span class="grow"></span>
    <button class="primary" onclick={() => go("deploy")} disabled={!ssh.length || !key}><Icon name="key" size={14} /> {t("Déployer sur {n} hôte(s)", { n: ssh.length })}</button>
  </div>
</div>
