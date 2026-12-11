// Dialogues modaux à base de promesses + enchaînement des invites de connexion
// (clé d'hôte inconnue / changée, mot de passe, déverrouillage du coffre).
import { t } from "./i18n.svelte";
import { api, isCoreError, type ConnectExtras, type Host, type LapsPassword } from "./api";

export type DialogReq =
  | { kind: "hostKeyUnknown"; host: string; detail: any }
  | { kind: "hostKeyChanged"; host: string; detail: any }
  | { kind: "password"; title: string; message: string }
  | { kind: "unlock" }
  | { kind: "confirm"; title: string; message: string; danger?: boolean; ok?: string }
  | { kind: "prompt"; title: string; label: string; value?: string; secret?: boolean }
  | { kind: "alert"; title: string; message: string }
  | { kind: "laps"; host: string; data: LapsPassword };

type Pending = DialogReq & { id: number; resolve: (v: any) => void };

export const dialogs = $state({ queue: [] as Pending[] });
let seq = 0;

export function ask<T = any>(req: DialogReq): Promise<T> {
  return new Promise<T>((resolve) => {
    dialogs.queue.push({ ...req, id: ++seq, resolve } as Pending);
  });
}

export function answer(id: number, value: unknown) {
  const i = dialogs.queue.findIndex((d) => d.id === id);
  if (i < 0) return;
  const [d] = dialogs.queue.splice(i, 1);
  d.resolve(value);
}

export const confirm = (title: string, message: string, danger = false, ok?: string) =>
  ask<boolean>({ kind: "confirm", title, message, danger, ok });
export const prompt = (title: string, label: string, value = "") =>
  ask<string | null>({ kind: "prompt", title, label, value });
export const secretPrompt = (title: string, label: string) =>
  ask<string | null>({ kind: "prompt", title, label, secret: true });
export const alertBox = (title: string, message: string) => ask<void>({ kind: "alert", title, message });

/**
 * Exécute une tentative de connexion et gère les invites interactives :
 * - clé d'hôte inconnue → confirmation explicite de l'empreinte (TOFU) ;
 * - clé d'hôte changée → alerte bloquante, aucune connexion sans action délibérée ;
 * - authentification refusée → saisie d'un mot de passe ponctuel (non stocké) ;
 * - coffre verrouillé → déverrouillage.
 */
export async function withConnectPrompts<T>(host: Host, attempt: (x: ConnectExtras) => Promise<T>): Promise<T> {
  const extras: ConnectExtras = {};
  for (let i = 0; i < 8; i++) {
    try {
      return await attempt(extras);
    } catch (e) {
      if (!isCoreError(e)) throw e;
      switch (e.kind) {
        case "unknownHostKey": {
          const ok = await ask<boolean>({ kind: "hostKeyUnknown", host: host.name, detail: e.detail });
          if (!ok) throw e;
          extras.accept = { host: e.detail.host, fingerprint: e.detail.fingerprint };
          continue;
        }
        case "hostKeyChanged": {
          const replace = await ask<boolean>({ kind: "hostKeyChanged", host: host.name, detail: e.detail });
          if (!replace) throw e;
          await api.knownHostsRemove(e.detail.host);
          extras.accept = null;
          continue;
        }
        case "authFailed": {
          const pw = await ask<string | null>({
            kind: "password",
            title: t("Authentification — {name}", { name: host.name }),
            message:
              (e.detail?.tried?.length
                ? t("Méthodes refusées : {list}. ", { list: e.detail.tried.join(", ") })
                : t("Aucun identifiant associé à cet hôte. ")) +
              t("Mot de passe pour {user}@{addr} (non enregistré) :", { user: host.username ?? t("l'utilisateur"), addr: host.address }),
          });
          if (pw == null) throw e;
          extras.password = pw;
          continue;
        }
        case "vaultLocked": {
          const ok = await ask<boolean>({ kind: "unlock" });
          if (!ok) throw e;
          continue;
        }
        default:
          throw e;
      }
    }
  }
  throw new Error(t("trop de tentatives"));
}
