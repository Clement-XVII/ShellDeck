// Déverrouillage du coffre avec second facteur éventuel (A2F au déverrouillage, clé de sécurité
// absente). Le backend garde le coffre verrouillé tant que le second facteur n'est pas vérifié ;
// `unlockVault` ouvre alors l'invite (SecondFactorPrompt.svelte) et attend son issue.
import { api, keywatchApi, type LockReason, type SecondFactorPrompt } from "./api";

type Waiting = SecondFactorPrompt & { resolve: () => void; reject: (e: unknown) => void };

export const secondFactor = $state({ prompt: null as Waiting | null });
/** Origine du dernier verrouillage (texte de l'écran de verrouillage). */
export const lockInfo = $state({ reason: null as LockReason | null });

/** Erreur levée quand l'utilisateur abandonne l'invite du second facteur. */
export class SecondFactorCancelled extends Error {
  constructor() {
    super("cancelled");
  }
}

/** Mot de passe maître puis, si le backend l'exige, second facteur. Rejette si annulé. */
export async function unlockVault(password: string): Promise<void> {
  const r = await api.vaultUnlock(password);
  if (!r?.secondFactor) return;
  const prompt = r.secondFactor;
  return new Promise<void>((resolve, reject) => {
    secondFactor.prompt?.reject(new SecondFactorCancelled());
    secondFactor.prompt = { ...prompt, resolve, reject };
  });
}

export function secondFactorDone() {
  const p = secondFactor.prompt;
  secondFactor.prompt = null;
  p?.resolve();
}

export async function secondFactorCancel() {
  const p = secondFactor.prompt;
  secondFactor.prompt = null;
  await keywatchApi.unlockCancel().catch(() => {});
  p?.reject(new SecondFactorCancelled());
}

/** Abandon décidé par le backend (expiration, verrou après trop d'échecs). */
export function secondFactorAbort(e: unknown) {
  const p = secondFactor.prompt;
  secondFactor.prompt = null;
  p?.reject(e);
}
