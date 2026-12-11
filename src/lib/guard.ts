// Garde-fous du mode « production » (F16) : détection des commandes dangereuses avant envoi.
// Ce n'est PAS une barrière de sécurité (facile à contourner), seulement une protection contre
// les erreurs de manipulation.
import { prompt } from "./dialogs.svelte";
import { t } from "./i18n.svelte";

const PATTERNS: [RegExp, string][] = [
  [/\b(shutdown|poweroff|halt)\b/i, "arrêt / redémarrage"],
  [/\breboot\b/i, "redémarrage"],
  [/\b(Restart|Stop)-Computer\b/i, "redémarrage / arrêt Windows"],
  [/\bRemove-Item\b[^\n]*-(Recurse|r\b)/i, "suppression récursive"],
  [/\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive)/i, "suppression récursive (rm -rf)"],
  [/\b(rd|rmdir)\s+\/s\b/i, "suppression récursive (rd /s)"],
  [/\bdel\s+\/[sq]/i, "suppression de masse (del /s)"],
  [/\bFormat-Volume\b|\bformat\s+[a-z]:/i, "formatage de volume"],
  [/\bmkfs(\.\w+)?\b|\bdd\s+if=/i, "écriture disque bas niveau"],
  [/\bClear-Disk\b|\bInitialize-Disk\b|\bdiskpart\b/i, "opération disque"],
  [/^\s*reload\b/im, "rechargement de l'équipement (reload)"],
  [/\b(write\s+erase|erase\s+(startup-config|nvram|flash))\b/i, "effacement de configuration"],
  [/\bdelete\s+(\/force\s+)?(flash|nvram|bootflash):/i, "suppression sur l'équipement"],
  [/\bno\s+(router|interface|vlan|ip\s+route)\b/i, "suppression de configuration réseau"],
  [/\b(Disable-NetAdapter|Remove-NetIPAddress)\b|\bifdown\b|\bip\s+link\s+set\s+\S+\s+down\b/i, "coupure réseau"],
  [/\bsystemctl\s+(stop|disable|mask)\s+(sshd?|network|NetworkManager)\b/i, "arrêt de l'accès distant"],
  [/\bStop-Service\b[^\n]*\bsshd\b/i, "arrêt du service SSH"],
];

/** Motif dangereux reconnu dans la commande, ou null. */
export function dangerous(cmd: string): string | null {
  for (const [re, why] of PATTERNS) if (re.test(cmd)) return t(why);
  return null;
}

/** Confirmation renforcée : l'utilisateur doit retaper `expected` (nom d'hôte ou nombre d'hôtes). */
export async function strongConfirm(title: string, message: string, expected: string): Promise<boolean> {
  const v = await prompt(title, `${message}\n\n${t("Pour confirmer, tapez : {x}", { x: expected })}`);
  return (v ?? "").trim().toLowerCase() === expected.trim().toLowerCase();
}
