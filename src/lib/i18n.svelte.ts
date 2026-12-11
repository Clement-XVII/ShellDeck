// Interface en français (langue de référence) et en anglais (F18).
// `t("texte français")` renvoie la traduction anglaise si l'anglais est choisi et qu'elle existe,
// sinon le texte français : les écrans pas encore traduits restent lisibles.
import { app } from "./state.svelte";

const EN: Record<string, string> = {
  // Navigation
  "Hôtes": "Hosts",
  "Mosaïque": "Mosaic",
  "Actions de masse": "Bulk actions",
  "Réseau": "Network",
  "Statut": "Status",
  "Parc": "Fleet",
  "Audit": "Audit",
  "Tunnels": "Tunnels",
  "Coffre": "Vault",
  "ouvert": "unlocked",
  "verrouillé": "locked",
  "Clés d'hôte": "Host keys",
  "Paramètres": "Settings",
  "en panne": "down",
  "Gestion": "Home",
  "Connexion rapide (Ctrl+K)": "Quick connect (Ctrl+K)",
  "Rechercher dans toutes les sessions (Ctrl+Maj+K)": "Search all sessions (Ctrl+Shift+K)",
  "Rechercher un hôte…": "Search hosts…",
  // Palette
  "Se connecter à… (nom, IP, #tag) — Entrée : terminal, Maj+Entrée : SFTP": "Connect to… (name, IP, #tag) — Enter: terminal, Shift+Enter: SFTP",
  "Aucun hôte correspondant.": "No matching host.",
  "Extraits": "Snippets",
  "Envoyer au terminal actif": "Send to the active terminal",
  // Recherche globale
  "Rechercher dans toutes les sessions": "Search all sessions",
  "Rechercher dans toutes les sessions ouvertes…": "Search all open sessions…",
  "terminal(aux)": "terminal(s)",
  "Aucun résultat.": "No results.",
  "Tapez un texte : les tampons de tous les terminaux ouverts sont parcourus.": "Type some text: the buffers of every open terminal are searched.",
  // Terminal
  "Rechercher (Ctrl+Maj+F)": "Search (Ctrl+Shift+F)",
  "Diviser verticalement": "Split vertically",
  "Diviser horizontalement": "Split horizontally",
  "Fermer ce panneau": "Close this pane",
  "Horodatage des lignes": "Line timestamps",
  "Capturer la sortie dans un fichier": "Capture output to a file",
  "Arrêter la capture": "Stop capture",
  "Entrée pour se connecter.": "Press Enter to connect.",
  // Paramètres
  "Apparence": "Appearance",
  "Thème": "Theme",
  "Sombre": "Dark",
  "Clair": "Light",
  "Langue": "Language",
  "Taille de police du terminal": "Terminal font size",
  "Terminal": "Terminal",
  "Copier automatiquement la sélection (clic droit = coller, façon PuTTY)": "Copy selection automatically (right click = paste, PuTTY style)",
  "Rouvrir les onglets au démarrage (sans reconnexion : Entrée pour se connecter)": "Reopen tabs at startup (no reconnection: press Enter to connect)",
  "Coloration des lignes": "Line highlighting",
  "Colorer les mots-clés (expressions régulières, insensibles à la casse)": "Highlight keywords (regular expressions, case-insensitive)",
  "Ajouter une règle": "Add a rule",
  "Extraits de commandes": "Command snippets",
  "Nouvel extrait": "New snippet",
  "Sécurité": "Security",
  "Journal des actions": "Action log",
  "Enregistrement des sessions": "Session recording",
  "État des hôtes (pastilles)": "Host status (dots)",
  "Sauvegarde": "Backup",
  // Audit
  "Journal d'audit": "Audit log",
  "Sessions enregistrées": "Recorded sessions",
  "Actualiser": "Refresh",
  "Exporter…": "Export…",
};

// Dictionnaires complémentaires par zone de l'interface (src/lib/i18n/*.ts).
const parts = import.meta.glob<{ default: Record<string, string> }>("./i18n/*.ts", { eager: true });
for (const m of Object.values(parts)) Object.assign(EN, m.default);

/** Traduction ; `{nom}` est remplacé par `vars.nom`. */
export function t(fr: string, vars?: Record<string, string | number>): string {
  let s = app.prefs.lang === "en" ? (EN[fr] ?? fr) : fr;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v));
  return s;
}
