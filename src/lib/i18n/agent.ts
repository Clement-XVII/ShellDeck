// Page « Agent IA » (pont MCP), invite de double authentification réutilisable.
export default {
  // Navigation
  "Agent IA": "AI agent",
  "Demandes d'approbation en attente": "Pending approval requests",
  "Alertes de l'agent": "Agent alerts",
  "Pont agent actif": "Agent bridge enabled",
  "actif": "on",

  // Alertes
  "Tentative sur la production": "Production attempt",
  "Hors périmètre": "Out of scope",
  "Hôte-piège touché": "Decoy host touched",
  "Trop d'échecs": "Too many failures",
  "Exécutable non reconnu": "Unknown executable",
  "Politique altérée": "Policy altered",
  "Inventaire modifié": "Inventory modified",
  "Motif sensible": "Sensitive pattern",
  "Débit dépassé": "Rate exceeded",
  "Alertes": "Alerts",
  "inventory.json a été modifié hors de ShellDeck : le pont reste coupé jusqu'à confirmation.":
    "inventory.json was modified outside ShellDeck: the bridge stays off until you confirm.",
  "Fichier de politique illisible ou altéré : enregistrez-la à nouveau.": "Policy file unreadable or altered: save it again.",
  "Faire confiance à l'inventaire actuel": "Trust the current inventory",
  "inventory.json a été modifié hors de ShellDeck. Vérifiez les hôtes (production, adresses, rebonds) avant de confirmer.":
    "inventory.json was modified outside ShellDeck. Check the hosts (production, addresses, jump hosts) before confirming.",

  // Coupures
  "coupure manuelle": "manual cut",
  "verrouillage": "lock",
  "bail expiré": "lease expired",
  "hôte-piège": "decoy host",
  "trop d'échecs": "too many failures",
  "politique altérée": "policy altered",
  "inventaire modifié": "inventory modified",
  "canal arrêté": "channel stopped",

  // Modes
  "Lecture seule": "Read-only",
  "Approbation par commande": "Approve each command",
  "Automatique sur liste blanche": "Automatic on allowlist",
  "Seules les règles de lecture de la liste blanche et les runbooks en lecture seule s'exécutent ; tout le reste est refusé.":
    "Only the allowlist's read rules and read-only runbooks run; everything else is refused.",
  "Les règles de lecture s'exécutent seules ; toute autre commande attend votre approbation (A2F).":
    "Read rules run on their own; any other command waits for your approval (2FA).",
  "Les règles d'écriture de la liste blanche s'exécutent aussi sans approbation ; le reste attend votre approbation.":
    "The allowlist's write rules also run without approval; the rest waits for your approval.",

  // Décisions
  "autorisé": "allowed",
  "approuvé": "approved",
  "refusé": "refused",
  "rejeté": "rejected",
  "expiré": "expired",
  "Shell": "Shell",

  // Barre d'état
  "Chargement…": "Loading…",
  "Le pont exige le coffre déverrouillé.": "The bridge requires the vault to be unlocked.",
  "Actif": "On",
  "Le pont se coupe seul à la fin du bail.": "The bridge shuts itself off when the lease ends.",
  "Dernière coupure : {r}, {h}": "Last cut: {r}, {h}",
  "Coupé": "Off",
  "Aucun agent connecté": "No agent connected",
  "Durée du bail": "Lease duration",
  "Mot de passe maître + second facteur": "Master password + second factor",
  "Enregistrez d'abord une politique": "Save a policy first",
  "Arrêt d'urgence : coupe le pont, annule les demandes, sans confirmation": "Emergency stop: cuts the bridge and cancels requests, no confirmation",
  "Couper": "Cut",
  "Activer le pont agent": "Enable the agent bridge",
  "Bail de {n} min : le pont se coupe seul à l'échéance.": "{n}-minute lease: the bridge shuts itself off when it ends.",

  // Approbations
  "Approuver la commande": "Approve the command",
  "{host} — empreinte {d}": "{host} — digest {d}",
  "Approuver": "Approve",
  "Demandes d'approbation": "Approval requests",
  "Agent": "Agent",
  "Délai d'exécution": "Execution timeout",
  "runbook": "runbook",
  "Commande sensible : facteur fort exigé s'il en existe un": "Sensitive command: a strong factor is required if one is enrolled",
  "renforcé": "reinforced",
  "Expire à {h}": "Expires at {h}",
  "expirée": "expired",
  "Commande complète": "Full command",
  "{n} caractère(s) invisible(s) ou ambigu(s) rendu(s) visible(s) : vérifiez la commande.":
    "{n} invisible or ambiguous character(s) made visible: check the command.",
  "Empreinte liée à l'approbation : {d}": "Digest bound to the approval: {d}",
  "Refuser": "Reject",
  "Déverrouillez le coffre pour gérer la politique et les jetons de l'agent.": "Unlock the vault to manage the agent's policy and tokens.",

  // Sous-onglets
  "Politique": "Policy",
  "Modification en attente": "Pending change",
  "Jetons": "Tokens",
  "Configuration MCP": "MCP setup",
  "Runbooks": "Runbooks",
  "Activité": "Activity",

  // Politique
  "Enregistrer la politique de l'agent": "Save the agent policy",
  "{n} hôte(s), mode « {m} ». Un élargissement ne prend effet qu'après un délai de latence.":
    "{n} host(s), \"{m}\" mode. A widening only takes effect after a delay.",
  "Élargissement enregistré : effectif à {h}.": "Widening saved: effective at {h}.",
  "Politique enregistrée (effet immédiat).": "Policy saved (effective now).",
  "Élargissement en attente : effectif dans {c}": "Pending widening: effective in {c}",
  "Annuler la modification en attente": "Cancel the pending change",
  "Aucune politique : rien n'est autorisé. Enregistrez-en une pour pouvoir activer le pont.":
    "No policy: nothing is allowed. Save one to be able to enable the bridge.",
  "En vigueur : {m}, {n} hôte(s), enregistrée le {d}.": "In force: {m}, {n} host(s), saved {d}.",
  "Périmètre": "Scope",
  "Hôtes effectivement confiés à l'agent": "Hosts actually entrusted to the agent",
  "Dans le périmètre": "In scope",
  "Accès": "Access",
  "Hôte-piège : tout accès coupe le pont": "Decoy host: any access cuts the bridge",
  "Piège": "Decoy",
  "Hôte-piège": "Decoy host",
  "Production : invisible pour l'agent, jamais sélectionnable": "Production: invisible to the agent, never selectable",
  "interdit": "forbidden",
  "Épinglé production à l'enregistrement : le retirer (l'hôte n'est plus marqué production)":
    "Pinned as production when saved: unpin it (the host is no longer marked production)",
  "Garder épinglé production": "Keep pinned as production",
  "désépinglé": "unpinned",
  "Seuls les hôtes SSH et WinRM peuvent être confiés à l'agent": "Only SSH and WinRM hosts can be entrusted to the agent",
  "SSH/WinRM seulement": "SSH/WinRM only",
  "piège": "decoy",
  "via étiquette/dossier": "via tag/folder",
  "Étiquettes": "Tags",
  "Dossiers": "Folders",
  "Un nouvel hôte n'entre jamais seul dans le périmètre : il est résolu à l'enregistrement.":
    "A new host never joins the scope on its own: the scope is resolved when saved.",
  "Mode": "Mode",
  "Liste blanche": "Allowlist",
  "Début de commande (jusqu'à une frontière de mot)": "Start of command (up to a word boundary)",
  "Préfixe": "Prefix",
  "Commande qui modifie le système": "Command that changes the system",
  "Écriture": "Write",
  "Aucune règle : toute commande est refusée ou soumise à approbation selon le mode.":
    "No rule: every command is refused or sent for approval, depending on the mode.",
  "Limites": "Limits",
  "Valeurs par défaut": "Default values",
  "Défauts": "Defaults",
  "Toujours 1 : jamais tout le parc": "Always 1: never the whole fleet",
  "Hôtes par appel": "Hosts per call",
  "Appels / minute": "Calls / minute",
  "Après masquage des secrets": "After secrets are masked",
  "Sortie max (octets)": "Max output (bytes)",
  "Bail max (min)": "Max lease (min)",
  "Validité d'une demande (s)": "Request validity (s)",
  "L'agent n'utilise que les identifiants de ce dossier du coffre": "The agent only uses credentials from this vault folder",
  "Identifiants de l'agent (dossier du coffre)": "Agent credentials (vault folder)",
  "Aucun (hôtes sans identifiant seulement)": "None (hosts without credentials only)",
  "Empreintes « SHA256:… » des clés dont les runbooks signés sont acceptés": "\"SHA256:…\" fingerprints of keys whose signed runbooks are accepted",
  "Signataires approuvés": "Approved signers",
  "Runbooks en lecture seule (sans approbation)": "Read-only runbooks (no approval)",
  "Aucun runbook signé importé.": "No signed runbook imported.",
  "Revenir à la politique enregistrée": "Go back to the saved policy",
  "Rétablir": "Revert",
  "Mot de passe maître + second facteur (fort s'il en existe un)": "Master password + second factor (a strong one if any)",
  "Signataire ajouté au brouillon : enregistrez la politique pour l'approuver.": "Signer added to the draft: save the policy to approve it.",

  // Jetons
  "Créer un jeton d'agent": "Create an agent token",
  "Créer": "Create",
  "Copiez ce jeton maintenant : il ne sera plus jamais affiché.": "Copy this token now: it will never be shown again.",
  "Copié": "Copied",
  "Placez-le dans un fichier lisible par vous seul (--token-file) ou dans la variable SHELLDECK_AGENT_TOKEN. Ne le collez jamais dans une conversation avec l'agent.":
    "Put it in a file only you can read (--token-file) or in the SHELLDECK_AGENT_TOKEN variable. Never paste it into a conversation with the agent.",
  "J'ai copié le jeton": "I have copied the token",
  "Nom du jeton (ex. hermes)": "Token name (e.g. hermes)",
  "Le jeton n'est accepté que depuis le premier exécutable qui l'utilise": "The token is only accepted from the first executable that uses it",
  "Lier à l'exécutable": "Bind to executable",
  "Créer…": "Create…",
  "Empreinte": "Fingerprint",
  "Créé le {d}": "Created {d}",
  "utilisé {d}": "used {d}",
  "lié au premier exécutable": "bound to the first executable",
  "non lié": "not bound",
  "révoqué": "revoked",
  "Révocation immédiate, sans authentification": "Immediate revocation, no authentication",
  "Aucun jeton.": "No token.",

  // MCP
  "À coller dans": "Paste into",
  "Relais shelldeck-mcp introuvable à cet emplacement : vérifiez l'installation.": "shelldeck-mcp relay not found at this location: check the installation.",
  "L'extrait ne contient aucun jeton : remplacez le chemin du fichier de jeton par le vôtre. Guide complet : packaging/AGENT.md.":
    "The snippet contains no token: replace the token file path with yours. Full guide: packaging/AGENT.md.",
  "Canal local": "Local channel",

  // Runbooks
  "Fichier de runbooks signé": "Signed runbook file",
  "Signataire": "Signer",
  "non approuvé": "not approved",
  "Approuver ce signataire…": "Approve this signer…",
  "Aucun fichier de runbooks signé.": "No signed runbook file.",
  "Un fichier non signé ou altéré est refusé": "An unsigned or altered file is refused",
  "Importer un fichier signé…": "Import a signed file…",
  "Exécuté sans approbation (nom et empreinte épinglés)": "Runs without approval (name and digest pinned)",
  "lecture seule": "read-only",
  "Chaque exécution demande une approbation": "Each run requires an approval",
  "approbation": "approval",

  // Activité
  "En direct ; l'historique complet est dans l'audit.": "Live; the full history is in the audit log.",
  "Voir dans l'audit": "View in audit log",
  "Aucune activité.": "No activity.",

  // Invite A2F
  "Coffre verrouillé : déverrouillez-le d'abord.": "Vault locked: unlock it first.",
  "Aucun second facteur enrôlé : la double authentification est obligatoire pour cette action.":
    "No second factor enrolled: two-factor authentication is mandatory for this action.",
  "Enrôler un facteur": "Enroll a factor",
  "Aucun facteur fort (clé FIDO2, Windows Hello) : protection par TOTP seul.": "No strong factor (FIDO2 key, Windows Hello): protected by TOTP only.",
  "Facteur fort exigé pour cette action": "Strong factor required for this action",
  "Code": "Code",
  "La clé de sécurité sera demandée à la validation.": "The security key will be requested on confirmation.",
  "Windows Hello sera demandé à la validation.": "Windows Hello will be requested on confirmation.",
  "Valider": "Confirm",

  // Revue de sécurité : périmètre, jetons, WinRM, commande à approuver
  "Périmètre modifié": "Scope changed",
  "Jeton révoqué": "Token revoked",
  "abandonné": "abandoned",
  "WinRM avec CredSSP (délégation des identifiants)": "WinRM with CredSSP (credential delegation)",
  "WinRM sans vérification du certificat": "WinRM without certificate check",
  "WinRM en authentification Basic sur HTTP": "WinRM with Basic authentication over HTTP",
  "Non éligible pour l'agent : {r}": "Not eligible for the agent: {r}",
  "WinRM non sûr": "unsafe WinRM",
  "⟨{n} espaces⟩": "⟨{n} spaces⟩",
  "⟨{n} lignes vides⟩": "⟨{n} blank lines⟩",
  "{l} ligne(s), {c} caractère(s)": "{l} line(s), {c} character(s)",
  "Contenu plus long que la zone visible — faites défiler pour tout lire avant d'approuver.":
    "Content is longer than the visible area — scroll to read all of it before approving.",
  "{n} longue(s) suite(s) d'espaces ou de lignes vides signalée(s) : du texte peut être éloigné du reste.":
    "{n} long run(s) of spaces or blank lines flagged: some text may be pushed away from the rest.",
};
