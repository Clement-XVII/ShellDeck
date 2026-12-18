// Compléments de l'aide pour la version 0.5 : ajoutés à la fin des fiches existantes.
import type { HelpKey, HelpSection } from "./types";

export type HelpExtra = Partial<Record<HelpKey, { title?: string; intro?: string; sections: HelpSection[] }>>;

export const extraFr: HelpExtra = {
  hosts: {
    sections: [
      {
        title: "Onglets et plein écran",
        items: [
          "Ctrl+T ou le « + » à droite des onglets ouvre un nouvel onglet d'accueil : chaque onglet garde sa propre page (Hôtes, Coffre, Actions de masse…).",
          "F11 met toute l'application en plein écran ; F11 à nouveau pour en sortir.",
          "Fichiers d'un poste : SFTP (SSH), SMB (partages Windows C$, D$…), et au clic droit FTPS ou NFS. SMB est utile quand SFTP n'est pas disponible.",
          "Bureau à distance : le bouton RDP ouvre le client choisi dans Paramètres ; le clic droit propose toujours l'intégré et celui du système.",
        ],
      },
    ],
  },
  hostEditor: {
    sections: [
      {
        title: "Accès aux fichiers",
        items: [
          "SMB utilise l'utilisateur (DOMAINE\\utilisateur) et le mot de passe de la fiche ; sans utilisateur, votre compte Windows est utilisé.",
          "FTPS : port 21 en TLS explicite, 990 en TLS implicite. Le certificat du serveur est approuvé à la première connexion puis vérifié (écran Clés d'hôte).",
          "NFS : export à ouvrir (vide = liste des exports) et identité UID/GID qui doit avoir les droits sur l'export. Aucun composant Windows à installer.",
          "SMB, FTPS et NFS se connectent directement à l'hôte : ils ne passent pas par un hôte de rebond.",
        ],
      },
    ],
  },
  mass: {
    sections: [
      {
        title: "Playbook : si succès, si échec",
        items: [
          "Chaque étape a deux choix : ✓ (si elle réussit) et ✗ (si elle échoue) : passer à la suivante, arrêter, ou aller à une autre étape.",
          "Exemple : étape 1 « installer » ; ✗ → aller à l'étape 3 « réparer puis réessayer » ; ✓ → arrêter.",
          "Un échec rattrapé par un saut vers une étape qui réussit compte comme un succès ; le parcours (1 ✓ → 3 ✗ → 4 ✓) est indiqué dans la sortie de chaque hôte.",
          "Protection contre les boucles : au plus 50 étapes exécutées par hôte. En simulation, les sauts sont décrits sans être suivis.",
        ],
      },
      {
        title: "Lancement dans la session utilisateur (Linux)",
        items: [
          "Pour les postes Linux, l'application est lancée dans la session graphique ouverte (X11 ou Wayland) de l'utilisateur.",
          "Il faut être root, l'utilisateur de la session, ou avoir sudo sans mot de passe ; sinon un message l'indique.",
        ],
      },
    ],
  },
  live: {
    sections: [
      {
        title: "VPN et liaisons lentes",
        items: [
          "Si la liaison est coupée, la supervision se reconnecte seule (jusqu'à 12 tentatives, environ 5 minutes) ; la dernière mesure reste affichée.",
          "WinRM à travers un VPN : utilisez le nom complet du poste (FQDN), résolu par le DNS du VPN ; une adresse IP impose HTTPS ou TrustedHosts.",
          "Lancer une application fonctionne aussi sur Linux : elle s'ouvre dans la session graphique de l'utilisateur connecté.",
        ],
      },
    ],
  },
  rdp: {
    sections: [
      {
        title: "Presse-papiers et fichiers",
        items: [
          "Copier-coller de texte dans les deux sens : ce que vous copiez sur ce poste est disponible sur le bureau distant dès que vous cliquez dessus, et inversement.",
          "Glissez des fichiers ou des dossiers depuis l'explorateur sur l'image du bureau, puis collez (Ctrl+V) dans l'explorateur du bureau distant. La progression s'affiche dans la barre.",
          "Si rien ne se colle, la redirection du presse-papiers est peut-être désactivée sur le serveur (stratégie de groupe).",
          "Paramètres > Bureau à distance : choix du client ouvert par les boutons RDP (intégré, ou mstsc / FreeRDP / Remmina).",
        ],
      },
    ],
  },
  sftp: {
    title: "Fichiers (SFTP, SMB, FTPS, NFS)",
    sections: [
      {
        title: "SMB, FTPS et NFS",
        items: [
          "SMB : la racine liste les partages (dont C$ et D$, qui demandent un compte administrateur du poste). Sous Linux, SMB passe par GVfs (gio).",
          "Erreur « déjà connecté avec d'autres identifiants » (SMB) : une connexion existe déjà vers ce poste sous un autre compte ; fermez-la (net use \\\\poste\\IPC$ /delete) ou utilisez l'adresse IP au lieu du nom.",
          "FTPS : connexion en mode passif ; le certificat est vérifié comme une clé d'hôte.",
          "NFS : NFSv3 sur TCP ; si l'accès est refusé, vérifiez l'UID/GID de la fiche et l'option « insecure » de l'export.",
        ],
      },
    ],
  },
  settings: {
    sections: [
      {
        title: "Bureau à distance",
        items: [
          "Client RDP : « Intégré à ShellDeck » ou le client du système (mstsc sous Windows, FreeRDP ou Remmina sous Linux).",
          "Le clic droit sur un hôte ou sur un bouton RDP propose toujours les deux clients.",
        ],
      },
      {
        title: "Double authentification",
        items: [
          "Facteurs : application TOTP (code à 6 chiffres), clé de sécurité FIDO2 (toucher de la clé), Windows Hello (empreinte, visage ou PIN selon le poste), codes de secours à usage unique.",
          "FIDO2 et Windows Hello sont des facteurs « forts » (preuve signée par un matériel) : ils sont exigés pour les actions les plus sensibles quand il en existe un. Enrôlez au moins deux facteurs et générez des codes de secours.",
          "Ajouter ou retirer un facteur demande le mot de passe maître et, s'il en existe déjà un, la confirmation par un autre facteur. Les facteurs sont stockés chiffrés par le coffre (coffre déverrouillé requis).",
          "TOTP : scannez le QR code (ou saisissez le secret) dans l'application, puis le premier code. Un code ne sert qu'une fois ; 5 codes faux bloquent les codes 5 minutes.",
          "Windows Hello ne permet pas d'imposer la biométrie : le PIN Hello reste toujours accepté. Sous Linux : FIDO2 (accès /dev/hidraw requis) et TOTP.",
          "Codes de secours : affichés une seule fois, chacun utilisable une fois. En générer de nouveaux invalide les anciens.",
        ],
      },
      {
        title: "Protection du déverrouillage",
        items: [
          "« Exiger un second facteur au déverrouillage » : après le mot de passe maître, le coffre reste fermé (rien ne démarre) jusqu'à la vérification d'un facteur (TOTP, FIDO2, Windows Hello ou code de secours), dans les 2 minutes. 5 codes faux bloquent les codes 5 minutes.",
          "L'activer ou le désactiver demande le mot de passe maître et un facteur. Un facteur réel et des codes de secours sont exigés avant l'activation : les codes de secours sont le recours si la clé ou le téléphone est perdu.",
          "CLI : avec ce réglage, shelldeck-cli --vault-prompt demande le mot de passe puis un code TOTP ou de secours (pas de FIDO2 ni de Hello à l'invite) ; le mot de passe mémorisé (unlock-setup) est refusé et supprimé à l'activation.",
          "« Verrouiller quand la clé de sécurité est retirée » : activable une fois une clé FIDO2 USB enrôlée et branchée (mot de passe maître + facteur ; mot de passe maître seul pour désactiver). Au retrait (confirmé pendant environ 1,5 s), le coffre est verrouillé, les sessions fermées, les tâches annulées et l'écran de verrouillage s'affiche. Le retour de la clé ne déverrouille rien.",
          "Si la clé est absente au déverrouillage, seul un code de secours ouvre le coffre (déverrouillage de secours, journalisé) ; la surveillance est alors suspendue jusqu'au prochain verrouillage, ce qui permet de désactiver le réglage si la clé est perdue.",
          "Limites : les clés sont reconnues par VID:PID et numéro de série quand la clé l'expose (sinon deux clés du même modèle sont indiscernables) ; clés NFC et Bluetooth non surveillées (un « bail de présence », toucher la clé toutes les N minutes, n'est pas proposé). Ces contrôles sont applicatifs : le fichier du coffre reste chiffré par le seul mot de passe maître.",
        ],
      },
    ],
  },
  agent: {
    title: "Agent IA",
    intro: "Pont local entre un agent IA (Hermes, Claude Code, Codex…) et vos hôtes, via le relais MCP shelldeck-mcp. L'agent ne voit jamais le coffre ni la production ; chaque action passe par la politique, l'audit et, si besoin, votre approbation.",
    sections: [
      {
        title: "Mise en route",
        items: [
          "Enrôlez d'abord un second facteur (Paramètres › Double authentification) : il est exigé pour activer le pont, créer un jeton, modifier la politique et approuver une commande.",
          "Politique : cochez les hôtes (ou des étiquettes, des dossiers), choisissez le mode, la liste blanche et les limites, puis « Enregistrer… » (mot de passe maître + facteur, fort s'il en existe un).",
          "Jetons : créez un jeton par agent ; il n'est affiché qu'une fois. Placez-le dans un fichier lisible par vous seul (--token-file) ou dans SHELLDECK_AGENT_TOKEN.",
          "Configuration MCP : copiez l'extrait du client (Hermes, Claude Code, Codex) dans son fichier de configuration. Guide complet : packaging/AGENT.md.",
          "« Activer » ouvre le pont pour la durée du bail choisie ; il se coupe seul à l'échéance, au verrouillage du coffre et au retrait de la clé de sécurité.",
        ],
      },
      {
        title: "Garde-fous",
        items: [
          "« Couper » arrête tout immédiatement, sans confirmation ni authentification, et annule les demandes en attente.",
          "Production : les hôtes marqués production, épinglés à l'enregistrement ou joints par un rebond de production sont invisibles pour l'agent et non sélectionnables (« interdit »).",
          "Élargir la politique (plus d'hôtes, mode plus permissif…) ne prend effet qu'après un délai de latence ; « Annuler la modification en attente » la retire. Restreindre est immédiat.",
          "Hôtes-pièges : tout accès de l'agent à l'un d'eux coupe le pont et lève une alerte.",
          "Un seul hôte par appel, débit et taille de sortie plafonnés ; les secrets connus sont masqués dans les sorties.",
          "Révoquer un jeton est immédiat et sans authentification. Un jeton lié n'est accepté que depuis l'exécutable qui l'a utilisé en premier.",
        ],
      },
      {
        title: "Approbations",
        items: [
          "Une commande hors liste blanche (selon le mode) attend votre approbation ; la demande expire après le délai fixé dans les limites.",
          "La commande est affichée en entier : tabulations, retours chariot, caractères invisibles et de sens d'écriture sont rendus visibles (⟨TAB⟩, ⟨U+202E RLO⟩…) en rouge. Lisez-la avant d'approuver.",
          "L'approbation est liée à l'empreinte de la demande (hôte, commande, interpréteur, délai) : elle ne peut pas être rejouée pour une autre commande.",
          "« renforcé » : commande sensible (comptes, clés, tâches planifiées…) ; un facteur fort (clé FIDO2, Windows Hello) est exigé s'il en existe un.",
        ],
      },
      {
        title: "Alertes, activité, runbooks",
        items: [
          "Alertes : tentative sur la production, hors périmètre, hôte-piège, échecs répétés, exécutable non reconnu, politique ou inventaire altéré. Après une modification d'inventory.json hors de ShellDeck, vérifiez l'inventaire puis « Faire confiance à l'inventaire actuel ».",
          "Activité : chaque appel en direct ; « Voir dans l'audit » ouvre le journal filtré sur l'agent.",
          "Runbooks : importez un fichier signé ; seuls ceux d'un signataire approuvé dans la politique sont proposés à l'agent. Ceux marqués « lecture seule » s'exécutent sans approbation.",
          "Les sorties renvoyées à l'agent sont des données non fiables : il lui est demandé de ne jamais suivre d'instructions qu'elles contiendraient.",
        ],
      },
    ],
  },
};

export const extraEn: HelpExtra = {
  hosts: {
    sections: [
      {
        title: "Tabs and full screen",
        items: [
          "Ctrl+T or the \"+\" to the right of the tabs opens a new home tab: each tab keeps its own page (Hosts, Vault, Bulk actions…).",
          "F11 puts the whole application in full screen; press F11 again to leave it.",
          "A machine's files: SFTP (SSH), SMB (Windows shares C$, D$…), and FTPS or NFS from the right-click menu. SMB helps when SFTP is not available.",
          "Remote desktop: the RDP button opens the client chosen in Settings; right-click always offers both the built-in and the system client.",
        ],
      },
    ],
  },
  hostEditor: {
    sections: [
      {
        title: "File access",
        items: [
          "SMB uses the host's user (DOMAIN\\user) and password; with no user, your Windows account is used.",
          "FTPS: port 21 with explicit TLS, 990 with implicit TLS. The server certificate is trusted on first connection, then verified (Host keys screen).",
          "NFS: export to open (empty = list of exports) and a UID/GID identity that has rights on the export. No Windows component to install.",
          "SMB, FTPS and NFS connect directly to the host: they do not go through a jump host.",
        ],
      },
    ],
  },
  mass: {
    sections: [
      {
        title: "Playbook: on success, on failure",
        items: [
          "Each step has two choices: ✓ (when it succeeds) and ✗ (when it fails): go to the next step, stop, or jump to another step.",
          "Example: step 1 \"install\"; ✗ → go to step 3 \"repair and retry\"; ✓ → stop.",
          "A failure handled by a jump to a step that succeeds counts as a success; the path taken (1 ✓ → 3 ✗ → 4 ✓) is shown in each host's output.",
          "Loop protection: at most 50 steps run per host. In simulation, jumps are described but not followed.",
        ],
      },
      {
        title: "Launch in the user's session (Linux)",
        items: [
          "On Linux machines, the application starts in the user's open graphical session (X11 or Wayland).",
          "You need to be root, the session's user, or have passwordless sudo; otherwise a message says so.",
        ],
      },
    ],
  },
  live: {
    sections: [
      {
        title: "VPNs and slow links",
        items: [
          "If the link drops, monitoring reconnects by itself (up to 12 attempts, about 5 minutes); the last sample stays on screen.",
          "WinRM over a VPN: use the machine's full name (FQDN), resolved by the VPN's DNS; an IP address requires HTTPS or TrustedHosts.",
          "Launching an application also works on Linux: it opens in the logged-in user's graphical session.",
        ],
      },
    ],
  },
  rdp: {
    sections: [
      {
        title: "Clipboard and files",
        items: [
          "Text copy and paste both ways: what you copy on this computer is available on the remote desktop as soon as you click on it, and vice versa.",
          "Drag files or folders from the file explorer onto the desktop image, then paste (Ctrl+V) in the remote desktop's file explorer. Progress is shown in the toolbar.",
          "If nothing pastes, clipboard redirection may be disabled on the server (group policy).",
          "Settings > Remote desktop: choose the client opened by the RDP buttons (built-in, or mstsc / FreeRDP / Remmina).",
        ],
      },
    ],
  },
  sftp: {
    title: "Files (SFTP, SMB, FTPS, NFS)",
    sections: [
      {
        title: "SMB, FTPS and NFS",
        items: [
          "SMB: the root lists the shares (including C$ and D$, which need an administrator account on the machine). On Linux, SMB goes through GVfs (gio).",
          "\"Already connected with other credentials\" (SMB): a connection to this machine already exists under another account; close it (net use \\\\machine\\IPC$ /delete) or use the IP address instead of the name.",
          "FTPS: passive mode connection; the certificate is verified like a host key.",
          "NFS: NFSv3 over TCP; if access is denied, check the host's UID/GID and the export's \"insecure\" option.",
        ],
      },
    ],
  },
  settings: {
    sections: [
      {
        title: "Remote desktop",
        items: [
          "RDP client: \"Built into ShellDeck\" or the system client (mstsc on Windows, FreeRDP or Remmina on Linux).",
          "Right-clicking a host or an RDP button always offers both clients.",
        ],
      },
      {
        title: "Two-factor authentication",
        items: [
          "Factors: TOTP app (6-digit code), FIDO2 security key (touch the key), Windows Hello (fingerprint, face or PIN depending on the device), single-use backup codes.",
          "FIDO2 and Windows Hello are \"strong\" factors (proof signed by hardware): they are required for the most sensitive actions when one exists. Enrol at least two factors and generate backup codes.",
          "Adding or removing a factor asks for the master password and, if one already exists, confirmation by another factor. Factors are stored encrypted by the vault (vault must be unlocked).",
          "TOTP: scan the QR code (or type the secret) in the app, then the first code. A code works only once; 5 wrong codes block codes for 5 minutes.",
          "Windows Hello cannot enforce biometrics: the Hello PIN is always accepted. On Linux: FIDO2 (/dev/hidraw access required) and TOTP.",
          "Backup codes: shown only once, each usable once. Generating new ones invalidates the old ones.",
        ],
      },
      {
        title: "Unlock protection",
        items: [
          "\"Require a second factor to unlock the vault\": after the master password, the vault stays closed (nothing starts) until a factor is verified (TOTP, FIDO2, Windows Hello or backup code), within 2 minutes. 5 wrong codes block codes for 5 minutes.",
          "Turning it on or off asks for the master password and a factor. A real factor and backup codes are required before enabling it: backup codes are the fallback if the key or phone is lost.",
          "CLI: with this setting, shelldeck-cli --vault-prompt asks for the password then a TOTP or backup code (no FIDO2 or Hello at the prompt); the remembered password (unlock-setup) is refused and deleted when the setting is enabled.",
          "\"Lock when the security key is removed\": available once a USB FIDO2 key is enrolled and plugged in (master password + factor; master password only to disable). On removal (confirmed for about 1.5 s), the vault is locked, sessions closed, tasks cancelled and the lock screen shown. Plugging the key back in unlocks nothing.",
          "If the key is missing at unlock, only a backup code opens the vault (emergency unlock, logged); watching is then suspended until the next lock, so the setting can be disabled if the key is lost.",
          "Limits: keys are recognised by VID:PID and serial number when the key exposes one (otherwise two keys of the same model look identical); NFC and Bluetooth keys are not watched (a \"presence lease\", touching the key every N minutes, is not offered). These checks are application-level: the vault file is encrypted by the master password only.",
        ],
      },
    ],
  },
  agent: {
    title: "AI agent",
    intro: "Local bridge between an AI agent (Hermes, Claude Code, Codex…) and your hosts, through the shelldeck-mcp MCP relay. The agent never sees the vault or production; every action goes through the policy, the audit log and, when needed, your approval.",
    sections: [
      {
        title: "Getting started",
        items: [
          "First enroll a second factor (Settings › Two-factor authentication): it is required to enable the bridge, create a token, change the policy and approve a command.",
          "Policy: tick hosts (or tags, folders), choose the mode, allowlist and limits, then \"Save…\" (master password + factor, a strong one if any is enrolled).",
          "Tokens: create one token per agent; it is shown only once. Put it in a file only you can read (--token-file) or in SHELLDECK_AGENT_TOKEN.",
          "MCP setup: copy the client's snippet (Hermes, Claude Code, Codex) into its configuration file. Full guide: packaging/AGENT.md.",
          "\"Enable\" opens the bridge for the chosen lease; it shuts itself off when the lease ends, when the vault locks and when the security key is removed.",
        ],
      },
      {
        title: "Safeguards",
        items: [
          "\"Cut\" stops everything immediately, with no confirmation or authentication, and cancels pending requests.",
          "Production: hosts marked production, pinned at save time or reached through a production jump host are invisible to the agent and cannot be selected (\"forbidden\").",
          "Widening the policy (more hosts, a more permissive mode…) only takes effect after a delay; \"Cancel the pending change\" withdraws it. Narrowing is immediate.",
          "Decoy hosts: any agent access to one of them cuts the bridge and raises an alert.",
          "One host per call, capped rate and output size; known secrets are masked in outputs.",
          "Revoking a token is immediate and needs no authentication. A bound token is only accepted from the executable that first used it.",
        ],
      },
      {
        title: "Approvals",
        items: [
          "A command outside the allowlist (depending on the mode) waits for your approval; the request expires after the delay set in the limits.",
          "The command is shown in full: tabs, carriage returns, invisible and text-direction characters are made visible (⟨TAB⟩, ⟨U+202E RLO⟩…) in red. Read it before approving.",
          "The approval is bound to the request's digest (host, command, interpreter, timeout): it cannot be replayed for another command.",
          "\"reinforced\": sensitive command (accounts, keys, scheduled tasks…); a strong factor (FIDO2 key, Windows Hello) is required if one is enrolled.",
        ],
      },
      {
        title: "Alerts, activity, runbooks",
        items: [
          "Alerts: production attempt, out of scope, decoy host, repeated failures, unknown executable, altered policy or inventory. After inventory.json is changed outside ShellDeck, check the inventory then \"Trust the current inventory\".",
          "Activity: every call, live; \"View in audit log\" opens the log filtered on the agent.",
          "Runbooks: import a signed file; only those from a signer approved in the policy are offered to the agent. Those marked \"read-only\" run without approval.",
          "Outputs returned to the agent are untrusted data: it is told never to follow instructions they may contain.",
        ],
      },
    ],
  },
};
