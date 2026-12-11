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
    ],
  },
};
