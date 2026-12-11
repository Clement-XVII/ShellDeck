// Onglets d'accueil, plein écran, choix du client RDP, presse-papiers RDP, accès aux fichiers.
export default {
  "Nouvel onglet d'accueil (Ctrl+T)": "New home tab (Ctrl+T)",
  "Plein écran (F11)": "Full screen (F11)",
  "F11 pour quitter le plein écran": "Press F11 to exit full screen",
  "Bureau à distance (FreeRDP / Remmina)": "Remote desktop (FreeRDP / Remmina)",
  "Bureau à distance (intégré)": "Remote desktop (built-in)",
  "Bureau à distance (mstsc)": "Remote desktop (mstsc)",
  "Fichiers SMB (partages Windows)": "SMB files (Windows shares)",
  "Fichiers FTPS": "FTPS files",
  "Fichiers NFS": "NFS files",
  "clic droit : autre client": "right-click: other client",
  "Fichiers via SFTP": "Files over SFTP",
  "Partages Windows (SMB) : C$, D$, partages réseau. Utile quand SFTP n'est pas disponible.":
    "Windows shares (SMB): C$, D$, network shares. Useful when SFTP is not available.",
  "SMB utilise l'utilisateur et le mot de passe de l'hôte (vide = votre compte Windows). FTPS et NFS : réglages ci-dessous.":
    "SMB uses the host's user and password (empty = your Windows account). FTPS and NFS: settings below.",
  "Accès aux fichiers": "File access",
  "21 par défaut (TLS explicite), 990 en TLS implicite": "21 by default (explicit TLS), 990 with implicit TLS",
  "Port FTPS": "FTPS port",
  "FTPS implicite : TLS dès la connexion (ancien mode, port 990)": "Implicit FTPS: TLS from the start of the connection (legacy mode, port 990)",
  "TLS implicite": "Implicit TLS",
  "Vide : liste des exports du serveur": "Empty: list the server's exports",
  "Export NFS": "NFS export",
  "Identité NFS (AUTH_SYS) : doit avoir les droits sur l'export": "NFS identity (AUTH_SYS): must have rights on the export",
  "Fichiers copiés sur le bureau distant": "Files copied to the remote desktop",
  "{n} élément(s) prêt(s) : collez (Ctrl+V) dans l'explorateur du bureau distant":
    "{n} item(s) ready: paste (Ctrl+V) in the remote desktop's file explorer",
  "Client ouvert par les boutons RDP. Le clic droit sur un hôte propose toujours les deux.":
    "Client opened by the RDP buttons. Right-clicking a host always offers both.",
  "Client RDP": "RDP client",
  "Intégré à ShellDeck": "Built into ShellDeck",
  "Client Windows (mstsc)": "Windows client (mstsc)",
  "Client du système (FreeRDP / Remmina)": "System client (FreeRDP / Remmina)",
  "Connexion {proto}…": "Connecting ({proto})…",
  "Utilisateur SMB": "SMB user",
  "Compte pour les partages SMB, avec le domaine si le poste n'est pas sur le domaine. Vide : utilisateur de la fiche. Le mot de passe est celui du coffre, sinon il est demandé.":
    "Account for SMB shares, with the domain when this computer is not on the domain. Empty: the host's user. The password comes from the vault, otherwise it is asked for.",

  "+ Ajouter un dossier…": "+ Add a folder…",
  "Ajoute tous les hôtes du dossier et de ses sous-dossiers": "Adds every host in the folder and its subfolders",
} satisfies Record<string, string>;
