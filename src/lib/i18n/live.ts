// Supervision en direct (reprise après coupure) et lancement dans la session (Linux).
export default {
  "Liaison perdue, nouvelle tentative {a}/{m} dans {s} s": "Link lost, retry {a}/{m} in {s} s",
  "Reconnexion…": "Reconnecting…",
  "Lancer un programme dans la session de l'utilisateur connecté": "Launch a program in the logged-on user's session",
  "Lancer un programme dans la session graphique de l'utilisateur connecté": "Launch a program in the logged-on user's graphical session",
  "Lancé.": "Launched.",
  "échec (code {c})": "failed (code {c})",
  "Chemin d'un exécutable sur le poste": "Path of an executable on the machine",
  "Ligne de commande exécutée par sh dans la session graphique": "Command line run by sh in the graphical session",
  "Fichier ou URL ouvert avec l'application associée (xdg-open)": "File or URL opened with the associated application (xdg-open)",
  "Session graphique active des postes Linux (systemd-run, sinon sudo -u + setsid)": "Active graphical session of Linux machines (systemd-run, otherwise sudo -u + setsid)",
  "{w} Windows · {l} Linux": "{w} Windows · {l} Linux",
  "Linux ignorés": "Linux skipped",
  "Ajoutés à la ligne de commande, interprétés par le shell de la session": "Appended to the command line, interpreted by the session's shell",
  "Session graphique locale (loginctl) ; les sessions SSH et l'écran de connexion sont ignorés": "Local graphical session (loginctl); SSH sessions and the login screen are ignored",
  "Session graphique active": "Active graphical session",
  "utilisateur": "user",
  "Copier le script shell généré": "Copy the generated shell script",
  "Session graphique de l'utilisateur : systemd-run --user, sinon sudo -u + setsid (root ou sudo sans mot de passe requis pour un autre utilisateur)":
    "User's graphical session: systemd-run --user, otherwise sudo -u + setsid (root or passwordless sudo required for another user)",
} satisfies Record<string, string>;
