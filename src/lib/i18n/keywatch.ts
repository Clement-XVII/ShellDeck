// A2F au déverrouillage du coffre et verrouillage au retrait de la clé de sécurité.
export default {
  // Invite du second facteur
  "Second facteur requis": "Second factor required",
  "Clé de sécurité absente : insérez-la puis recommencez, ou saisissez un code de secours (déverrouillage de secours, journalisé).":
    "Security key missing: insert it and try again, or enter a backup code (emergency unlock, logged).",
  "Mot de passe accepté. Confirmez avec un second facteur pour ouvrir le coffre.": "Password accepted. Confirm with a second factor to open the vault.",
  "Facteur": "Factor",
  "{n} s restantes": "{n} s left",
  "Facteur perdu ? Un code de secours fonctionne toujours.": "Lost your factor? A backup code always works.",
  "Délai dépassé : ressaisissez le mot de passe maître.": "Timed out: enter the master password again.",
  // Écran de verrouillage
  "Clé de sécurité retirée : coffre verrouillé, sessions fermées et tâches annulées. Rebranchez la clé puis saisissez le mot de passe maître.":
    "Security key removed: vault locked, sessions closed and tasks cancelled. Plug the key back in, then enter the master password.",
  // Carte des Paramètres
  "Protection du déverrouillage": "Unlock protection",
  "Contrôles supplémentaires à l'ouverture du coffre. Contrôle applicatif : le fichier du coffre reste protégé par le seul mot de passe maître.":
    "Extra checks when opening the vault. Application-level check: the vault file itself is protected by the master password only.",
  "Après le mot de passe maître : code TOTP, clé FIDO2, Windows Hello ou code de secours. La CLI demande alors un code TOTP ou de secours et refuse le mot de passe mémorisé.":
    "After the master password: TOTP code, FIDO2 key, Windows Hello or backup code. The CLI then asks for a TOTP or backup code and refuses the remembered password.",
  "Exiger un second facteur au déverrouillage du coffre": "Require a second factor to unlock the vault",
  "Retrait de la clé USB : coffre verrouillé, sessions fermées, tâches annulées, écran de verrouillage. Le retour de la clé ne déverrouille rien. Clés NFC / Bluetooth non surveillées.":
    "USB key removed: vault locked, sessions closed, tasks cancelled, lock screen. Plugging the key back in unlocks nothing. NFC / Bluetooth keys are not watched.",
  "Verrouiller quand la clé de sécurité est retirée": "Lock when the security key is removed",
  "Enrôlez d'abord une clé FIDO2 USB (ci-dessus) pour activer le verrouillage au retrait.": "First enroll a USB FIDO2 key (above) to enable lock on removal.",
  "branchée": "plugged in",
  "absente": "missing",
  "Surveillance suspendue jusqu'au prochain verrouillage (déverrouillage de secours sans la clé).": "Watching suspended until the next lock (emergency unlock without the key).",
  "Énumération des clés impossible : traitée comme un retrait.": "Cannot list keys: treated as a removal.",
  "Déverrouillez le coffre pour modifier ces réglages.": "Unlock the vault to change these settings.",
  "Activer l'A2F au déverrouillage": "Enable 2FA at unlock",
  "Désactiver l'A2F au déverrouillage": "Disable 2FA at unlock",
  "Activer le verrouillage au retrait de la clé": "Enable lock on key removal",
  "Désactiver le verrouillage au retrait de la clé": "Disable lock on key removal",
  "Gardez vos codes de secours hors du poste : ils restent le recours si le facteur est perdu.": "Keep your backup codes away from this computer: they are the fallback if the factor is lost.",
};
