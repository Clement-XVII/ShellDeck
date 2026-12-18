// Verrouillage piloté par le backend (C1, C2) et confirmation de production côté Rust (C3).
export default {
  "Action sur des hôtes de production": "Action on production hosts",
  "{n} hôte(s) de production (ou joint(s) par un rebond de production) sont concernés : {names}.":
    "{n} production host(s) (or reached through a production jump host) are affected: {names}.",
  "Annulé : confirmation de production refusée": "Cancelled: production confirmation declined",
  "Annulé : coffre verrouillé": "Cancelled: vault locked",
  "Toujours fait si la clé de sécurité est retirée. Les actions de masse en cours sont annulées à chaque verrouillage.":
    "Always done when the security key is removed. Running bulk actions are cancelled on every lock.",
  "Au verrouillage, fermer les sessions SSH/Telnet et les explorateurs de fichiers ouverts":
    "On lock, close open SSH/Telnet sessions and file browsers",
};
