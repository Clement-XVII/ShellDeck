# shelldeck-cli : ShellDeck sans interface

`shelldeck-cli` (fourni à côté de `ShellDeck.exe`) lance une action de masse ou une sauvegarde
de configuration **sans ouvrir l'application**, par exemple depuis le Planificateur de tâches.
Il utilise les données de l'application : inventaire, coffre, clés d'hôte, historique des
configurations, journal des actions et journal d'audit.

## Commandes

```
shelldeck-cli hosts --select "folder:SRV"
shelldeck-cli run --select "folder:Bat A,tag:compta" --script-file C:\Scripts\nettoyage.ps1
shelldeck-cli run --select "SRV-01" --interp raw --command "uptime"
shelldeck-cli config-backup --select "folder:Switchs"
shelldeck-cli collect --select all
shelldeck-cli audit-verify
```

- `--select` : éléments séparés par des virgules. `all`, `folder:Nom` (sous-dossiers compris),
  `tag:x`, ou nom / adresse exacts d'un hôte.
- `--interp` : `pwsh` (par défaut), `powershell` ou `raw` (shell par défaut du serveur).
- `--what-if` : simulation PowerShell.
- `--parallel N` (8 par défaut), `--timeout S` (300 s), `--max-auth-failures N` (3).
- `--json` : un événement JSON par ligne, pour un outil de supervision.
- `--data-dir` : autre dossier de données. Par défaut, c'est celui de l'application, et le
  dossier `data\` en mode portable.
- `--oem-codepage N` : page de code des sorties Windows qui ne sont pas en UTF-8 (437, 850,
  852, 866…). Par défaut, celle de ce poste.
- **Code de sortie** : 0 si tout a réussi, 1 si au moins un hôte a échoué, 2 en cas d'erreur
  d'utilisation.

Les clés d'hôte inconnues sont **refusées**. Connectez-vous une première fois depuis
l'application pour les valider. `--trust-unknown` existe, mais il est déconseillé.

## Déverrouillage du coffre

Le mot de passe maître n'est **jamais** accepté sur la ligne de commande ni dans une variable
d'environnement, car d'autres processus peuvent les lire. Il n'est jamais écrit en clair non
plus.

| Mode | Usage | Sécurité |
|---|---|---|
| `--vault-prompt` | Exécution manuelle : saisie masquée | Rien n'est stocké |
| `shelldeck-cli unlock-setup` (une fois) | Tâches planifiées | Mot de passe chiffré par **DPAPI** pour le compte Windows courant, sur ce poste uniquement (`cli-unlock.dpapi`) |
| Aucun | Hôtes authentifiés sans secret du coffre | Les hôtes qui ont besoin du coffre échouent proprement |

`shelldeck-cli unlock-remove` supprime le mot de passe mémorisé.

**Recommandé pour les tâches planifiées : un coffre dédié.**

1. Créez un compte de service Windows.
2. Créez un dossier de données propre à ce compte (`--data-dir D:\ShellDeck-Taches`). Il ne
   doit contenir que les hôtes et les identifiants nécessaires aux tâches, par exemple créés
   avec l'application en mode portable ou par export / import.
3. Sous ce compte, lancez `shelldeck-cli --data-dir D:\ShellDeck-Taches unlock-setup`.

Ainsi, si le compte de service est compromis, seuls ces identifiants sont exposés, pas votre
coffre personnel.

## Exemple : Planificateur de tâches

```
Programme : C:\ShellDeck\shelldeck-cli.exe
Arguments : --data-dir D:\ShellDeck-Taches config-backup --select "folder:Switchs"
Exécuter même si l'utilisateur n'est pas connecté : oui (compte de service)
```

Chaque exécution est inscrite dans le journal d'audit (`cli : action de masse`) et dans le
journal des actions, visible dans l'application.
