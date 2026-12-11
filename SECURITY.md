# ShellDeck — sécurité

Ce document résume les protections en place, les vérifications à faire avant chaque version et
les risques résiduels connus.

> ShellDeck est un logiciel **en version bêta**, déconseillé en production (voir le README).

## Signaler une faille

**N'ouvrez pas de ticket public** pour une faille de sécurité. Utilisez le signalement privé de
GitHub : onglet **Security** du dépôt > **Report a vulnerability**. Indiquez la version, le
système, les étapes pour reproduire et l'impact estimé ; retirez toute donnée réelle (adresses,
noms de machines, comptes, mots de passe).

Le projet étant maintenu sur le temps libre, aucun délai de réponse n'est garanti ; les failles
confirmées sont corrigées en priorité et mentionnées dans les notes de version.

## Protections en place

| Domaine | Mesure |
|---|---|
| Coffre | Argon2id (64 Mio, 3 passes, 4 voies) + XChaCha20-Poly1305, en-tête KDF en données associées, nonce neuf à chaque écriture, `zeroize`. Paramètres Argon2 bornés à la lecture (≤ 512 Mio, ≤ 10 passes, ≤ 16 voies). |
| Sauvegarde | Format v2 entièrement chiffré et authentifié (même schéma que le coffre), mot de passe obligatoire. Les sauvegardes v1 sont signalées « non protégées » et exigent une confirmation ; les changements sensibles (adresse, port, protocole, rebond, identifiants, options SSH) ne sont appliqués qu'après confirmation. |
| SSH | Clé d'hôte épinglée (TOFU explicite, changement bloquant, vérifiée à chaque rebond). Méthode `none` détectée : identification dans la console, actions de masse refusées sauf option d'hôte. Seules les méthodes annoncées par le serveur sont tentées, une fois. Algorithmes anciens uniquement sur option explicite de l'hôte, signalés sur la session et dans les résultats de masse. ECDH préféré au group-exchange (groupes < 2048 bits refusés). `ProxyCommand` et options inconnues refusées. |
| Actions de masse | Arrêt après N échecs d'authentification consécutifs (3 par défaut), keyboard-interactive désactivé en masse, concurrence plafonnée à 8 pour Windows Update avec redémarrage, sortie bornée (1 Mo par hôte vers l'interface). |
| Windows Update | Dossier `%ProgramData%\ShellDeck` vérifié (propriétaire SYSTEM/Administrateurs, aucun droit d'écriture pour d'autres comptes, pas de lien) ou créé avec une ACL restreinte ; abandon sinon. Empreinte SHA-256 du script vérifiée juste avant le lancement de la tâche SYSTEM. |
| SFTP | Noms reçus filtrés (séparateurs, `:`, noms réservés Windows, points/espaces finaux), destination jamais hors du dossier choisi, liens et jonctions non suivis, profondeur ≤ 64, 200 000 entrées maximum, téléchargement refusé dans les dossiers système. |
| Terminal | Collage « bracketed » (`term.paste`), confirmation pour un texte multi-lignes, long, ou en diffusion. Collage d'un secret du coffre refusé par défaut sur Telnet / TCP brut. Pas d'addon presse-papiers ni de liens. |
| Redirections | Écoute limitée à la boucle locale sauf option explicite ; SOCKS5 : négociation ≤ 10 s, 64 connexions maximum. |
| Interface | CSP de production stricte (`object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, pas de WebSocket), `devCsp` séparée. Aucun `{@html}` / `innerHTML` (vérifié par `npm run check`). Les fichiers ne sont lus / écrits qu'à travers un jeton délivré par une boîte de dialogue ouverte côté Rust (le webview n'a plus le droit d'ouvrir de boîte de dialogue). |
| Fichiers locaux | Dossier de données réservé à l'utilisateur (ACL Windows sans héritage : utilisateur + SYSTEM ; Unix 0700/0600). Écriture atomique avec fichier temporaire au nom unique. |
| Journal | Sortie tronquée à 8 Ko, masquage des motifs de secrets courants, rotation sur 5 fichiers. Ce n'est **pas** un journal d'audit infalsifiable. |
| Export CSV | Cellules neutralisées contre l'injection de formules (`=`, `+`, `-`, `@`, tabulation, retour chariot). |

## Avant chaque version

```text
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm run check            # inclut la vérification « pas de rendu HTML brut »
npm run audit:all        # npm audit (dépendances de production) + cargo audit
```

`cargo audit` s'installe avec `cargo install cargo-audit --locked`. À intégrer en CI (avec
`cargo deny check` en option). `Cargo.lock` et `package-lock.json`
sont versionnés avec les sources : les compilations sont reproductibles.

Publier avec chaque version le fichier `SHA256SUMS.txt` (empreintes des exécutables et
installeurs, généré par l'empaquetage). La **signature Authenticode** des installeurs NSIS/MSI
nécessite un certificat de signature de code : tant qu'il n'y en a pas, Windows SmartScreen
affiche un avertissement et seules les empreintes SHA-256 permettent de vérifier les fichiers.

## Risques résiduels connus

- **RUSTSEC-2023-0071** (crate `rsa`, attaque temporelle « Marvin ») : tiré par la
  fonctionnalité `rsa` de russh, nécessaire aux équipements qui n'acceptent que `ssh-rsa`. Le
  risque concerne surtout la signature avec une clé RSA **utilisateur** observée finement sur le
  réseau ; préférer des clés utilisateur ed25519. Aucune version corrigée de `rsa` n'existe à ce
  jour : la fonctionnalité est conservée tant que des équipements l'exigent.
- **`ssh-key` 0.7.0-rc.12** : version candidate imposée par russh 0.65. Passer à la version
  stable dès qu'une version de russh compatible est publiée.
- **Algorithmes anciens** (SHA-1, CBC, 3DES, DH 1024 bits) : disponibles uniquement par hôte, sur
  option explicite ; ils affaiblissent la confidentialité de la session concernée.
- **Méthode « none »** : un équipement qui l'accepte n'authentifie personne au niveau SSH ; la
  sécurité repose sur l'identification dans sa console.
- **Journal et inventaire** : stockés en clair (sans secrets) dans le dossier de données ; une
  personne ayant accès au compte Windows peut les lire ou les modifier.
- **Surveillance et masquage** : le masquage des secrets dans le journal est « au mieux » ; un
  secret dans un format inhabituel peut passer.
- **CLI planifiée (DPAPI)** : `shelldeck-cli unlock-setup` mémorise le mot de passe maître
  chiffré par DPAPI. Toute tâche ou tout programme exécuté sous **le même compte Windows** peut
  donc ouvrir le coffre. Utiliser un compte de service et un dossier de données dédié, qui ne
  contient que les identifiants des tâches (voir `packaging/CLI.md`). Le mot de passe n'est
  jamais accepté en argument ni dans une variable d'environnement.
- **Enregistrement des sessions** (désactivé par défaut) : la sortie du terminal est écrite sur
  le disque, y compris un secret qu'une commande afficherait. La frappe n'est jamais enregistrée.
- **Journal d'audit** : la chaîne d'empreintes détecte une modification, une suppression ou une
  insertion. Elle n'empêche pas de remplacer tout le fichier par une chaîne recalculée. Pour une
  preuve opposable, exporter régulièrement le journal **signé** et conserver l'empreinte finale
  hors du poste.
- **xterm `allowProposedApi`** : activé uniquement quand une règle de coloration (F18) est
  active. Les décorations l'exigent. Le terminal n'expose aucune API supplémentaire au contenu
  distant.
