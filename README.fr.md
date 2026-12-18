# ShellDeck

**Console d'administration multi-protocoles pour parcs Windows / Linux et équipements réseau.**
SSH, RDP, SFTP / SMB / FTPS / NFS, WinRM, Telnet, série, actions de masse, supervision et coffre
de mots de passe chiffré, dans une seule application de bureau, pour Windows et Linux.

Backend **Rust**, interface **Tauri 2 + Svelte 5 + xterm.js**, client RDP basé sur **IronRDP**.

> [!WARNING]
> **Logiciel en version bêta : utilisation en production déconseillée.**
>
> ShellDeck est en cours de développement actif. Des fonctions peuvent changer, être incomplètes
> ou contenir des erreurs, et le format des données peut évoluer d'une version à l'autre.
> L'application agit sur des machines réelles (commandes à distance, redémarrages, mises à jour,
> déploiement de clés, transferts de fichiers) : une erreur peut avoir des conséquences
> importantes.
>
> - Testez-la d'abord sur un environnement de test ou de laboratoire.
> - Gardez une sauvegarde de vos données (Paramètres > Sauvegarde et restauration).
> - Relisez toujours un script avant de l'exécuter sur plusieurs machines ; utilisez la
>   simulation (`-WhatIf`) et le déploiement par vagues.
>
> Le logiciel est fourni « tel quel », **sans aucune garantie**, dans les limites prévues par la
> licence GPL (articles 15 et 16). Vous l'utilisez sous votre seule responsabilité.

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Premiers pas](#premiers-pas)
- [Compiler depuis les sources](#compiler-depuis-les-sources)
- [Structure du projet](#structure-du-projet)
- [Architecture](#architecture)
- [Données et sécurité](#données-et-sécurité)
- [Tests et qualité](#tests-et-qualité)
- [Ligne de commande (CLI)](#ligne-de-commande-cli)
- [Contribuer](#contribuer)
- [Licence](#licence)

---

## Fonctionnalités

### Connexions

| Protocole | Détails |
|---|---|
| **SSH** | Clé ou mot de passe, hôtes de rebond en chaîne, clés d'hôte épinglées (alerte bloquante si changement), keep-alive, redirections locales `-L` et SOCKS5 `-D`, algorithmes anciens uniquement sur option explicite. |
| **Bureau à distance (RDP)** | Client intégré (IronRDP) dans un onglet : NLA, certificat approuvé à la première connexion puis vérifié, résolution qui suit l'onglet, Ctrl+Alt+Suppr, plein écran, **copier-coller dans les deux sens** et **fichiers glissés-déposés**. Fonctionne via un hôte de rebond. Le client du système (mstsc, FreeRDP, Remmina) reste disponible au choix. |
| **WinRM** | Exécution PowerShell, supervision et actions sans SSH sur les postes Windows. |
| **Telnet, TCP brut, série** | Négociation Telnet (NAWS, TTYPE, ECHO), ports COM / `/dev/ttyUSB*` détectés, fin de ligne CR / LF / CRLF, écho local. |
| **Shell local** | PowerShell, cmd, WSL, Git Bash, bash… dans un onglet (ConPTY sous Windows). |

### Terminal

- Onglets, panneaux divisés, onglets détachables dans une fenêtre séparée.
- **Mosaïque** de terminaux avec **frappe synchronisée** (diffusion à plusieurs machines).
- Recherche, thèmes, collage sécurisé (confirmation pour un texte multi-lignes), collage d'un mot
  de passe du coffre.
- Enregistrement optionnel des sessions (asciicast v2, sortie uniquement, jamais la frappe).

### Fichiers

- Explorateur double volet (poste local / machine distante), transferts récursifs avec
  progression, glisser-déposer.
- **SFTP** (via SSH), **SMB** (partages Windows `C$`, `D$`…, compte `DOMAINE\utilisateur`),
  **FTPS** (TLS explicite ou implicite, certificat épinglé) et **NFS v3** (sans composant Windows).

### Administration de masse

- Sélection par hôtes, dossiers (avec sous-dossiers) ou tags.
- **Commandes** en parallèle : PowerShell 7, Windows PowerShell 5.1, cmd, shell brut ; variables
  demandées au lancement ; simulation `-WhatIf` ; déploiement par vagues (canari puis le reste) ;
  arrêt après N échecs d'authentification.
- **Playbooks** : plusieurs étapes sur la même connexion, avec pour chaque étape la suite en cas de
  **succès** et en cas d'**échec** (étape suivante, arrêt, ou saut vers une autre étape).
- **Modèles** de scripts personnels, partageables par fichier **signé** (signature SSH).
- **Windows Update**, **Wake-on-LAN**, **transfert multi-cibles**, **déploiement / audit /
  révocation de clés SSH**, **sauvegarde et comparaison de configurations** d'équipements réseau,
  **lancement d'une application dans la session de l'utilisateur** (Windows et Linux).
- Historique des exécutions, résultats par hôte, export.

### Supervision et réseau

- **Supervision en direct** d'un poste : processus, services, ressources, actions (arrêter un
  processus, démarrer / arrêter un service), reconnexion automatique après une coupure (VPN).
- **Statut** : contrôles périodiques (ICMP, TCP, HTTP/HTTPS, expiration de certificat TLS, DNS,
  bannière SSH), anti-battement, fenêtres de maintenance, disponibilité 24 h / 7 j / 30 j,
  notifications.
- **Réseau** : balayage ICMP / ARP / TCP en temps réel, DNS inverse, NetBIOS, adresse MAC et
  constructeur (OUI), détection du type d'appareil, scan de ports et bannières, détection des
  appareils inconnus et des changements d'adresse MAC.
- **Parc** : inventaire enrichi par collecte (système, matériel) des postes Windows et
  Linux.

### Inventaire et intégrations

- Arborescence de dossiers, tags, favoris, recherche, palette de commandes (Ctrl+K).
- Import CSV (UTF-8 / Windows-1252), `~/.ssh/config`, `known_hosts`, et fichiers de sessions
  d'autres clients (registre PuTTY, `MobaXterm.ini`, `confCons.xml` de mRemoteNG). Les mots de
  passe de ces sources ne sont jamais importés.
- **Active Directory** : import des ordinateurs (ADSI, sans RSAT) et lecture du mot de passe
  **LAPS** (Windows LAPS et ancien LAPS).

### Sécurité

- **Coffre** chiffré (Argon2id + XChaCha20-Poly1305), verrouillage automatique du coffre et de
  l'interface, mot de passe maître redemandé avant d'afficher un secret.
- **Journal d'audit chaîné** (infalsifiable par simple modification), exportable et signable.
- **Double authentification** : application TOTP, codes de secours, clé FIDO2, Windows Hello.
  En option : exigée au déverrouillage du coffre ; verrouillage immédiat au retrait de la clé.
- **Production protégée côté moteur** : aucune action de masse sur un hôte de production sans
  confirmation renforcée.
- Masquage des mots de passe du coffre dans toutes les sorties.

### Agent IA (MCP)

- Onglet **Agent** : connecte un agent IA (Hermes, Claude Code, Codex…) aux hôtes de
  l'inventaire par le programme `shelldeck-mcp`, **sans lui donner les identifiants**.
- Production toujours inaccessible, périmètre en liste blanche, lecture seule par défaut,
  approbation de chaque commande avec double authentification, bouton de coupure, audit complet.
- Configuration des clients : [packaging/AGENT.md](packaging/AGENT.md). Limites :
  [SECURITY.md](SECURITY.md#ai-agent-bridge-mcp).
- Sauvegarde / restauration entièrement chiffrées.
- Voir [SECURITY.md](SECURITY.md) pour le détail des protections.

### Confort

- Interface en **français et en anglais**.
- **Aide intégrée** (F1) : une fiche par écran, avec recherche.
- Plusieurs **onglets d'accueil** indépendants (Ctrl+T), **plein écran** (F11).
- **Mises à jour automatiques signées** (serveur HTTPS de votre choix, aucun service tiers).

---

## Installation

Les paquets sont publiés dans les [Releases](../../releases) du dépôt.

### Windows 10 / 11 (x64 ou ARM64)

1. Téléchargez `ShellDeck-<version>-win-<arch>.zip` et décompressez-le.
2. Au choix :
   - **Installeur** : lancez `ShellDeck_<version>_<arch>-setup.exe` (installation pour
     l'utilisateur, sans droits administrateur). Les mises à jour automatiques fonctionnent avec
     cette version.
   - **Portable** : lancez `ShellDeck-portable\ShellDeck.exe`. Le fichier `shelldeck.portable`
     placé à côté garde les données dans ce dossier.
3. Le moteur d'affichage **WebView2** est requis ; il est présent par défaut sur Windows 10
   (à jour) et Windows 11.

> Les exécutables ne sont pas signés par un certificat de signature de code : Windows SmartScreen
> peut afficher un avertissement au premier lancement (« Informations complémentaires » >
> « Exécuter quand même »). Vérifiez les empreintes dans `SHA256SUMS.txt`.

### Ubuntu 22.04 / 24.04 (x86_64)

```bash
# Paquet .deb
sudo apt install ./ShellDeck_<version>_amd64.deb

# ou AppImage portable
chmod +x ShellDeck_<version>_amd64.AppImage && ./ShellDeck_<version>_amd64.AppImage
# (22.04 : sudo apt install libfuse2 — 24.04 : sudo apt install libfuse2t64)
```

### Fedora 40+ (x86_64)

```bash
# Paquet .rpm
sudo dnf install ./ShellDeck-<version>-1.x86_64.rpm

# ou la même AppImage portable que ci-dessus (nécessite fuse-libs)
```

Compléments utiles sous Linux :

- ports série : `sudo usermod -aG dialout $USER`, puis rouvrir la session ;
- partages SMB : GVfs (`gvfs-backends`, présent sur Ubuntu Desktop) ;
- client RDP du système (facultatif) : `freerdp3-x11` ou `remmina`.

---

## Premiers pas

1. **Créez le coffre** (écran Coffre) : un mot de passe maître protège tous les secrets. Il ne
   peut pas être récupéré s'il est perdu.
2. **Ajoutez des hôtes** : bouton « + » dans la barre latérale, import CSV, import depuis
   d'autres outils ou depuis Active Directory, ou depuis un balayage réseau (écran Réseau).
3. **Connectez-vous** : double-clic sur un hôte (terminal), ou clic droit pour le bureau à
   distance, les fichiers, la supervision, etc.
4. **Agissez en masse** : sélectionnez des hôtes, puis l'écran « Actions de masse ».

Appuyez sur **F1** sur n'importe quel écran pour ouvrir l'aide correspondante.

---

## Compiler depuis les sources

### Prérequis

| Outil | Version |
|---|---|
| [Rust](https://rustup.rs) | stable récent (édition 2021) |
| [Node.js](https://nodejs.org) | 20 ou plus |
| Windows | Visual Studio Build Tools (C++), WebView2 ; pour ARM64 : cible `aarch64-pc-windows-msvc` et LLVM |
| Ubuntu | `build-essential pkg-config libssl-dev libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libudev-dev` |

### Développement

```bash
npm ci

# Le client RDP est un programme séparé, embarqué à côté de l'application (« sidecar ») :
# il doit être compilé une première fois avant de lancer l'application.
cargo build --release --manifest-path rdp-helper/Cargo.toml
# puis copiez-le sous le nom attendu par Tauri :
#   src-tauri/binaries/shelldeck-rdp-<triplet>[.exe]
#   (triplet : sortie de « rustc -vV », ligne « host: », ex. x86_64-pc-windows-msvc)

npm run tauri dev          # application complète, rechargement à chaud de l'interface
npm run dev:mock           # interface seule dans un navigateur (http://localhost:1421),
                           # avec des données fictives, sans backend Rust
```

### Paquets de distribution

```powershell
# Windows : installeur, version portable, CLI, empreintes et manifeste de mise à jour
.\scripts\pack-release.ps1 -Arch x64      # ou -Arch arm64
```

```bash
# Linux (compilé sous Ubuntu) : .deb + .rpm (Fedora) + AppImage + CLI + relais MCP
bash packaging/build-ubuntu.sh
```

Les mises à jour automatiques sont signées avec une clé **minisign** (format Tauri). Générez la
vôtre avec `npx tauri signer generate`, placez la clé privée dans
`~/.shelldeck-signing/updater.key` (à ne jamais publier) et remplacez `plugins.updater.pubkey`
dans `src-tauri/tauri.conf.json` par votre clé publique. Sans clé, les paquets sont produits sans
signature de mise à jour.

---

## Structure du projet

```
.
├── Cargo.toml                 Espace de travail Rust (cœur, application, CLI)
├── package.json               Interface (Svelte, Vite, Tauri CLI, Playwright)
├── crates/
│   ├── shelldeck-core/        Cœur métier portable : aucune dépendance à l'interface
│   │   ├── data/oui.tsv       Base des constructeurs de cartes réseau (OUI IEEE)
│   │   └── src/
│   │       ├── model.rs, inventory.rs     Hôtes, dossiers, options ; persistance JSON
│   │       ├── vault.rs, unlock.rs        Coffre chiffré ; déverrouillage DPAPI pour la CLI
│   │       ├── known_hosts.rs             Clés d'hôte et certificats épinglés
│   │       ├── ssh/                       Client SSH (russh) : rebond, auth, shell, exec,
│   │       │                              redirections, détection du type de machine
│   │       ├── winrm.rs, remote.rs        WinRM ; exécution indépendante du transport
│   │       ├── sftp.rs, remotefs/         Fichiers : SFTP, SMB, FTPS, NFS (trait commun)
│   │       ├── session.rs, rawterm.rs     Sessions interactives ; Telnet, TCP brut, série
│   │       ├── localshell.rs              Shells locaux (ConPTY / PTY)
│   │       ├── mass.rs, history.rs        Actions de masse, playbooks, historique
│   │       ├── templates.rs               Modèles de scripts signés
│   │       ├── wu.rs, wol.rs              Windows Update ; Wake-on-LAN
│   │       ├── keydeploy.rs, configs.rs   Clés SSH ; sauvegarde des configurations réseau
│   │       ├── livestats.rs               Supervision en direct, lancement en session
│   │       ├── monitor.rs                 Contrôles périodiques (page Statut)
│   │       ├── netscan/, drift.rs         Balayage réseau ; appareils inconnus et dérives
│   │       ├── facts.rs                   Inventaire enrichi (page Parc)
│   │       ├── ad.rs, laps.rs             Active Directory ; mots de passe LAPS
│   │       ├── importers.rs, csv_import.rs  Import depuis d'autres outils et CSV
│   │       ├── audit.rs, recording.rs     Journal d'audit chaîné ; enregistrement de sessions
│   │       └── backup.rs                  Sauvegarde / restauration chiffrées
│   ├── shelldeck-cli/         Ligne de commande (actions planifiées, sans interface)
│   └── shelldeck-mcp/         Serveur MCP (stdio) qui relie un agent IA à ShellDeck
├── src-tauri/                 Application Tauri : commandes IPC au-dessus du cœur
│   ├── src/lib.rs             État de l'application et commandes principales
│   ├── src/rdp.rs             Pilotage du client RDP (processus séparé)
│   ├── src/live.rs            Supervision en direct
│   ├── src/tunnels.rs         Redirections, clients externes (mstsc, FreeRDP…)
│   ├── src/grants.rs          Jetons d'accès aux fichiers choisis par l'utilisateur
│   ├── src/updater.rs         Mises à jour signées
│   └── tauri.conf.json        Configuration (fenêtre, CSP, paquets, mise à jour)
├── rdp-helper/                Client RDP (IronRDP), programme séparé ; tests de bout en bout
│   └── testserver/            Serveur RDP de test pour ces tests
├── src/                       Interface Svelte 5
│   ├── App.svelte             Fenêtre principale (onglets, barre latérale, pages)
│   ├── lib/                   Pages et composants (terminal, éditeur d'hôte, actions de
│   │                          masse, explorateur de fichiers, RDP, supervision…)
│   ├── lib/i18n/              Traductions anglaises (le français est la langue source)
│   ├── lib/help/              Aide intégrée (F1), en français et en anglais
│   └── dev/mock.ts            Backend fictif pour `npm run dev:mock` et les tests d'interface
├── tests/ui/                  Tests d'interface (Playwright)
├── scripts/                   Contrôles (HTML brut interdit, traductions) et empaquetage Windows
└── packaging/                 Empaquetage Ubuntu, notices jointes aux paquets, CLI.md
```

---

## Architecture

```
┌────────────────────────── Interface (Svelte 5, webview) ──────────────────────────┐
│ pages, terminal xterm.js, explorateur, RDP (canvas)                               │
└──────────────┬────────────────────────────────────────────────────────────────────┘
               │ IPC Tauri (commandes typées, canaux d'événements)
┌──────────────▼──────────────── src-tauri ──────────────┐   ┌──── rdp-helper ─────┐
│ état de l'application, droits d'accès aux fichiers,    │◄──►│ IronRDP, presse-   │
│ coffre déverrouillé, sessions, supervision, mises à jour│   │ papiers, fichiers  │
└──────────────┬─────────────────────────────────────────┘   └─────────────────────┘
               │ appels Rust directs                          (stdin / stdout JSON)
┌──────────────▼──────────── shelldeck-core ─────────────┐   ┌──── shelldeck-cli ──┐
│ modèle, coffre, SSH, WinRM, fichiers, masse, réseau…   │◄──│ mêmes données,      │
│ (portable, testable sans interface)                     │   │ sans interface      │
└────────────────────────────────────────────────────────┘   └─────────────────────┘
```

Principes :

- **Le cœur ne dépend pas de l'interface** : toute la logique est dans `shelldeck-core`, testée
  seule et réutilisée par la CLI.
- **L'interface n'a pas de droits étendus** : elle ne transmet jamais de chemin de fichier ni de
  commande système arbitraire ; les boîtes de dialogue sont ouvertes côté Rust et donnent un jeton
  limité au fichier choisi. Aucun rendu HTML brut (`{@html}`, `innerHTML`), vérifié à chaque
  `npm run check`.
- **Le client RDP est isolé** dans un processus séparé, avec ses propres dépendances.
- **Les sorties distantes sont des données non fiables** : tronquées, décodées prudemment,
  jamais interprétées comme du HTML.

---

## Données et sécurité

| Système | Dossier de données |
|---|---|
| Windows | `%APPDATA%\local.shelldeck.app\` |
| Linux | `~/.local/share/local.shelldeck.app/` |
| Version portable | dossier de l'exécutable |

On y trouve l'inventaire (`inventory.json`), le coffre chiffré (`vault.json`), les clés d'hôte
(`known_hosts.json`), l'historique et le journal d'audit. Le dossier est réservé à l'utilisateur
(ACL Windows sans héritage, droits 0700 / 0600 sous Linux).

Le détail des protections, les vérifications avant publication et les risques résiduels connus
sont décrits dans [SECURITY.md](SECURITY.md). **Pour signaler une faille, n'ouvrez pas de ticket
public** : suivez la procédure de ce fichier.

---

## Tests et qualité

```bash
cargo test --workspace                                   # tests du cœur, de l'application et de la CLI
cargo clippy --workspace --all-targets -- -D warnings    # analyse statique
cargo test --manifest-path rdp-helper/Cargo.toml         # client RDP (dont tests de bout en bout)
npm run check                                            # types Svelte/TypeScript + pas de HTML brut
npm run check:i18n                                       # aucune chaîne sans traduction anglaise
npm run test:ui                                          # tests d'interface (Playwright, Edge)
npm run audit:all                                        # failles connues (npm audit + cargo audit)
```

Les tests d'interface utilisent le backend fictif (`npm run dev:mock`) : ils ne contactent aucune
machine réelle.

---

## Ligne de commande (CLI)

`shelldeck-cli` exécute des actions de masse, des sauvegardes de configuration ou une collecte
d'inventaire **sans ouvrir l'application**, par exemple depuis le Planificateur de tâches ou cron.
Il utilise les mêmes données que l'application.

```bash
shelldeck-cli hosts --select "folder:Serveurs"
shelldeck-cli run --select "folder:Bat A,tag:compta" --script-file nettoyage.ps1
shelldeck-cli config-backup --select "folder:Switchs"
```

Documentation complète : [packaging/CLI.md](packaging/CLI.md).

---

## Contribuer

Les rapports de bogue et propositions sont les bienvenus via les *issues* et *pull requests*.

- Décrivez la version, le système et les étapes pour reproduire ; retirez toute donnée sensible
  (adresses, noms de machines, comptes) des journaux joints.
- Le journal de l'application (plantages, commandes bloquées) est `shelldeck.log` dans
  `%LOCALAPPDATA%\local.shelldeck.app\logs\` (portable : `data\logs\` à côté de l'exécutable ;
  Linux : `~/.local/state/shelldeck/logs/`).
- Avant une *pull request* : `cargo clippy`, `cargo test`, `npm run check`, `npm run check:i18n`
  et `npm run test:ui` doivent passer.
- Le français est la langue source de l'interface ; toute nouvelle chaîne doit avoir sa
  traduction anglaise dans `src/lib/i18n/`.
- En contribuant, vous acceptez que votre contribution soit publiée sous la même licence que le
  projet.

---

## Licence

Copyright © 2026 les contributeurs de ShellDeck.

ShellDeck est un logiciel libre : vous pouvez le redistribuer et le modifier selon les termes de
la **GNU General Public License version 3**, ou (à votre choix) toute version ultérieure, telle
que publiée par la Free Software Foundation. Voir le fichier [LICENSE](LICENSE).

En résumé (le texte de la licence fait foi) :

- ✅ vous pouvez utiliser, étudier, modifier et redistribuer ShellDeck, y compris à des fins
  commerciales ;
- 🔁 si vous distribuez ShellDeck, une version modifiée ou un logiciel qui l'intègre, vous devez
  le faire **sous la même licence GPL-3.0**, en **fournissant le code source** complet
  correspondant et en conservant les mentions de copyright et de licence ;
- ⚠️ le logiciel est fourni **sans aucune garantie**.

Les bibliothèques tierces utilisées (Tauri, Svelte, xterm.js, IronRDP, russh…) restent sous leurs
propres licences (MIT, Apache-2.0…), compatibles avec la GPL-3.0.
