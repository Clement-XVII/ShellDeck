# Historique des versions

Toutes les versions sont des versions **bêta**.

## 0.5.0

### Fichiers : SMB, FTPS et NFS
- Bouton « SMB » à côté de « SFTP » dans la fiche hôte : partages du poste (C$, D$…), utile quand SFTP
  n'est pas disponible. Sous Linux, SMB passe par GVfs (gio).
- Clic droit sur un hôte > FTPS ou NFS. Réglages dans la fiche hôte > « Accès aux fichiers »
  (port FTPS, TLS implicite, export NFS, UID/GID).
- Certificat FTPS approuvé à la première connexion puis vérifié (écran « Clés d'hôtes »).

### Onglets et plein écran
- Plusieurs onglets d'accueil : Ctrl+T ou « + » ; chacun garde sa page.
- F11 : toute l'application en plein écran.

### Bureau à distance
- Paramètres > Bureau à distance : client intégré ou client du système (mstsc, FreeRDP ou Remmina).
  Les boutons RDP suivent ce choix ; le clic droit propose toujours les deux.
- Copier-coller de texte dans les deux sens.
- Fichiers glissés sur le bureau distant, puis collés (Ctrl+V) dans l'explorateur distant.

### Playbooks
- Pour chaque étape : que faire si elle réussit et si elle échoue (suivante, arrêter, aller à l'étape N).
- Le parcours suivi est indiqué dans la sortie de chaque hôte.

### Supervision et lancement
- Reconnexion automatique après une coupure (VPN), détection des liaisons figées, messages WinRM plus clairs.
- Liste des processus plus légère sur les liaisons lentes.
- Lancement d'une application dans la session graphique d'un poste Linux.

## 0.4.0

### Bureau à distance intégré
- Clic droit sur un hôte > « Bureau à distance » : le bureau s'affiche dans un onglet de ShellDeck,
  sans passer par le client de Windows (fonctionne aussi via un hôte de rebond).
- Authentification réseau (NLA) avec l'utilisateur de la fiche (DOMAINE\utilisateur) et le mot de passe du coffre.
- Certificat du serveur accepté à la première connexion puis vérifié aux suivantes (écran « Clés d'hôtes »).
- La résolution suit la taille de l'onglet. Barre d'outils : Ctrl+Alt+Suppr, taper le texte du presse-papiers,
  plein écran, déconnexion.
- « Bureau à distance (mstsc) » reste disponible sous Windows.

### Mot de passe LAPS
- Clic droit sur un hôte Windows > « Mot de passe LAPS » : lecture dans Active Directory avec votre compte
  Windows (Windows LAPS et ancien LAPS). Masqué par défaut, copie en un clic, fenêtre fermée après 60 s,
  consultation inscrite au journal d'audit.

### Mise à jour automatique (Windows, version installée)
- Paramètres > Mises à jour : adresse HTTPS du fichier latest.json, vérification au démarrage.
- L'installeur est signé : la signature est vérifiée avant installation.
- La version portable n'est pas mise à jour automatiquement.

### Coffre
- Afficher un mot de passe du coffre demande de ressaisir le mot de passe maître (valable 2 minutes).

### Interface
- Interface entièrement traduite en anglais (Paramètres > Langue).
- Aide intégrée : F1 ou bouton « ? » en haut de la fenêtre, avec une fiche par écran et une recherche.
- Fiche hôte : le champ Keep-alive a de nouveau une taille normale.

### Sorties Windows
- Paramètres > Encodage des sorties Windows : page de code OEM au choix (437, 850, 852, 866, 932…)
  ou détection automatique. CLI : option --oem-codepage.

## 0.3.1

### WinRM (nouveau protocole d'hôte)
- Fiche hôte > Protocole « WinRM » : PowerShell Remoting via le client WinRM de Windows.
  Utilisateur vide = votre compte Windows actuel (Kerberos/NTLM), sinon identifiants du coffre.
  Authentification Negotiate (recommandé), Kerberos, Basic (HTTPS) ou CredSSP ; HTTPS (port 5986) en option.
- Connecter : console PowerShell distante (Enter-PSSession).
- Actions de masse : commandes, scripts, simulation, playbooks, collecte d'inventaire, Windows Update,
  envoi de fichiers, lancement dans la session utilisateur. Clés SSH et scripts CLI restent en SSH.
- Supervision et gestionnaire de tâches en WinRM.
- Import Active Directory : WinRM proposé par défaut. Scan réseau : WinRM proposé si 5985/5986 est ouvert.

### Supervision (corrections)
- Le mot de passe est demandé s'il n'est pas dans le coffre, et une clé d'hôte inconnue peut être validée,
  comme pour un terminal (avant : échec immédiat).
- Première mesure plus rapide (Windows) : les relevés lents arrivent à la deuxième mesure.
- Plus de blocage possible sur l'historique Windows Update (API COM remplacée par la liste des correctifs)
  ni sur la santé des disques (délai maximal).
- Pendant l'attente : « Première mesure en cours… » au lieu de « Supervision arrêtée ».
- Les erreurs renvoyées par le poste sont affichées (« Messages du poste ») ; si le script s'arrête sans
  mesure, la raison est indiquée.

### Cisco SG et équipements réseau en action de masse
- La méthode keyboard-interactive (celle des Cisco SG) est acceptée en masse pour les hôtes de type Cisco,
  Stormshield ou Réseau et pour les scripts CLI. Avant, ces hôtes échouaient en « authentification refusée »
  alors que la connexion individuelle fonctionnait.
  La protection contre le verrouillage des comptes reste active (authentifications en série jusqu'au
  premier succès, arrêt après N échecs).
- Une commande « brute » de l'onglet Commande envoyée à un équipement réseau passe par la console
  (attente de l'invite, identification console, pagination), comme un script CLI.
- Pour les autres hôtes, le message d'échec indique quand keyboard-interactive n'a pas été essayé
  (option « keyboard-interactive en masse » de l'hôte).

## 0.3.0

### Corrections importantes
- Verrouillage de comptes : tant qu'aucun hôte ne s'est authentifié, les connexions d'une action de masse
  partent une par une. Un mauvais mot de passe AD donne au plus N tentatives (N = « arrêt après N échecs »,
  3 par défaut), au lieu d'autant de tentatives que de connexions simultanées.
- Simulation (-WhatIf) : les étapes « commande brute » d'un playbook ne sont plus exécutées en simulation, une
  commande brute en simulation est refusée, et la confirmation renforcée en production reste demandée.
- Faux succès : une commande terminée sans code de retour (coupure réseau…) est comptée en échec.
- Windows Update : une installation incomplète ou en échec est signalée en échec (avec les mises à jour en
  cause) ; une tâche planifiée qui ne démarre pas ou s'arrête sans finir est détectée en 30 s, plus d'attente de 4 h.

### Active Directory
- Hôtes → « Active Directory » : lecture des ordinateurs du domaine (depuis ce poste en LDAP, avec le compte
  courant ou un identifiant du coffre, ou via SSH sur un contrôleur de domaine), arborescence des OU, filtres
  (désactivés, comptes inactifs), import en dossiers par OU, puis vérification de la disponibilité.

Supervision en direct et gestionnaire de tâches (clic droit → « Supervision et processus », ou fiche hôte)
- Processeur, mémoire, réseau (courbes), disques et leur santé, activité disque, température si disponible,
  démarrage, utilisateur connecté et dernier utilisateur, redémarrage en attente, dernière mise à jour.
- Processus triables et filtrables (vue « Applications »), arrêt d'un processus.
- Services automatiques arrêtés (Windows) / en échec (Linux) avec démarrage en un clic.
- Lancement d'une application dans la session de l'utilisateur.
- Windows et Linux ; une seule connexion SSH par vue ; actions journalisées dans l'audit.

### Applications détectées (Session utilisateur)
- Applications du Store avec leur vrai nom, programmes installés (registre machine et utilisateur), outils
  système (Bloc-notes, mstsc, Services, Observateur d'événements…), en plus des raccourcis et de winget.

### Hôtes
- Page Hôtes en vraie arborescence : sous-dossiers imbriqués, replier un dossier masque ses sous-dossiers.
- Ordre manuel : glisser un hôte sur un autre pour le placer avant, ou sur un dossier pour le mettre à la fin
  (page Hôtes et barre latérale).

## 0.2.1

### Statut
- Plein écran à bascule (second clic ou Échap pour sortir) ; la fenêtre « Nouveau contrôle » reste visible en plein écran.

### Actions de masse
- Barre de boutons sur plusieurs lignes ; roue ⚙ pour masquer des onglets et créer ses propres boutons (raccourcis vers un modèle, lancement direct possible).
- « Ouvrir un script… » : exécuter sur tous les postes un script de ce poste (.ps1, .bat, .cmd, .sh). Nouvel interpréteur « Script batch (cmd.exe) ».
- Onglet « Session utilisateur » : lancer une application dans la session de l'utilisateur connecté (tâche planifiée éphémère). Liste des applications du poste : menu Démarrer (commun et utilisateur), Store, winget.
- Sorties lisibles : accents corrects (UTF-8 recomposé entre paquets, sortie OEM/CP850 de cmd.exe décodée), couleurs ANSI de PowerShell 7 et barres de progression nettoyées.

### Hôtes
- En-tête de fiche : étoile favori, bouton power (Wake-on-LAN), HTTPS, RDP, SFTP, Connecter.
- Adresse web et cible RDP personnalisables (nom DNS, port : support.exemple.fr, https://192.168.1.1:983).
- Icônes de rôle : serveur, sauvegarde, base de données, NAS, imprimante, caméra, routeur, pare-feu, switch, Wi-Fi…
- Afficher / modifier un mot de passe du coffre (fiche hôte et page Coffre ; affichage journalisé).
- Double-clic pour se connecter corrigé ; la maison et « Hôtes » ramènent à la liste.
- Textes d'aide déplacés dans des infobulles.

### Mosaïque
- En-têtes compacts (nom + menu ⋮) quand la place manque.
- « + Écran » pour ajouter une machine à une mosaïque ouverte.
- Choix des machines par dossiers repliables ; shells locaux en liste déroulante.
- Au-delà de 16 machines : accord demandé, puis mosaïques supplémentaires dans d'autres fenêtres.

### Réseau
- « Ports à vérifier » pendant le balayage (ex. 22,3389,8000-8010) : ports trouvés en vert, filtre dans la colonne Ports.

### Divers
- Raccourci « coller un mot de passe » réglable (Paramètres → Terminal).
- Clés d'hôte : suppression de plusieurs entrées en une fois.

## 0.2.0

Cette version applique les deux documents fournis :
SHELLDECK-CORRECTIONS-SECURITE.md (S0 à S14) et SHELLDECK-IDEES-FONCTIONNALITES.md (F1 à F18).
Le détail technique, tâche par tâche, est dans AVANCEMENT-0.2.0.md. Les audits et les risques
résiduels sont dans SECURITY.md.

### À SAVOIR AVANT DE METTRE À JOUR
- Les données de la 0.1.x (inventaire, coffre, clés d'hôte) sont reprises telles quelles : le
  format du coffre n'a pas changé.
- Les sauvegardes complètes sont maintenant ENTIÈREMENT chiffrées (format v2). Une ancienne
  sauvegarde v1 reste importable, mais elle est signalée « non authentifiée » et les changements
  sensibles (adresses, utilisateurs, rebonds) demandent une confirmation.
- Les algorithmes SSH anciens (Cisco, Stormshield…) ne sont plus utilisés automatiquement. Pour
  un équipement ancien : fiche de l'hôte → Paramètres avancés → « Autoriser les algorithmes
  anciens ». Le message d'erreur l'indique, avec les algorithmes proposés par l'équipement.
- Le dossier de données est réservé à votre compte Windows (droits NTFS). C'est important en mode
  portable, sur un emplacement partagé.

### SÉCURITÉ (résumé)
- SSH : méthode « none » gérée (certains Cisco SG). Elle est refusée par défaut en action de
  masse. Seules les méthodes annoncées par le serveur sont essayées, et les actions de masse
  s'arrêtent après N échecs d'authentification consécutifs.
- Sauvegardes chiffrées et authentifiées. Les fichiers de travail Windows Update sont vérifiés
  (propriétaire, droits, empreinte SHA-256) avant d'être lancés.
- SFTP : les noms de fichiers dangereux (.., liens, chemins absolus) sont refusés au
  téléchargement.
- Journal des actions : secrets masqués, sortie limitée à 8 Ko, rotation sur 5 fichiers.
- Collage d'un mot de passe dans une session non chiffrée (Telnet, TCP brut) : confirmation
  obligatoire.
- Redirections de ports limitées à la boucle locale par défaut. SOCKS5 : délai d'attente et
  nombre de connexions plafonnés.
- L'interface ne reçoit plus de chemin de fichier libre (jetons délivrés par le sélecteur natif).
  Politique de sécurité du contenu (CSP) stricte.

### NOUVELLES FONCTIONNALITÉS
1. Shell local intégré (PowerShell, cmd, WSL, Git Bash) en onglet et en mosaïque, et « Ouvrir
   avec OpenSSH système » (clés FIDO, certificats, équipements difficiles).
2. Page Statut : surveillance ICMP / TCP / HTTP(S) / certificat TLS / DNS / SSH, notifications
   Windows, maintenance, historique sur 30 jours, export CSV / HTML.
3. Panneaux dans la mosaïque : ping continu, suivi d'un fichier journal distant, vérification.
4. Équipements réseau : scripts CLI (Cisco, Stormshield, générique, avec enable et --More--),
   connexion « console » automatique (identifiant et mot de passe à l'invite).
5. Sauvegarde des configurations d'équipements, avec historique versionné et comparaison des
   versions (secrets masqués).
6. Wake-on-LAN : réveil d'un poste ou d'un groupe, puis action une fois les machines réveillées.
7. Clés SSH : déploiement, audit et révocation en masse (Windows et Linux).
8. Actions de masse par vagues (pourcentages, arrêt si trop d'échecs, pause, plage horaire).
9. Page Parc : collecte de l'inventaire matériel et logiciel, et champs personnalisés par hôte.
10. Scan réseau : comparaison avec l'inventaire (machines inconnues, adresse MAC changée,
    machines absentes, ports inattendus).
11. Tunnels : page dédiée, ouverture d'une interface web ou d'une session Bureau à distance à
    travers un rebond SSH.
12. Import depuis ~/.ssh/config, known\_hosts, PuTTY, MobaXterm et mRemoteNG.
13. Modèles d'actions de masse : variables typées avec aperçu, simulation -WhatIf, playbooks (suite
    d'étapes avec conditions), export signé avec une clé du coffre (signature vérifiée à l'import).
14. Page Audit :
    - journal d'audit infalsifiable (chaîne d'empreintes SHA-256, vérification, export signé) ;
    - enregistrement des sessions, DÉSACTIVÉ par défaut (Paramètres), signalé par un badge
      « ● REC » et relisible dans l'application.
15. Hôtes de production : confirmation renforcée (saisir le nom de l'hôte) avant une commande
    dangereuse, et badge PROD sur l'onglet.
16. shelldeck-cli.exe : actions de masse et sauvegardes de configuration sans interface, pour le
    Planificateur de tâches. Le coffre peut être déverrouillé à l'invite ou par DPAPI (jamais en
    clair). Mode d'emploi : CLI.md.
17. Confort du terminal :
    - coloration des mots-clés par expressions régulières (ERROR, WARN… ; règles modifiables) ;
    - horodatage des lignes (bouton dans la barre du terminal) ;
    - recherche dans toutes les sessions ouvertes (Ctrl+Maj+K) ;
    - extraits de commandes dans Ctrl+K, globaux ou liés à un type de machine ou à un hôte ;
    - onglets rouverts au démarrage, sans reconnexion automatique (Entrée pour se connecter) ;
    - capture de la sortie d'un terminal dans un fichier (utile en console série) ;
    - interface en anglais (Paramètres → Langue).

### LIMITES CONNUES
- Anglais : la navigation, les paramètres principaux, le terminal, la palette et l'audit sont
  traduits. Les textes d'aide détaillés et certains écrans restent en français pour l'instant.
- Mise à jour automatique signée : non activée. Elle demande une clé de signature et un serveur
  de mise à jour propres à votre organisation. Le mécanisme (updater Tauri) est prêt à être
  branché le moment venu.
- Les pastilles de la liste des hôtes et la page Statut font chacune leurs propres vérifications.
- Validé sur des serveurs Linux de test : déploiement de clés, collecte du parc, CLI, SFTP. À
  valider sur de vrais postes Windows : lanceur Windows Update, déploiement de clés et collecte
  sous Windows, lecteurs SFTP Windows.

CORRECTION TROUVÉE PENDANT LES TESTS
La protection du dossier de données (nouvelle dans cette version) pouvait rendre les fichiers
illisibles au deuxième lancement : l'application ne démarrait plus (« Accès refusé »). C'est
corrigé avant publication, avec un test de non-régression. La version corrigée répare aussi
automatiquement un dossier déjà touché.

## 0.1.3

1. Switchs Cisco en SSH (corrigé)
   Deux causes trouvées et reproduites sur un serveur de test « type Cisco » :
   - L'échange de clés : les Cisco ne proposent que diffie-hellman-group14-sha1 / group1-sha1, refusés par
     défaut. ShellDeck réessaie désormais AUTOMATIQUEMENT avec les algorithmes anciens : plus besoin
     d'options SSH pour la plupart des équipements.
   - L'authentification « keyboard-interactive » (Cisco avec AAA / TACACS / RADIUS) n'était pas gérée :
     elle l'est maintenant (le mot de passe répond à l'invite).
   Si la négociation échoue encore, le message liste les algorithmes proposés par l'équipement.

2. Détacher un terminal dans sa propre fenêtre (façon console Proxmox)
   - Icône ⧉ sur un onglet terminal : tout l'onglet (avec sa mosaïque) part dans une fenêtre séparée.
   - Icône ⧉ dans la barre d'un panneau : seul ce shell part dans une fenêtre.
   - F11 (ou « Plein écran ») : plein écran, uniquement le shell. F11 pour revenir.
   - « Rattacher » : le terminal revient dans la fenêtre principale.
   La session n'est jamais coupée (l'historique récent est réaffiché). Fermer la fenêtre ferme la session.

3. « À l'ouverture » renommé « Que lancer à la connexion ? » avec une explication pour chaque choix :
   - le shell habituel du serveur (recommandé, 99 % des cas) ;
   - une commande précise à la place du shell (pwsh.exe, sudo -i, tmux attach, htop…) ;
   - un service SSH spécialisé (netconf…) : usage technique, à ignorer si vous ne savez pas.

4. Glisser-déposer dans la barre latérale (corrigé : il ne fonctionnait pas sous Windows)
   - Glisser un dossier sur un autre (ex. « Bat A » et « Bat B » dans « Siège »), ou dans le vide pour
     le remettre à la racine. Glisser un poste d'un dossier à un autre. Échap annule.
   - Le glisser-déposer entre les volets local / distant de SFTP fonctionne aussi à nouveau.

5. SFTP : liste « Lecteurs » du serveur distant (C:, D:… sur Windows ; /, dossier personnel, /mnt et
   /media sur Linux).

6. Fiche d'un hôte
   - « Paramètres avancés » et « Redirections de ports » sont repliés par défaut (un badge indique s'ils
     sont personnalisés).
   - « Mots de passe à proposer en premier » : liste déroulante avec recherche (fini les 20 cases à cocher).

7. Coffre : dossiers
   - « Nouveau dossier » dans le coffre (par ex. un dossier par serveur), liste « Dossier » sur chaque
     entrée pour la ranger, renommer / supprimer un dossier (les entrées sont conservées).
   - Sur un hôte, on peut cocher un dossier entier (tous ses mots de passe sont proposés en premier dans
     le terminal) et/ou des mots de passe un par un.
   - Le menu 🔑 du terminal regroupe les autres mots de passe par dossier.

8. Moniteur réseau
   - Explication de la base OUI : elle donne le constructeur à partir de l'adresse MAC (colonne
     « Constructeur »). Elle est déjà incluse ; la MAC n'est visible que sur le même réseau local.
   - Balayage continu : case « Continu, toutes les N s ». Les machines qui apparaissent (« nouveau ») ou
     disparaissent (« absent », grisées) sont signalées, avec un journal des changements horodaté.

## 0.1.2

1. Sauvegarde complète / restauration (Paramètres > Sauvegarde et restauration)
   - Un seul fichier .json contient : hôtes et dossiers avec tous leurs réglages (options SSH,
     redirections, mots de passe associés…), clés d'hôte connues, mosaïques enregistrées,
     modèles de commandes, préférences, corrections du moniteur réseau.
   - Option « Inclure le coffre » : clés SSH et mots de passe, chiffrés avec un mot de passe
     propre à la sauvegarde. Sans le coffre, le fichier ne contient aucun secret.
   - Restauration : « Fusionner » (garde l'existant) ou « Remplacer ».
     Sur un poste neuf, le coffre est recréé à l'identique et le mot de passe de la sauvegarde
     devient le mot de passe maître. Un mauvais mot de passe n'altère rien.
   - Inventaire vide : un bouton « Restaurer une sauvegarde complète » apparaît sur la page Hôtes.

2. Modèles personnels pour les actions de masse (onglet Commande)
   - « Enregistrer comme modèle », puis « Mettre à jour », « Renommer », « Supprimer ».
   - La liste « Modèle » affiche « Mes modèles » puis les modèles intégrés.
   - Paramètres : écrivez {{NomDuService}} dans le script, la valeur est demandée à chaque lancement.
   - Import / export JSON pour partager ses modèles avec un collègue.

3. Pastilles d'état sur les hôtes (vert = répond, rouge = injoignable, gris = non vérifié)
   - Ping ICMP d'abord ; si l'ICMP est filtré, connexion TCP sur le port de l'hôte puis
     22, 3389, 445, 135, 5985, 443, 80, 23. Une connexion acceptée OU refusée prouve que la
     machine est allumée. Survol de la pastille : méthode utilisée et latence.
   - Vérification automatique toutes les 60 s (réglable dans Paramètres, 0 = désactivée),
     bouton « Vérifier » sur la page Hôtes, compteurs allumés / injoignables.
   - Hôtes série ou joints via un rebond : non vérifiés (gris).

4. « Tous les hôtes » regroupé par dossier
   - Une section par dossier avec un fin séparateur, repliable d'un clic (chevron),
     « Tout replier / Tout déplier », compteurs par dossier, clic droit = menu du dossier.
   - Le repli est propre à cette vue : l'arborescence de la barre latérale ne change pas.
   - Case « Regrouper par dossier » pour revenir à l'affichage à plat.

## 0.1.1 — corrections suite aux premiers tests

1. Terminal muet à la première connexion : CORRIGÉ
   Quand la 1re tentative demandait une confirmation (empreinte de la clé d'hôte, mot de passe,
   coffre verrouillé), la reconnexion réutilisait un canal déjà fermé : point vert mais aucun
   affichage. Chaque tentative utilise désormais un canal neuf.

2. Coller un mot de passe du coffre dans le terminal (sudo, su root, enable…)
   - Bouton clé dans la barre du terminal, ou Ctrl+Maj+P.
   - Les mots de passe associés à l'hôte apparaissent en premier (étoile).
     Association : fiche hôte > Authentification > « Mots de passe à proposer en premier ».
   - Le mot de passe va directement du coffre à la session (pas de presse-papiers) et uniquement
     dans le panneau courant, même en mode synchronisé (sécurité). Pas d'Entrée automatique.

3. Mosaïque synchronisée : le collage est maintenant diffusé
   Ctrl+Maj+V, clic droit et collage classique partent dans tous les panneaux synchronisés.
   Barre « Frappe synchronisée : ACTIVÉE / désactivée » en haut de la mosaïque ; l'icône
   d'antenne d'un panneau l'exclut ou le réintègre.

4. Nouvelle page « Mosaïque » dans la barre de gauche
   Cocher les machines (filtre, dossier, tag), aperçu de la disposition, ordre modifiable,
   ouverture en un clic, mosaïques enregistrées et réutilisables. Aussi : clic droit sur un hôte >
   « Ajouter à la mosaïque ».

5. Options SSH façon OpenSSH par hôte (équipements anciens)
   Fiche hôte > Avancé > « Options SSH », par exemple :
       -o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1
   Bouton « Préréglage : équipement ancien (Cisco, Stormshield…) » qui ajoute :
       KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1
       HostKeyAlgorithms +ssh-rsa
       Ciphers +aes128-cbc,aes256-cbc,3des-cbc
       MACs +hmac-sha1
   Options gérées : HostKeyAlgorithms, PubkeyAcceptedAlgorithms, KexAlgorithms, Ciphers, MACs
   (+ ajoute, - retire, ^ en tête), ServerAliveInterval. Bouton « Vérifier » pour valider.
