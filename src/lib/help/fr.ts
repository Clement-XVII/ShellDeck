import type { HelpBook } from "./types";

export const fr: HelpBook = {
  hosts: {
    title: "Hôtes",
    intro: "Votre inventaire de machines et d'équipements, rangé en dossiers. C'est le point de départ pour se connecter, importer des machines ou préparer une action groupée.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "Cliquez sur « Nouvel hôte » (ou sur + dans la barre latérale) pour créer une fiche ; « Dossier » crée un dossier dans le dossier affiché.",
          "Double-clic sur un hôte : ouvre un terminal. Clic simple : ouvre sa fiche. Ctrl+K : connexion rapide par nom, IP ou #tag (Maj+Entrée ouvre SFTP).",
          "Importer : « Importer CSV » (liste Machines;Noms…), « Active Directory » (découverte des ordinateurs d'une OU), ou le bouton d'import de la barre latérale pour PuTTY, MobaXterm, mRemoteNG et ~/.ssh/config.",
          "Les doublons (même adresse, port et utilisateur) sont ignorés à l'import, et aucun mot de passe n'est jamais importé.",
        ],
      },
      {
        title: "Actions courantes (clic droit sur un hôte)",
        items: [
          "Ouvrir un terminal, SFTP (SSH), Supervision et processus (SSH ou WinRM), ou OpenSSH système dans une console externe.",
          "Bureau à distance : client intégré, ou mstsc (Windows). « Ouvrir l'interface web (HTTPS) » ouvre le navigateur sur l'hôte.",
          "Mot de passe LAPS : lit le mot de passe administrateur local d'un poste Windows (lecture journalisée, fermeture automatique après 60 s).",
          "Réveiller (Wake-on-LAN) : disponible si l'adresse MAC est renseignée dans la fiche ; le poste peut mettre une à deux minutes à démarrer.",
          "Ajouter à la mosaïque ou à la sélection, voir l'historique des actions de cet hôte, dupliquer, mettre en favori, supprimer.",
        ],
      },
      {
        title: "Organiser",
        items: [
          "Glissez un hôte pour le déplacer dans un dossier ou le placer avant un autre hôte ; glissez un dossier pour le ranger dans un autre.",
          "Clic droit sur un dossier : nouvel hôte, sous-dossier, sélection pour une action de masse, mosaïque, renommer, supprimer. Supprimer un dossier ne supprime aucun hôte.",
          "« Regrouper par dossier » affiche les dossiers repliables ; la recherche les déplie tous. La barre latérale filtre par nom, IP ou #tag.",
          "Les pastilles vertes ou rouges indiquent si l'hôte répond. « Vérifier » relance le test (ping, puis TCP si le ping est filtré).",
        ],
      },
      {
        title: "Sélection pour les actions groupées",
        items: [
          "Le bouton « Sélection » permet de cocher plusieurs hôtes ; « Tout ce qui est affiché » coche la liste filtrée.",
          "« Mosaïque + diffusion » ouvre les hôtes cochés côte à côte avec frappe synchronisée ; « Actions de masse » ouvre la page du même nom avec ces cibles.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Aucun hôte après une réinstallation : restaurez une sauvegarde complète depuis Paramètres.",
          "Entrées grisées dans le menu : l'action dépend du protocole (SFTP, OpenSSH et mstsc ne fonctionnent pas sur tous), de l'adresse MAC ou du type Windows.",
        ],
      },
    ],
  },

  hostEditor: {
    title: "Fiche hôte",
    intro: "Réglages d'une machine : adresse, protocole, identifiants du coffre, rebond et options avancées. Enregistrez, ou « Enregistrer et connecter » pour ouvrir un terminal aussitôt.",
    sections: [
      {
        title: "Général",
        items: [
          "Nom, adresse (IP ou nom DNS), protocole (SSH, Telnet, WinRM, TCP brut, Série) et port. Port vide = port par défaut du protocole.",
          "Type de machine (Windows, Linux, Cisco…), icône, dossier, tags séparés par des virgules, notes, lien de documentation et champs personnalisés.",
          "« Hôte de production » ajoute une confirmation renforcée avant les commandes dangereuses (shutdown, Restart-Computer, rm -rf, reload…).",
          "Adresse web et cible RDP à renseigner si l'interface web ou le Bureau à distance ne sont pas sur l'adresse de l'hôte. L'adresse MAC sert au Wake-on-LAN : « Détecter » la lit dans la table ARP (poste allumé, même réseau local).",
          "Les boutons en haut (Wake-on-LAN, HTTPS, RDP, Supervision, SFTP, Connecter) apparaissent pour un hôte déjà enregistré ; l'étoile le met en favori.",
        ],
      },
      {
        title: "SSH : identifiants et session",
        items: [
          "Les clés et mots de passe viennent du coffre (déverrouillez-le pour les choisir). La clé est essayée en premier, le mot de passe sert de secours ; sans mot de passe associé, il est demandé à la connexion.",
          "« Mots de passe à coller dans le terminal » : liste proposée en premier par le bouton clé du terminal (Ctrl+Maj+P par défaut) ; cocher un dossier du coffre propose tous ses mots de passe.",
          "« Que lancer à la connexion ? » : le shell habituel (recommandé), une commande précise à la place du shell (ex. pwsh.exe -NoLogo, bouton « pwsh »), ou un sous-système SSH (avancé).",
          "Redirections de ports : tunnels -L et proxy SOCKS5 -D actifs pendant la session terminal. L'écoute reste sur la boucle locale, sauf case explicite à cocher.",
        ],
      },
      {
        title: "SSH : paramètres avancés",
        items: [
          "Hôte de rebond (jump host) : se connecter à travers un autre hôte SSH de l'inventaire. Keep-alive en secondes (0 = désactivé) et variable TERM.",
          "Options SSH au format OpenSSH (HostKeyAlgorithms, KexAlgorithms, Ciphers, MACs…) : « Vérifier » les valide. Les préréglages « ancien » (Cisco, Stormshield…) et « très ancien » (DH group1, 3DES, cassables) n'agissent que pour cet hôte.",
          "Repli automatique vers les algorithmes anciens si la négociation échoue : signalé sur la session par un badge d'avertissement.",
          "Actions de masse : « keyboard-interactive » est refusé par défaut (risque de verrouillage de compte) ; cochez l'option si l'équipement n'accepte que cette méthode (Cisco SG). Une case distincte autorise les serveurs qui n'exigent aucune authentification SSH.",
          "Identification console automatique (Cisco SG…) : répond aux invites Username/Password de la console avec l'utilisateur et le mot de passe de secours, jamais sur Telnet. Le mot de passe « enable » sert aux scripts CLI et aux sauvegardes de configuration.",
        ],
      },
      {
        title: "WinRM",
        items: [
          "PowerShell Remoting via le client WinRM de Windows. Utilisateur vide = votre compte Windows actuel (Kerberos ou NTLM), sinon utilisateur + mot de passe du coffre.",
          "Authentification : Negotiate (recommandé), Kerberos, Basic (HTTPS obligatoire) ou CredSSP (double saut, à activer sur les deux postes).",
          "HTTPS utilise le port 5986 (5985 en HTTP). « Ignorer le certificat » garde le chiffrement mais ne vérifie pas l'identité du poste.",
          "Configuration : nom du point de terminaison PowerShell (ex. PowerShell.7) ; vide = Windows PowerShell 5.1.",
        ],
      },
      {
        title: "Telnet, TCP brut, Série",
        items: [
          "Telnet ne chiffre rien : identifiants et commandes circulent en clair. TCP brut transmet les octets tels quels et exige un port.",
          "Série : choisissez le port COM (« Détecter » relit la liste), la vitesse, les bits de données, la parité, les bits de stop et le contrôle de flux.",
          "Terminal : la touche Entrée envoie CR, LF ou CR+LF selon l'équipement ; l'écho local sert si l'équipement ne renvoie pas les caractères.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Échec WinRM sur un poste : activez-le avec « Enable-PSRemoting -Force » dans une PowerShell administrateur du poste distant.",
          "« Authentification refusée » sur un équipement réseau : essayez l'identification console automatique ou « keyboard-interactive en masse ».",
          "Négociation impossible avec un vieil équipement : appliquez le préréglage « ancien », puis « très ancien » en dernier recours.",
        ],
      },
    ],
  },

  mosaic: {
    title: "Mosaïque",
    intro: "Ouvre plusieurs machines côte à côte dans une même fenêtre, avec une frappe synchronisée optionnelle.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "Cochez des machines dans l'arborescence de gauche (filtre par nom, IP, tag ou dossier ; « Tout cocher » ; boutons #tag) puis « Ouvrir la mosaïque ».",
          "Maximum 16 panneaux par fenêtre : au-delà, ShellDeck ouvre une mosaïque par tranche de 16.",
          "La liste de droite donne l'ordre et un aperçu de la disposition ; flèche haut pour remonter une machine, croix pour la retirer.",
          "Ajoutez aussi un shell local, un ping continu, une carte de statut ou un suivi de fichier (tail) depuis « Ajouter un panneau ».",
        ],
      },
      {
        title: "Frappe synchronisée",
        items: [
          "Cochez « Frappe synchronisée dès l'ouverture » : ce que vous tapez ou collez part vers tous les terminaux. Un collage multi-terminaux demande confirmation.",
          "Dans la mosaïque ouverte, cliquez sur l'icône de diffusion d'un panneau pour l'exclure ou le réintégrer ; « Tout réintégrer » remet tout le monde.",
          "Le bouton « Écran » de la barre d'outils ajoute une machine à la mosaïque déjà ouverte.",
        ],
      },
      {
        title: "Mosaïques enregistrées",
        items: [
          "« Enregistrer… » mémorise la sélection sous un nom ; elle apparaît en haut de la page avec « Ouvrir », « Charger dans la sélection » et suppression.",
          "Les mosaïques sont aussi ouvrables depuis la page Hôtes (menu d'un dossier ou bouton de sélection).",
        ],
      },
    ],
  },

  mass: {
    title: "Actions de masse",
    intro: "Exécute une action sur plusieurs hôtes à la fois (SSH ou WinRM) : commandes, scripts, playbooks, transferts, Windows Update, scripts réseau. Les résultats s'affichent hôte par hôte.",
    sections: [
      {
        title: "Choisir les cibles",
        items: [
          "Le panneau de gauche liste les cibles : ajoutez un hôte (nom, IP, tag), un dossier entier ou un #tag, ou arrivez avec la sélection faite dans Hôtes.",
          "Les hôtes qui ne sont ni SSH ni WinRM sont ignorés (signalés en orange).",
          "« Connexions simultanées » règle le parallélisme. « Arrêt après N échecs d'authentification » évite de verrouiller des comptes sur tout le parc quand un mot de passe est faux.",
          "« Accepter les clés d'hôte inconnues » autorise la première connexion sans confirmation ; une clé modifiée reste toujours bloquante.",
        ],
      },
      {
        title: "Déployer par vagues",
        items: [
          "Cochez « Déployer par vagues » : l'action démarre sur un petit groupe (canari, par exemple 5 %), puis 25 %, puis 100 % des cibles.",
          "Arrêt automatique si le taux d'échecs dépasse le seuil ; pause entre vagues, plage horaire (HH:MM-HH:MM) et enchaînement automatique réglables.",
          "Sans enchaînement automatique, le bouton « Vague suivante » lance la suite après vérification des résultats.",
        ],
      },
      {
        title: "Onglet Commande",
        items: [
          "Choisissez l'interpréteur (PowerShell 7, Windows PowerShell 5.1, batch cmd.exe, commande brute) et écrivez ou chargez un script (.ps1, .bat, .cmd, .sh).",
          "{{Nom}} dans un script : la valeur est demandée au lancement. « Simulation (-WhatIf) » ne concerne que les cmdlets PowerShell qui gèrent -WhatIf ; un exécutable lancé par le script agit réellement.",
          "Mes modèles : enregistrez, mettez à jour, renommez ou supprimez un modèle ; importez ou exportez-les en JSON (signature facultative avec une clé du coffre, vérifiée à l'import).",
          "La roue dentée de la barre d'onglets masque des onglets et crée des boutons personnels qui chargent (ou lancent) un modèle.",
          "Une confirmation est demandée avant l'exécution ; sur un hôte de production, une commande dangereuse exige une confirmation renforcée.",
        ],
      },
      {
        title: "Autres onglets",
        items: [
          "Playbook : suite d'étapes sur la même connexion, avec « seulement si l'étape précédente a réussi », arrêt en cas d'échec et délai par étape. Les playbooks s'enregistrent.",
          "Session utilisateur (Windows) : lance une application, un programme, une commande ou un fichier/URL dans la session de l'utilisateur connecté, via une tâche planifiée éphémère. Compte administrateur requis.",
          "Transfert : envoie un fichier ou un dossier vers un dossier distant de chaque hôte. Windows Update : recherche seule, ou installation avec redémarrage automatique facultatif (préavis de 2 minutes).",
          "Réveil : Wake-on-LAN vers l'adresse MAC de chaque fiche, attente de la réponse puis action éventuelle (commande, recherche ou installation de mises à jour).",
          "CLI réseau : envoie les lignes comme dans un terminal en attendant l'invite entre chaque ligne (utile pour les Cisco SG). Configurations : sauvegarde de « show running-config », versions, comparaison et export.",
          "Clés SSH (SSH uniquement) : déployer, auditer ou révoquer une clé du coffre dans les fichiers authorized_keys. Rien n'est désactivé automatiquement.",
          "Historique : toutes les actions déjà exécutées, filtrables par hôte ; cliquez sur une ligne pour voir la sortie.",
        ],
      },
      {
        title: "Résultats",
        items: [
          "Chaque ligne passe par attente, en cours, OK, échec ou annulé ; cliquez dessus pour lire la sortie et copier. « Annuler » arrête le travail en cours.",
          "« Sélectionner les échecs » ne garde que les hôtes en échec pour relancer. « CSV » exporte les résultats par hôte.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Coffre verrouillé : ShellDeck propose de le déverrouiller avant de lancer l'action.",
          "« Authentification refusée » sur un Cisco, Stormshield ou équipement réseau : vérifiez le type de machine de l'hôte et l'option « keyboard-interactive en masse ».",
          "Clé d'hôte inconnue : cochez « Accepter les clés d'hôte inconnues », ou connectez-vous d'abord en terminal pour valider l'empreinte.",
        ],
      },
    ],
  },

  network: {
    title: "Réseau",
    intro: "Balayage d'une plage d'adresses pour découvrir les machines qui répondent : noms, adresse MAC, constructeur, services et estimation du type. À utiliser uniquement sur des réseaux dont vous êtes responsable.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "Saisissez une plage CIDR (ex. 192.168.1.0/24) ou choisissez un de vos réseaux locaux, puis « Balayer ». /20 maximum ; une confirmation est demandée à la première analyse d'une plage, renforcée hors réseaux privés.",
          "« Ports à vérifier » (ex. 22,3389,8000-8010) sont testés sur chaque machine pendant le balayage.",
          "Mode continu : relance le balayage à intervalle réglable et signale les machines nouvelles ou disparues dans « Changements détectés ».",
          "« Options » : délai ICMP, parallélisme, sonde TCP quand le ping est filtré, détection des services et résolution DNS/NetBIOS.",
        ],
      },
      {
        title: "Lire les résultats",
        items: [
          "Le tableau donne IP, nom, MAC, constructeur, TTL, latence, ports ouverts et type estimé ; survolez le type pour voir les raisons de l'estimation.",
          "La MAC et le constructeur ne sont visibles que sur le même réseau local que ce poste. Un ×N à côté d'une MAC signale un proxy ARP, un routeur ou une machine à plusieurs adresses.",
          "Corrigez un type avec le crayon : la correction est mémorisée par adresse MAC et par constructeur, et reprise aux balayages suivants.",
          "« Exporter CSV/JSON » enregistre le résultat.",
        ],
      },
      {
        title: "Inventaire et ports",
        items: [
          "Le + d'une ligne ajoute la machine à l'inventaire. « Comparer » signale les appareils inconnus, les changements de MAC (matériel remplacé, conflit d'adresse ou usurpation ARP) et les hôtes absents du balayage.",
          "Scan de ports TCP : choisissez un préréglage ou une liste, avec bannières en option. Le scan est de type « connect », sans droits particuliers.",
          "« Enregistrer ces ports comme référence » mémorise les ports attendus d'un hôte ; les scans suivants signalent les nouveaux ports ouverts et les ports attendus fermés.",
          "Base constructeurs (OUI) : déjà incluse ; importez une version récente du fichier IEEE ou le fichier manuf de Wireshark seulement si des constructeurs récents manquent.",
        ],
      },
    ],
  },

  tunnels: {
    title: "Tunnels",
    intro: "Tunnels SSH locaux (-L) indépendants des terminaux, pour atteindre l'interface web d'un équipement, une base de données ou un Bureau à distance derrière un serveur de rebond.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "Donnez un nom, choisissez le serveur SSH de rebond, la destination vue du serveur et son port ; le port local peut rester vide (choisi automatiquement).",
          "« Démarrer » ouvre le tunnel ; « Enregistrer » le garde dans la liste des tunnels enregistrés pour le relancer d'un clic.",
        ],
      },
      {
        title: "Utiliser un tunnel",
        items: [
          "Un tunnel actif écoute sur 127.0.0.1:port local : « Copier l'adresse » la place dans le presse-papiers, puis collez-la dans le navigateur ou le client.",
          "L'écoute est limitée à cet ordinateur. « Arrêter » ferme le tunnel.",
          "Pour un tunnel lié à une session terminal, utilisez plutôt les redirections de ports de la fiche hôte.",
        ],
      },
    ],
  },

  status: {
    title: "Statut",
    intro: "Surveillance continue de vos services tant que ShellDeck est ouvert : qui répond, depuis quand, disponibilité et alertes. Une notification Windows signale une panne ou un retour.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "« Nouveau contrôle » : choisissez le type (ping, port TCP, HTTP/HTTPS, expiration de certificat TLS, résolution DNS, bannière SSH), la cible ou un hôte de l'inventaire.",
          "« Tester » essaie le contrôle avant de l'enregistrer. Le bandeau en haut résume le nombre de services en panne ou en avertissement.",
        ],
      },
      {
        title: "Régler un contrôle",
        items: [
          "Intervalle, délai maximal, nombre d'échecs avant « en panne » et de succès avant le retour évitent les fausses alertes.",
          "HTTP : code attendu, texte attendu facultatif, et option pour accepter un certificat auto-signé. Certificat TLS : alerte N jours avant l'expiration.",
          "Fenêtre de maintenance (HH:MM-HH:MM) : pas d'alerte pendant ce créneau. Le groupe sert à regrouper les tuiles.",
        ],
      },
      {
        title: "Lire et agir",
        items: [
          "Les tuiles en panne remontent en premier. Chaque tuile affiche le dernier message, la courbe de latence et la disponibilité sur 24 h, 7 j et 30 j.",
          "« Acquitter » signale que la panne est prise en charge. Les boutons de la tuile vérifient maintenant, modifient ou suppriment (avec son historique).",
          "« Plein écran » affiche un mur d'écrans (Échap pour quitter). « CSV » et « Page HTML » exportent l'état.",
          "Dans Mosaïque, une tuile de statut peut être ajoutée comme panneau.",
        ],
      },
    ],
  },

  fleet: {
    title: "Parc",
    intro: "Inventaire matériel et système collecté sur vos postes : système, modèle, processeur et mémoire, disques, durée d'activité, BitLocker et antivirus.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "« Collecter tout le parc » (ou « la sélection ») lance une collecte sur les hôtes SSH ou WinRM ; « Collecter les N manquants » ne traite que ceux jamais collectés.",
          "La collecte est une action de masse : le suivi s'affiche dans la page Actions de masse, puis le tableau se met à jour.",
        ],
      },
      {
        title: "Lire le tableau",
        items: [
          "Cliquez sur un titre de colonne pour trier (hôte, système, espace libre, durée d'activité, date de collecte). Le filtre cherche dans le nom, le système, le modèle, le numéro de série et l'utilisateur.",
          "Cliquez sur une ligne pour le détail : processeur, dernier correctif, version OpenSSH, tous les disques, champs personnalisés et lien de documentation de la fiche.",
          "Un disque presque plein ou un poste allumé depuis plus de 30 jours est mis en évidence.",
          "« CSV » exporte l'inventaire.",
        ],
      },
      {
        title: "À savoir",
        items: [
          "Sous Windows la collecte utilise PowerShell ; sous Linux, des commandes de base : certaines colonnes peuvent rester vides.",
        ],
      },
    ],
  },

  audit: {
    title: "Audit",
    intro: "Journal d'audit chaîné des opérations sensibles, et relecture des sessions de terminal enregistrées.",
    sections: [
      {
        title: "Journal d'audit",
        items: [
          "Sont journalisés : ouvertures de session, actions de masse, sauvegardes et restaurations, suppressions d'hôtes et d'entrées du coffre. Les secrets reconnus sont masqués.",
          "Chaque entrée contient l'empreinte SHA-256 de la précédente : toute ligne modifiée, supprimée ou insérée casse la chaîne, et l'indicateur en haut passe à « Chaîne rompue ».",
          "Filtrez par texte, puis « Exporter… » en JSON ; choisissez une clé du coffre pour signer l'export (SSHSIG).",
        ],
      },
      {
        title: "Sessions enregistrées",
        items: [
          "L'enregistrement s'active dans Paramètres. Seule la sortie du terminal est enregistrée, jamais la frappe ; un secret affiché à l'écran l'est aussi.",
          "« Relire » rejoue la session avec pause, reprise, rejeu et vitesse de ×0,5 à ×16 ; les silences de plus de 2 secondes sont raccourcis.",
          "La poubelle supprime définitivement un enregistrement. Le badge « ● REC » signale une session enregistrée.",
        ],
      },
      {
        title: "Différence avec l'historique",
        items: [
          "L'historique des actions de masse (onglet Historique) est un simple journal de suivi, non protégé contre la modification ; seul ce journal d'audit est chaîné.",
        ],
      },
    ],
  },

  vault: {
    title: "Coffre",
    intro: "Stockage chiffré de vos clés privées SSH et mots de passe. Les hôtes y font référence : aucun secret n'est écrit en clair sur le disque.",
    sections: [
      {
        title: "Démarrer",
        items: [
          "Premier lancement : « Créer le coffre » avec un mot de passe maître d'au moins 10 caractères. Il n'est stocké nulle part : en cas de perte, le contenu est irrécupérable.",
          "Ajoutez des entrées : importer un fichier de clé, coller une clé, générer une clé ed25519 (puis copier la clé publique vers les postes) ou ajouter un mot de passe.",
          "Les dossiers du coffre rangent les entrées ; « Hôtes » indique combien d'hôtes utilisent chacune. Dans la fiche d'un hôte, un dossier peut être proposé en entier pour le collage de mots de passe.",
        ],
      },
      {
        title: "Mots de passe",
        items: [
          "L'œil affiche un mot de passe (l'affichage est journalisé et se masque après 20 secondes). Il faut ressaisir le mot de passe maître, valable ensuite 2 minutes.",
          "Le crayon modifie l'utilisateur ou le mot de passe ; laisser le champ vide conserve l'ancien mot de passe.",
        ],
      },
      {
        title: "Sécurité et sauvegarde",
        items: [
          "Verrouillage automatique après inactivité (durée réglable dans Paramètres) ; « Verrouiller » le fait tout de suite. L'option « Verrouiller aussi l'interface » ajoute un écran de verrouillage.",
          "« Mot de passe maître… » le change. « Exporter » crée une sauvegarde chiffrée avec un mot de passe dédié ; « Restaurer » ajoute ses entrées sans toucher aux existantes.",
          "Supprimer une entrée est irréversible : les hôtes qui la référencent ne pourront plus l'utiliser.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Coffre verrouillé : une fenêtre de déverrouillage s'ouvre quand un hôte a besoin d'un identifiant ; sinon, ouvrez cette page.",
          "Mot de passe maître oublié : le coffre est irrécupérable ; restaurez une sauvegarde d'export si vous en avez une.",
        ],
      },
    ],
  },

  knownHosts: {
    title: "Clés d'hôte",
    intro: "Empreintes des serveurs déjà vus : clés d'hôte SSH et certificats RDP. Une empreinte différente de celle enregistrée bloque la connexion, ce qui protège contre l'interception.",
    sections: [
      {
        title: "Fonctionnement",
        items: [
          "À la première connexion, ShellDeck affiche l'empreinte et demande de lui faire confiance ; elle est ensuite vérifiée à chaque connexion.",
          "Les entrées SSH sont de la forme hôte:port. Les certificats du Bureau à distance intégré sont enregistrés sous « rdp://hôte:port ».",
          "Si la clé change, la connexion est bloquée : remplacez-la uniquement en tapant REMPLACER, après avoir vérifié la nouvelle empreinte auprès du serveur.",
        ],
      },
      {
        title: "Gérer la liste",
        items: [
          "Filtrez par nom d'hôte, cochez des lignes (ou la case d'en-tête pour toute la liste filtrée) puis « Oublier » : l'empreinte devra être acceptée à nouveau.",
          "Oubliez une entrée après une réinstallation légitime d'un serveur, ou pour forcer une nouvelle vérification.",
        ],
      },
    ],
  },

  settings: {
    title: "Paramètres",
    intro: "Apparence, terminal, sécurité, journal, mises à jour, sauvegarde et restauration de toute la configuration.",
    sections: [
      {
        title: "Apparence et terminal",
        items: [
          "Thème sombre ou clair, langue (français ou anglais) et taille de police du terminal.",
          "Copier automatiquement la sélection (clic droit = coller) ; rouvrir les onglets au démarrage, sans reconnexion (Entrée pour se connecter).",
          "Raccourci « Coller un mot de passe du coffre » : cliquez sur le bouton puis pressez la combinaison (avec Ctrl, Alt ou une touche F) ; Échap annule, la flèche rétablit Ctrl+Maj+P.",
          "Coloration des lignes : expressions régulières insensibles à la casse avec une couleur ; une expression invalide est signalée.",
          "Extraits de commandes : proposés par Ctrl+K dans un terminal, par type de machine ou par hôte. Pas de mot de passe ici : utilisez le coffre.",
        ],
      },
      {
        title: "Sécurité et journaux",
        items: [
          "Verrouillage automatique du coffre après N minutes d'inactivité (0 = jamais) ; l'option de verrouillage de l'interface demande le mot de passe maître.",
          "Journal des actions : sortie des commandes (8 Ko maximum par hôte) et masquage des secrets reconnus. C'est un journal de suivi, stocké en clair dans le dossier de données.",
          "Enregistrement des sessions : écrit dans des fichiers asciicast tout ce qui s'affiche dans les nouveaux terminaux, secrets affichés compris ; relecture dans Audit.",
        ],
      },
      {
        title: "Exécution",
        items: [
          "Actions de masse : nombre maximal de connexions simultanées.",
          "État des hôtes : fréquence de vérification des pastilles (0 = désactivé) et délai par sonde.",
          "Encodage des sorties Windows : page de code OEM (automatique par défaut) pour afficher correctement les sorties de cmd.exe et des outils console qui ne sont pas en UTF-8.",
        ],
      },
      {
        title: "Mises à jour",
        items: [
          "Saisissez l'adresse HTTPS du fichier latest.json du serveur de mises à jour, puis « Vérifier » ; « Vérifier au démarrage » le fait automatiquement.",
          "L'installeur est signé : la signature est vérifiée avant installation. ShellDeck se ferme (sessions ouvertes comprises) puis redémarre.",
          "La version portable n'est pas mise à jour automatiquement : remplacez le dossier par la nouvelle version.",
        ],
      },
      {
        title: "Sauvegarde et restauration",
        items: [
          "Un seul fichier chiffré contient hôtes, dossiers, clés d'hôte, mosaïques, modèles, préférences et, en option, le coffre. Mot de passe d'au moins 10 caractères ; sans lui le fichier est illisible.",
          "Restaurer : choisissez le fichier, saisissez son mot de passe, puis « Fusionner » (ajoute et met à jour) ou « Remplacer » (remplace la configuration actuelle).",
          "Les changements sensibles sur des hôtes existants (adresse, port, rebond, identifiants…) sont listés et ne sont appliqués que si vous le cochez.",
          "Une ancienne sauvegarde (format 1) n'est pas protégée : ne la restaurez que si vous en connaissez la provenance.",
          "Sans coffre sur ce poste, le mot de passe de la sauvegarde devient le mot de passe maître du coffre restauré.",
        ],
      },
    ],
  },

  terminal: {
    title: "Terminal",
    intro: "Session interactive vers un hôte ou un shell local. Les onglets se divisent en panneaux, et plusieurs terminaux peuvent recevoir la même frappe.",
    sections: [
      {
        title: "Raccourcis",
        items: [
          "Ctrl+Maj+C copier, Ctrl+Maj+V coller (le clic droit colle aussi). Ctrl+Maj+F cherche dans l'historique du panneau (Entrée suivant, Maj+Entrée précédent, Échap ferme).",
          "Ctrl+Maj+P : menu des mots de passe du coffre à coller (raccourci réglable dans Paramètres). Ctrl+K : connexion rapide et extraits de commandes.",
          "Ctrl+Maj+K : recherche dans toutes les sessions ouvertes. Ctrl+Tab change d'onglet, Ctrl+Maj+W ferme l'onglet. F11 : plein écran d'une fenêtre détachée.",
        ],
      },
      {
        title: "Barre du panneau",
        items: [
          "Le menu « Actions » regroupe les mêmes fonctions que les icônes : mot de passe, diffusion, horodatage, capture, recherche, division, détachement.",
          "Diviser verticalement ou horizontalement crée un nouveau panneau ; la session des autres panneaux reste ouverte. L'icône « détacher » place le terminal dans sa propre fenêtre.",
          "L'horodatage préfixe chaque ligne de l'heure (hors éditeurs plein écran comme vim ou top).",
          "La capture écrit la sortie dans un fichier .log choisi ; le badge « ● CAPTURE » est visible tant qu'elle est active.",
        ],
      },
      {
        title: "Frappe synchronisée",
        items: [
          "Dès qu'un onglet a plusieurs panneaux, le bouton « Frappe synchronisée » envoie clavier et collage à tous les panneaux inclus.",
          "L'icône de diffusion d'un panneau l'exclut ou le réintègre ; « Tout réintégrer » les remet tous. Un collage en diffusion demande confirmation.",
        ],
      },
      {
        title: "Sécurité",
        items: [
          "Un collage de plusieurs lignes, de plus de 500 caractères ou en diffusion demande confirmation.",
          "Sur un hôte de production, une ligne dangereuse (shutdown, rm -rf…) exige une confirmation renforcée avant l'envoi d'Entrée.",
          "Coller un mot de passe du coffre sur Telnet ou TCP brut demande une confirmation explicite : il circule en clair.",
          "Badges d'avertissement : algorithmes anciens négociés, connexion SSH sans authentification, session enregistrée (● REC).",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Session fermée ou en erreur : appuyez sur Entrée dans le panneau pour reconnecter.",
          "Empreinte inconnue : vérifiez-la avant de l'accepter. Clé modifiée : la connexion est bloquée (voir Clés d'hôte).",
          "Coffre verrouillé : la fenêtre de déverrouillage s'ouvre quand l'hôte a un identifiant stocké.",
        ],
      },
    ],
  },

  sftp: {
    title: "SFTP",
    intro: "Transfert de fichiers entre ce poste (volet de gauche) et le serveur SSH (volet de droite).",
    sections: [
      {
        title: "Transférer",
        items: [
          "Sélectionnez un fichier ou un dossier, puis « Envoyer » ou « Télécharger » ; un double-clic sur un fichier le transfère, sur un dossier l'ouvre.",
          "Glissez des fichiers entre les deux volets, ou depuis l'explorateur Windows vers le volet distant.",
          "Le bandeau « Transferts » suit la progression (fichiers, octets) ; « Nettoyer » retire les transferts terminés.",
        ],
      },
      {
        title: "Naviguer et gérer",
        items: [
          "Chaque volet a un bouton « dossier parent », un champ de chemin (Entrée pour y aller) et actualiser ; la liste déroulante change de lecteur.",
          "Côté serveur : nouveau dossier, renommer, supprimer (définitif, avec confirmation).",
        ],
      },
      {
        title: "Sécurité",
        items: [
          "Les noms reçus du serveur sont filtrés (noms réservés Windows, séparateurs…) : les éléments ignorés sont comptés dans le transfert.",
          "Les liens et jonctions ne sont pas suivis, et le téléchargement est refusé dans les dossiers système.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Erreur de connexion SFTP : « Réessayer ». Vérifiez que le sous-système SFTP est activé sur le serveur SSH.",
        ],
      },
    ],
  },

  live: {
    title: "Supervision",
    intro: "Mesures en direct d'un hôte (processeur, mémoire, réseau, disques) et gestionnaire de tâches distant : processus et services, par SSH ou WinRM.",
    sections: [
      {
        title: "Lire l'écran",
        items: [
          "Les tuiles montrent processeur, mémoire, réseau, durée depuis le démarrage, utilisateur connecté et, sous Windows, redémarrage en attente et dernière mise à jour.",
          "Choisissez la fréquence de mesure (2, 5, 10 ou 30 s). La première mesure peut être lente ; les relevés lents (services, santé des disques…) arrivent à la deuxième.",
          "« Disques » montre l'espace libre et la santé ; la liste des services automatiques arrêtés propose « Démarrer ».",
        ],
      },
      {
        title: "Processus",
        items: [
          "Filtrez par nom, PID ou utilisateur ; cliquez sur un titre pour trier par nom, CPU ou mémoire. « Applications » (Windows) masque les processus système courants.",
          "La croix arrête un processus après confirmation : les données non enregistrées sont perdues.",
          "« Lancer une application » (Windows) ouvre un programme dans la session de l'utilisateur connecté.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "« Messages du poste » : les erreurs renvoyées par le script de mesure s'y affichent ; si rien n'arrive, la raison de l'arrêt est indiquée.",
          "« Reconnecter » relance la supervision. Un mot de passe manquant est demandé ; une clé d'hôte inconnue peut être validée comme pour un terminal.",
          "WinRM refusé : « Enable-PSRemoting -Force » sur le poste distant.",
        ],
      },
    ],
  },

  rdp: {
    title: "Bureau à distance",
    intro: "Client Bureau à distance intégré à ShellDeck : l'écran du poste Windows s'affiche dans un onglet, sans lancer mstsc.",
    sections: [
      {
        title: "Se connecter",
        items: [
          "Clic droit sur un hôte, « Bureau à distance » : un onglet s'ouvre et se connecte. La cible peut être redéfinie dans la fiche (champ « Cible RDP », nom[:port]).",
          "L'authentification NLA utilise l'utilisateur de l'hôte (DOMAINE\\utilisateur) et son mot de passe du coffre ; sans mot de passe associé, il est demandé.",
          "Au premier accès, l'empreinte du certificat du serveur est affichée : acceptez-la si vous faites confiance au réseau. Elle est ensuite vérifiée à chaque connexion (voir Clés d'hôte, entrées rdp://).",
          "La résolution suit la taille de l'onglet : redimensionner la fenêtre ajuste le bureau distant après une courte pause.",
        ],
      },
      {
        title: "Barre d'outils",
        items: [
          "Envoyer Ctrl+Alt+Suppr au poste distant.",
          "Taper le texte du presse-papiers : saisit le texte comme au clavier (4000 caractères maximum), utile quand le collage normal ne passe pas.",
          "Plein écran (Échap pour quitter) et Se déconnecter. Après une déconnexion, « Se reconnecter » apparaît.",
        ],
      },
      {
        title: "Clavier et souris",
        items: [
          "Les touches sont transmises par position physique : le poste distant applique sa propre disposition de clavier (AZERTY…).",
          "Cliquez dans l'écran pour lui donner le focus ; en quittant l'onglet, les touches maintenues sont relâchées.",
        ],
      },
      {
        title: "En cas de problème",
        items: [
          "Échec d'authentification : vérifiez l'utilisateur au format DOMAINE\\utilisateur et le mot de passe du coffre ; déverrouillez le coffre si besoin.",
          "Certificat changé : la connexion est bloquée ; si le changement est légitime, oubliez l'entrée rdp:// dans Clés d'hôte.",
          "Le client mstsc reste disponible dans le menu de l'hôte (« Bureau à distance (mstsc) »).",
        ],
      },
    ],
  },
};
