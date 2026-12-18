//! Modèle de données non secret (dossiers, hôtes). Les secrets vivent dans le coffre
//! et ne sont référencés ici que par identifiant.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Ssh,
    Telnet,
    Raw,
    Serial,
    /// PowerShell Remoting (WinRM), via le client WinRM de Windows.
    Winrm,
    /// Shell local (session uniquement, jamais un type d'hôte de l'inventaire).
    Local,
}

impl Protocol {
    pub fn default_port(self) -> Option<u16> {
        match self {
            Protocol::Ssh => Some(22),
            Protocol::Telnet => Some(23),
            Protocol::Winrm => Some(5985),
            Protocol::Raw | Protocol::Serial | Protocol::Local => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum MachineType {
    #[default]
    Unknown,
    Windows,
    Linux,
    Ubuntu,
    Debian,
    Cisco,
    Stormshield,
    Network,
    Serial,
}

/// Ce qui est ouvert sur le canal SSH une fois authentifié.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SshMode {
    /// Shell interactif classique (pty + shell).
    #[default]
    Shell,
    /// Commande distante avec pty (ex. `pwsh.exe -NoLogo` pour une console PowerShell 7).
    Command,
    /// Subsystem SSH brut (ex. `sftp`, `powershell`). Attention : le subsystem `powershell`
    /// parle le protocole PSRP, pas un terminal texte.
    Subsystem,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SshOptions {
    /// Hôte de rebond (doit lui-même être un hôte SSH de l'inventaire).
    pub jump_host_id: Option<Uuid>,
    pub mode: SshMode,
    pub command: Option<String>,
    pub subsystem: Option<String>,
    /// Intervalle de keep-alive en secondes (0/None = désactivé).
    pub keepalive_secs: Option<u32>,
    /// Valeur de TERM transmise au serveur (défaut : xterm-256color).
    pub term: Option<String>,
    /// Redirections de ports actives pendant la session interactive.
    pub forwards: Vec<PortForward>,
    /// Options au format OpenSSH (`-o HostKeyAlgorithms=+ssh-rsa`…), voir `ssh::options`.
    pub extra_options: String,
    /// Repli automatique sur les algorithmes anciens (group14-sha1, CBC, HMAC-SHA1) si la
    /// négociation échoue. Désactivé par défaut : l'utilisateur doit l'autoriser pour l'hôte.
    pub allow_legacy_fallback: bool,
    /// Autorise aussi les algorithmes très anciens lors du repli (group1-sha1, 3DES).
    pub allow_very_old_algorithms: bool,
    /// Actions de masse autorisées même si le serveur accepte la connexion sans
    /// authentification SSH (méthode « none », identification dans la console).
    pub allow_unauthenticated_exec: bool,
    /// Actions de masse : autoriser la méthode keyboard-interactive (risque de verrouillage
    /// de comptes sur tout le parc).
    pub mass_keyboard_interactive: bool,
    /// Identification « console » (Cisco SG…) : réponse unique aux invites `Username:` /
    /// `Password:` avec l'utilisateur et le mot de passe de l'hôte (SSH uniquement).
    pub cli_login: bool,
    /// Mot de passe du mode privilégié (`enable`) dans le coffre.
    pub enable_password_id: Option<uuid::Uuid>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ForwardKind {
    /// `-L` : port local → destination joignable depuis le serveur SSH.
    #[default]
    Local,
    /// `-D` : proxy SOCKS5 local.
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct PortForward {
    pub kind: ForwardKind,
    pub bind_address: Option<String>,
    pub bind_port: u16,
    pub dest_host: Option<String>,
    pub dest_port: Option<u16>,
    /// Écoute autorisée sur une adresse autre que la boucle locale (le tunnel devient
    /// accessible depuis le réseau).
    pub allow_non_loopback: bool,
}

/// Traduction de la touche Entrée pour les terminaux bruts (Telnet, TCP, série).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum EnterKey {
    #[default]
    Cr,
    Lf,
    Crlf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct TermOptions {
    /// Affiche localement les caractères tapés (équipements sans écho).
    pub local_echo: bool,
    pub enter: EnterKey,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Parity {
    #[default]
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FlowControl {
    #[default]
    None,
    Software,
    Hardware,
}

/// Options série (utilisées à partir de la phase 3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SerialOptions {
    pub port: Option<String>,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
    pub flow_control: FlowControl,
}

impl Default for SerialOptions {
    fn default() -> Self {
        Self {
            port: None,
            baud_rate: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow_control: FlowControl::None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
}

/// Réglages d'accès fichiers propres à l'hôte (explorateur SMB / FTPS / NFS, voir `remotefs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct FileAccess {
    /// Compte SMB (« DOMAINE\utilisateur ») ; None = utilisateur de la fiche, à défaut le compte Windows courant.
    pub smb_user: Option<String>,
    /// Port FTPS (défaut : 21 en TLS explicite « AUTH TLS », 990 en TLS implicite).
    pub ftps_port: Option<u16>,
    /// FTPS implicite (TLS dès l'ouverture de la connexion).
    pub ftps_implicit: bool,
    /// Export NFS à monter (ex. « /srv/data ») ; None = liste des exports via le protocole MOUNT.
    pub nfs_export: Option<String>,
    /// Identité AUTH_SYS présentée au serveur NFS. Défaut : uid / gid du processus sous Unix,
    /// 65534 / 65534 (nobody / nogroup) sous Windows.
    pub nfs_uid: Option<u32>,
    pub nfs_gid: Option<u32>,
}

impl FileAccess {
    /// Port FTPS effectif (21 en TLS explicite, 990 en TLS implicite, sauf réglage).
    pub fn effective_ftps_port(&self) -> u16 {
        self.ftps_port.unwrap_or(if self.ftps_implicit { 990 } else { 21 })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    pub id: Uuid,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    /// Clé SSH du coffre à utiliser (chemin principal).
    #[serde(default)]
    pub key_id: Option<Uuid>,
    /// Mot de passe du coffre utilisé en repli si la clé est refusée.
    #[serde(default)]
    pub password_id: Option<Uuid>,
    /// Mots de passe du coffre proposés en premier pour le collage dans le terminal
    /// (root, enable, sudo…).
    #[serde(default)]
    pub paste_secret_ids: Vec<Uuid>,
    /// Dossiers du coffre dont tous les mots de passe sont proposés en premier pour cet hôte.
    #[serde(default)]
    pub paste_folder_ids: Vec<Uuid>,
    #[serde(default)]
    pub machine_type: MachineType,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub notes: String,
    /// Adresse MAC (Wake-on-LAN).
    #[serde(default)]
    pub mac: Option<String>,
    /// Hôte de production : garde-fous sur les commandes dangereuses.
    #[serde(default)]
    pub production: bool,
    /// Ports ouverts attendus (référence pour la détection de dérive, F10).
    #[serde(default)]
    pub expected_ports: Vec<u16>,
    /// Champs personnalisés (emplacement, baie, garantie…) et lien de documentation (F9).
    #[serde(default)]
    pub custom: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub doc_url: String,
    /// Adresse de l'interface web si elle diffère de l'adresse de l'hôte (nom DNS, port,
    /// chemin) : « https://192.168.1.1:983 », « support.exemple.fr ».
    #[serde(default)]
    pub web_url: String,
    /// Cible du Bureau à distance si elle diffère de l'adresse : « nom[:port] ».
    #[serde(default)]
    pub rdp_target: String,
    /// Icône d'affichage (rôle : serveur, sauvegarde, imprimante…) ; vide = type de machine.
    #[serde(default)]
    pub icon: String,
    /// Position choisie par l'utilisateur dans son dossier (None = ordre alphabétique, après les hôtes classés).
    #[serde(default)]
    pub order: Option<u32>,
    #[serde(default)]
    pub ssh: SshOptions,
    /// Réglages WinRM (protocole « winrm »).
    #[serde(default)]
    pub winrm: crate::winrm::WinrmOptions,
    #[serde(default)]
    pub serial: SerialOptions,
    #[serde(default)]
    pub term: TermOptions,
    /// Accès fichiers SMB / FTPS / NFS (explorateur de fichiers, voir `remotefs`).
    #[serde(default)]
    pub files: FileAccess,
}

impl Host {
    pub fn effective_port(&self) -> u16 {
        let default = match self.protocol {
            Protocol::Winrm if self.winrm.https => Some(5986),
            p => p.default_port(),
        };
        self.port
            .or(default)
            .unwrap_or(22)
    }

    /// Clé utilisée dans `known_hosts` : `adresse:port` (adresse en minuscules).
    pub fn known_hosts_key(&self) -> String {
        format!("{}:{}", self.address.trim().to_lowercase(), self.effective_port())
    }
}

/// Profondeur maximale de la chaîne de rebonds examinée par [`is_production_chain`].
pub const MAX_JUMP_HOPS: usize = 5;

/// Vrai si l'hôte, ou un hôte de sa chaîne de rebonds (`ssh.jump_host_id`, au plus
/// [`MAX_JUMP_HOPS`] sauts), est marqué `production`. Échec fermé : un hôte inconnu, un rebond
/// introuvable, une boucle ou une chaîne trop longue comptent comme production (la confirmation
/// renforcée est alors exigée).
pub fn is_production_chain(inv: &crate::inventory::Inventory, host_id: Uuid) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut current = host_id;
    for _ in 0..=MAX_JUMP_HOPS {
        if !seen.insert(current) {
            return true;
        }
        let Ok(h) = inv.host(current) else { return true };
        if h.production {
            return true;
        }
        // Le rebond n'est utilisé que par les hôtes SSH (voir `ssh::build_chain`).
        match h.ssh.jump_host_id.filter(|_| h.protocol == Protocol::Ssh) {
            Some(next) => current = next,
            None => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;

    fn host(name: &str, production: bool, jump: Option<Uuid>) -> Host {
        let mut h: Host = serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(), "name": name, "address": format!("{name}.lab"),
        }))
        .unwrap();
        h.production = production;
        h.ssh.jump_host_id = jump;
        h
    }

    fn inv(hosts: Vec<Host>) -> (tempfile::TempDir, Inventory) {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = Inventory::load(dir.path().join("inventory.json")).unwrap();
        inv.data.hosts = hosts;
        (dir, inv)
    }

    #[test]
    fn direct_and_via_jump_host() {
        let prod = host("prod", true, None);
        let bastion = host("bastion", false, Some(prod.id));
        let lab = host("lab", false, None);
        let behind = host("behind", false, Some(bastion.id));
        let (ids, (_d, inv)) = ([prod.id, bastion.id, lab.id, behind.id], inv(vec![prod, bastion, lab, behind]));
        assert!(is_production_chain(&inv, ids[0]), "hôte de production direct");
        assert!(is_production_chain(&inv, ids[1]), "rebond de production");
        assert!(!is_production_chain(&inv, ids[2]));
        assert!(is_production_chain(&inv, ids[3]), "deux sauts jusqu'à la production");
    }

    #[test]
    fn non_ssh_hosts_ignore_jump() {
        let prod = host("prod", true, None);
        let mut telnet = host("sw", false, Some(prod.id));
        telnet.protocol = Protocol::Telnet;
        let (id, (_d, inv)) = (telnet.id, inv(vec![prod, telnet]));
        assert!(!is_production_chain(&inv, id));
    }

    #[test]
    fn cycles_missing_and_too_long_chains_fail_closed() {
        let mut a = host("a", false, None);
        let b = host("b", false, Some(a.id));
        a.ssh.jump_host_id = Some(b.id);
        let (ida, (_d, i)) = (a.id, inv(vec![a, b]));
        assert!(is_production_chain(&i, ida), "boucle : échec fermé, sans boucle infinie");
        assert!(is_production_chain(&i, Uuid::new_v4()), "hôte inconnu");
        let orphan = host("o", false, Some(Uuid::new_v4()));
        let (ido, (_d2, i2)) = (orphan.id, inv(vec![orphan]));
        assert!(is_production_chain(&i2, ido), "rebond introuvable");
        // Chaîne de 5 sauts non prod : acceptée ; 6 sauts : refusée (au-delà de la limite).
        let mut chain = vec![host("h0", false, None)];
        for n in 1..=6 {
            let prev = chain[n - 1].id;
            chain.push(host(&format!("h{n}"), false, Some(prev)));
        }
        let (ids, (_d3, i3)) = (chain.iter().map(|h| h.id).collect::<Vec<_>>(), inv(chain));
        assert!(!is_production_chain(&i3, ids[5]), "5 sauts");
        assert!(is_production_chain(&i3, ids[6]), "6 sauts : au-delà de la limite");
    }
}
