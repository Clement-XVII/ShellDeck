//! Import depuis d'autres outils (F12) : `~/.ssh/config`, `known_hosts`, PuTTY (registre),
//! MobaXterm (`MobaXterm.ini`), mRemoteNG (`confCons.xml`).
//!
//! Les mots de passe éventuellement présents dans ces sources ne sont **jamais** importés :
//! l'aperçu signale seulement leur présence pour que l'utilisateur les range dans le coffre.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::inventory::Inventory;
use crate::model::{Folder, Host, Protocol};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImportedHost {
    pub name: String,
    pub address: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub protocol: Protocol,
    /// Dossier d'origine (« A / B »), vide à la racine.
    pub folder: String,
    /// Nom de l'hôte de rebond (ProxyJump), résolu à l'import.
    pub jump: Option<String>,
    /// Un mot de passe figure dans la source (non importé).
    pub has_password: bool,
}

fn host(name: &str, address: &str) -> ImportedHost {
    ImportedHost {
        name: name.trim().to_string(),
        address: address.trim().to_string(),
        port: None,
        username: None,
        protocol: Protocol::Ssh,
        folder: String::new(),
        jump: None,
        has_password: false,
    }
}

// ───────────────────────────── ~/.ssh/config ─────────────────────────────

/// Blocs `Host` sans joker ; `HostName`, `Port`, `User`, `ProxyJump` (premier saut).
pub fn parse_ssh_config(text: &str) -> Vec<ImportedHost> {
    let mut out: Vec<ImportedHost> = Vec::new();
    let mut current: Vec<ImportedHost> = Vec::new();
    let flush = |cur: &mut Vec<ImportedHost>, out: &mut Vec<ImportedHost>| {
        for mut h in cur.drain(..) {
            if h.address.is_empty() {
                h.address = h.name.clone();
            }
            out.push(h);
        }
    };
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().trim_start_matches('=').trim().trim_matches('"').to_string()),
            None => continue,
        };
        match k.as_str() {
            "host" => {
                flush(&mut current, &mut out);
                for pat in v.split_whitespace() {
                    if !pat.contains(['*', '?', '!']) {
                        let mut h = host(pat, "");
                        h.folder = "ssh_config".into();
                        current.push(h);
                    }
                }
            }
            "match" => flush(&mut current, &mut out),
            "hostname" => current.iter_mut().for_each(|h| h.address = v.clone()),
            "port" => current.iter_mut().for_each(|h| h.port = v.parse().ok()),
            "user" => current.iter_mut().for_each(|h| h.username = Some(v.clone())),
            "proxyjump" if v != "none" => {
                let first = v.split(',').next().unwrap_or("").to_string();
                let name = first.rsplit('@').next().unwrap_or(&first).split(':').next().unwrap_or("").to_string();
                current.iter_mut().for_each(|h| h.jump = Some(name.clone()));
            }
            _ => {}
        }
    }
    flush(&mut current, &mut out);
    out
}

// ───────────────────────────── known_hosts ─────────────────────────────

/// Entrée de `known_hosts` convertie au format de ShellDeck (`adresse:port`).
#[derive(Debug, Clone, PartialEq)]
pub struct KnownEntry {
    pub host_key: String,
    pub algorithm: String,
    pub key: String,
}

/// Renvoie les entrées lisibles et le nombre d'entrées hachées (`|1|…`, non convertibles).
pub fn parse_known_hosts(text: &str) -> (Vec<KnownEntry>, usize) {
    let mut out = Vec::new();
    let mut hashed = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(hosts), Some(alg), Some(b64)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if hosts.starts_with("|1|") {
            hashed += 1;
            continue;
        }
        for h in hosts.split(',') {
            let (addr, port) = match h.strip_prefix('[').and_then(|r| r.split_once("]:")) {
                Some((a, p)) => (a.to_string(), p.parse::<u16>().unwrap_or(22)),
                None => (h.to_string(), 22),
            };
            out.push(KnownEntry { host_key: format!("{}:{port}", addr.to_lowercase()), algorithm: alg.into(), key: format!("{alg} {b64}") });
        }
    }
    (out, hashed)
}

// ───────────────────────────── PuTTY (sortie de `reg query … /s`) ─────────────────────────────

fn putty_unescape(s: &str) -> String {
    // PuTTY encode les noms de session en « %XX ».
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Analyse la sortie de `reg query HKCU\Software\SimonTatham\PuTTY\Sessions /s`.
pub fn parse_putty_reg(text: &str) -> Vec<ImportedHost> {
    let mut out = Vec::new();
    let mut cur: Option<ImportedHost> = None;
    for line in text.lines() {
        let l = line.trim_end();
        if l.starts_with("HKEY_") {
            if let Some(h) = cur.take().filter(|h| !h.address.is_empty()) {
                out.push(h);
            }
            if let Some(name) = l.rsplit('\\').next().filter(|_| l.contains("\\Sessions\\")) {
                let mut h = host(&putty_unescape(name), "");
                h.folder = "PuTTY".into();
                cur = Some(h);
            }
            continue;
        }
        let Some(h) = cur.as_mut() else { continue };
        let cols: Vec<&str> = l.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let value = l.split_once(cols[1]).map(|(_, r)| r.trim()).unwrap_or("");
        match cols[0] {
            "HostName" => h.address = value.to_string(),
            "UserName" if !value.is_empty() => h.username = Some(value.to_string()),
            "PortNumber" => h.port = u32::from_str_radix(value.trim_start_matches("0x"), 16).ok().map(|p| p as u16),
            "Protocol" => {
                h.protocol = match value {
                    "telnet" => Protocol::Telnet,
                    "winrm" => Protocol::Winrm,
                    "raw" => Protocol::Raw,
                    "serial" => Protocol::Serial,
                    _ => Protocol::Ssh,
                }
            }
            _ => {}
        }
    }
    if let Some(h) = cur.filter(|h| !h.address.is_empty()) {
        out.push(h);
    }
    out.retain(|h| h.name != "Default Settings");
    out
}

/// Lit les sessions PuTTY du registre de l'utilisateur courant (Windows).
pub fn read_putty() -> Result<Vec<ImportedHost>> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("reg")
            .args(["query", "HKCU\\Software\\SimonTatham\\PuTTY\\Sessions", "/s"])
            .creation_flags(0x0800_0000)
            .output()?;
        if !out.status.success() {
            return Ok(vec![]);
        }
        Ok(parse_putty_reg(&String::from_utf8_lossy(&out.stdout)))
    }
    #[cfg(not(windows))]
    Err(CoreError::Invalid("PuTTY : import depuis le registre Windows uniquement".into()))
}

// ───────────────────────────── MobaXterm.ini ─────────────────────────────

/// Sections `[Bookmarks]`, `[Bookmarks_N]` : `SubRep=dossier`, puis `nom=#<type>#…%hôte%port%utilisateur%…`.
pub fn parse_mobaxterm(text: &str) -> Vec<ImportedHost> {
    let mut out = Vec::new();
    let mut in_bm = false;
    let mut folder = String::new();
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_bm = l.to_ascii_lowercase().starts_with("[bookmarks");
            folder.clear();
            continue;
        }
        if !in_bm {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("SubRep") {
            folder = v.replace('\\', " / ");
            continue;
        }
        if k.eq_ignore_ascii_case("ImgNum") || !v.starts_with('#') {
            continue;
        }
        let head = v.split('%').next().unwrap_or("");
        let kind: u32 = head.trim_start_matches('#').split('#').next().and_then(|n| n.parse().ok()).unwrap_or(0);
        let f: Vec<&str> = v.split('%').collect();
        let protocol = match kind {
            109 => Protocol::Ssh,
            98 => Protocol::Telnet,
            131 => Protocol::Serial,
            _ => continue, // RDP, VNC, FTP… : non gérés
        };
        let mut h = host(k, f.get(1).copied().unwrap_or(""));
        h.protocol = protocol;
        h.port = f.get(2).and_then(|p| p.parse().ok());
        h.username = f.get(3).map(|u| u.to_string()).filter(|u| !u.is_empty());
        h.folder = if folder.is_empty() { "MobaXterm".into() } else { format!("MobaXterm / {folder}") };
        if !h.address.is_empty() || protocol == Protocol::Serial {
            out.push(h);
        }
    }
    out
}

// ───────────────────────────── mRemoteNG confCons.xml ─────────────────────────────

pub fn parse_mremoteng(xml: &str) -> Result<Vec<ImportedHost>> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| CoreError::Invalid(format!("XML mRemoteNG illisible : {e}")))?;
    let root = doc.root_element();
    if root.attribute("FullFileEncryption").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        return Err(CoreError::Invalid(
            "fichier mRemoteNG entièrement chiffré : exportez-le sans chiffrement complet (Fichier > Exporter) puis réessayez".into(),
        ));
    }
    let mut out = Vec::new();
    fn walk(n: roxmltree::Node, path: &mut Vec<String>, out: &mut Vec<ImportedHost>) {
        for c in n.children().filter(|c| c.has_tag_name("Node")) {
            let name = c.attribute("Name").unwrap_or("").to_string();
            if c.attribute("Type") == Some("Container") {
                path.push(name);
                walk(c, path, out);
                path.pop();
                continue;
            }
            let protocol = match c.attribute("Protocol").unwrap_or("") {
                "SSH1" | "SSH2" => Protocol::Ssh,
                "Telnet" => Protocol::Telnet,
                "RAW" => Protocol::Raw,
                _ => continue, // RDP, VNC, HTTP… : non gérés
            };
            let mut h = host(&name, c.attribute("Hostname").unwrap_or(""));
            h.protocol = protocol;
            h.port = c.attribute("Port").and_then(|p| p.parse().ok());
            h.username = c.attribute("Username").map(str::to_string).filter(|u| !u.is_empty());
            h.has_password = c.attribute("Password").is_some_and(|p| !p.is_empty());
            h.folder = std::iter::once("mRemoteNG".to_string()).chain(path.iter().cloned()).collect::<Vec<_>>().join(" / ");
            if !h.address.is_empty() {
                out.push(h);
            }
        }
    }
    walk(root, &mut Vec::new(), &mut out);
    Ok(out)
}

// ───────────────────────────── Application à l'inventaire ─────────────────────────────

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub added: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

/// Ajoute les hôtes sous `root_folder` (dossiers d'origine conservés), sans doublon (même
/// adresse, port et utilisateur), en résolvant les rebonds par nom.
pub fn apply(inv: &mut Inventory, hosts: &[ImportedHost], root_folder: &str) -> Result<ApplyReport> {
    let mut rep = ApplyReport::default();
    let key = |a: &str, p: Option<u16>, u: Option<&str>| format!("{}|{}|{}", a.to_lowercase(), p.unwrap_or(0), u.unwrap_or("").to_lowercase());
    let mut existing: HashSet<String> =
        inv.data.hosts.iter().map(|h| key(&h.address, h.port, h.username.as_deref())).collect();
    let root = if root_folder.trim().is_empty() {
        None
    } else {
        Some(inv.upsert_folder(Folder { id: Uuid::new_v4(), name: root_folder.trim().into(), parent_id: None })?.id)
    };
    let mut created: Vec<(String, Uuid)> = Vec::new();
    for ih in hosts {
        let k = key(&ih.address, ih.port, ih.username.as_deref());
        if existing.contains(&k) {
            rep.skipped += 1;
            continue;
        }
        let folder_id = if ih.folder.is_empty() { root } else { inv.ensure_folder_path(&ih.folder, root).or(root) };
        let h = Host {
            id: Uuid::new_v4(),
            folder_id,
            name: if ih.name.is_empty() { ih.address.clone() } else { ih.name.clone() },
            address: ih.address.clone(),
            protocol: ih.protocol,
            port: ih.port.filter(|p| Some(*p) != ih.protocol.default_port()),
            username: ih.username.clone(),
            key_id: None,
            password_id: None,
            paste_secret_ids: vec![],
            paste_folder_ids: vec![],
            mac: None,
            production: false,
            expected_ports: vec![],
            custom: Default::default(),
            doc_url: String::new(),
            web_url: String::new(),
            rdp_target: String::new(),
            icon: String::new(),
            order: None,
            machine_type: Default::default(),
            tags: vec!["importé".into()],
            favorite: false,
            notes: if ih.has_password { "Un mot de passe figurait dans la source : non importé, à ranger dans le coffre.".into() } else { String::new() },
            winrm: Default::default(),
            ssh: Default::default(),
            serial: Default::default(),
            term: Default::default(),
            files: Default::default(),
        };
        match inv.upsert_host(h) {
            Ok(h) => {
                existing.insert(k);
                created.push((ih.name.clone(), h.id));
                rep.added += 1;
            }
            Err(e) => rep.errors.push(format!("{} : {e}", ih.name)),
        }
    }
    // Rebonds (ProxyJump) résolus par nom parmi les hôtes importés puis l'inventaire.
    for ih in hosts.iter().filter(|h| h.jump.is_some()) {
        let Some((_, id)) = created.iter().find(|(n, _)| *n == ih.name) else { continue };
        let jname = ih.jump.as_deref().unwrap_or("");
        let jid = created
            .iter()
            .find(|(n, _)| n == jname)
            .map(|(_, i)| *i)
            .or_else(|| inv.data.hosts.iter().find(|h| h.name == jname || h.address == jname).map(|h| h.id));
        if let (Some(jid), Ok(h)) = (jid, inv.host(*id).cloned()) {
            let mut h = h;
            h.ssh.jump_host_id = Some(jid);
            let _ = inv.upsert_host(h);
        }
    }
    Ok(rep)
}

/// Texte d'un fichier importé : UTF-8, sinon Windows-1252 (MobaXterm.ini…).
pub fn decode_text(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => encoding_rs::WINDOWS_1252.decode(e.as_bytes()).0.into_owned(),
    }
}

/// `known_hosts` OpenSSH → entrées ShellDeck (empreinte SHA-256 calculée) ; renvoie aussi le
/// nombre d'entrées hachées et invalides.
pub fn known_hosts_map(text: &str) -> (std::collections::BTreeMap<String, crate::known_hosts::KnownHost>, usize, usize) {
    use russh::keys::{HashAlg, PublicKey};
    let (entries, hashed) = parse_known_hosts(text);
    let mut map = std::collections::BTreeMap::new();
    let mut invalid = 0;
    for e in entries {
        match PublicKey::from_openssh(&e.key) {
            Ok(k) => {
                map.insert(
                    e.host_key,
                    crate::known_hosts::KnownHost {
                        algorithm: e.algorithm,
                        fingerprint: k.fingerprint(HashAlg::Sha256).to_string(),
                        key: k.to_openssh().unwrap_or(e.key),
                        added: chrono::Utc::now(),
                    },
                );
            }
            Err(_) => invalid += 1,
        }
    }
    (map, hashed, invalid)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config() {
        let cfg = "Host *\n  ServerAliveInterval 30\nHost bastion\n  HostName 203.0.113.5\n  User admin\n  Port 2222\n\nHost web1 web2\n  HostName 10.0.0.10\n  ProxyJump admin@bastion:2222\n# commentaire\nHost sw-*\n  User cisco\n";
        let h = parse_ssh_config(cfg);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].name, "bastion");
        assert_eq!((h[0].address.as_str(), h[0].port, h[0].username.as_deref()), ("203.0.113.5", Some(2222), Some("admin")));
        assert_eq!(h[1].jump.as_deref(), Some("bastion"));
        assert_eq!(h[2].name, "web2");
    }

    #[test]
    fn known_hosts() {
        let t = "10.0.0.1,srv ssh-ed25519 AAAAC3Nza\n[10.0.0.2]:2222 ssh-rsa AAAAB3\n|1|abc=|def= ssh-ed25519 AAAA\n";
        let (e, hashed) = parse_known_hosts(t);
        assert_eq!(hashed, 1);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].host_key, "10.0.0.1:22");
        assert_eq!(e[2].host_key, "10.0.0.2:2222");
        assert_eq!(e[2].key, "ssh-rsa AAAAB3");
    }

    #[test]
    fn putty_registry() {
        let t = "\r\nHKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Switch%20coeur\r\n    HostName    REG_SZ    10.1.1.1\r\n    PortNumber    REG_DWORD    0x16\r\n    UserName    REG_SZ    cisco\r\n    Protocol    REG_SZ    ssh\r\n\r\nHKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Default%20Settings\r\n    HostName    REG_SZ    \r\n";
        let h = parse_putty_reg(t);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].name, "Switch coeur");
        assert_eq!((h[0].address.as_str(), h[0].port, h[0].username.as_deref()), ("10.1.1.1", Some(22), Some("cisco")));
    }

    #[test]
    fn mobaxterm_ini() {
        let t = "[Bookmarks]\nSubRep=\nImgNum=42\nsrv1= #109#0%192.168.1.10%22%root%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10\n[Bookmarks_1]\nSubRep=Réseau\\Switches\nImgNum=41\nsw1= #98#1%10.0.0.2%23%%%2%%%%%0%0%%1080%#MobaFont\nrdp1= #91#4%10.0.0.9%3389%admin%0%\n";
        let h = parse_mobaxterm(t);
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].address.as_str(), h[0].port, h[0].username.as_deref()), ("192.168.1.10", Some(22), Some("root")));
        assert_eq!(h[1].protocol, Protocol::Telnet);
        assert_eq!(h[1].folder, "MobaXterm / Réseau / Switches");
    }

    #[test]
    fn mremoteng_xml() {
        let x = r#"<?xml version="1.0"?><mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connexions" FullFileEncryption="false">
          <Node Name="Siège" Type="Container"><Node Name="SRV-01" Type="Connection" Protocol="SSH2" Hostname="10.0.0.1" Port="22" Username="admin" Password="xyz"/>
          <Node Name="RDP" Type="Connection" Protocol="RDP" Hostname="10.0.0.2" Port="3389"/></Node></mrng:Connections>"#;
        let h = parse_mremoteng(x).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].folder, "mRemoteNG / Siège");
        assert!(h[0].has_password);
        let enc = r#"<mrng:Connections xmlns:mrng="http://mremoteng.org" FullFileEncryption="true">xxx</mrng:Connections>"#;
        assert!(parse_mremoteng(enc).is_err());
    }

    #[test]
    fn apply_creates_folders_dedups_and_resolves_jumps() {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = Inventory::load(dir.path().join("i.json")).unwrap();
        let hosts = parse_ssh_config("Host bastion\n HostName 203.0.113.5\nHost web\n HostName 10.0.0.10\n ProxyJump bastion\n");
        let r = apply(&mut inv, &hosts, "Import").unwrap();
        assert_eq!(r.added, 2);
        let web = inv.data.hosts.iter().find(|h| h.name == "web").unwrap();
        let bastion = inv.data.hosts.iter().find(|h| h.name == "bastion").unwrap();
        assert_eq!(web.ssh.jump_host_id, Some(bastion.id));
        let r2 = apply(&mut inv, &hosts, "Import").unwrap();
        assert_eq!((r2.added, r2.skipped), (0, 2), "pas de doublon");
    }
}
