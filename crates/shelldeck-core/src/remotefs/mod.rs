//! Accès uniforme aux fichiers distants : SFTP, SMB, FTPS et NFS derrière un même trait
//! ([`RemoteFs`]) pour l'explorateur de fichiers.
//!
//! Tous les protocoles exposent des chemins virtuels de style POSIX (séparateur `/`) :
//! - SMB : `/` liste les partages, `/C$/Users/x` ↔ `\\hôte\C$\Users\x` ;
//! - NFS : `/` liste les exports, `/srv/data/sous-dossier` à l'intérieur d'un export ;
//! - FTPS : chemins du serveur tels quels.
//!
//! Les composants `..` / `.` et les séparateurs étrangers sont refusés, et les téléchargements
//! passent par [`crate::sftp::safe_local_path`] : rien n'est jamais écrit hors du dossier choisi.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{CoreError, Result};
use crate::local_fs::FileEntry;
use crate::sftp::{self, Progress, Tracker, MAX_DEPTH, MAX_ENTRIES};

pub use crate::known_hosts::KnownHosts;
pub use crate::model::FileAccess;
pub use crate::ssh::AcceptKey;

pub mod ftps;
pub mod nfs;
mod pathfs;
pub mod smb;

pub use ftps::open_ftps;
pub use nfs::open_nfs;
pub use smb::open_smb;

/// Délai maximal d'établissement d'une connexion (hôte injoignable → échec propre).
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileProto {
    Sftp,
    Smb,
    Ftps,
    Nfs,
}

/// Cible d'une session de fichiers. Le mot de passe est effacé de la mémoire à la destruction.
#[derive(Clone)]
pub struct FileTarget {
    /// Nom d'hôte ou adresse IP.
    pub address: String,
    /// « user » ou « DOMAINE\\user » ; None / vide = compte courant (SMB) / anonyme (FTPS).
    pub username: Option<String>,
    pub password: Option<String>,
    /// Réglages propres à l'hôte.
    pub access: FileAccess,
}

impl std::fmt::Debug for FileTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTarget")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("access", &self.access)
            .finish()
    }
}

impl Drop for FileTarget {
    fn drop(&mut self) {
        if let Some(p) = self.password.as_mut() {
            p.zeroize();
        }
    }
}

impl FileTarget {
    /// Nom d'utilisateur non vide, s'il y en a un.
    pub(crate) fn user(&self) -> Option<&str> {
        self.username.as_deref().map(str::trim).filter(|u| !u.is_empty())
    }
    /// Mot de passe non vide, s'il y en a un.
    pub(crate) fn pass(&self) -> Option<&str> {
        self.password.as_deref().filter(|p| !p.is_empty())
    }
    /// Adresse nettoyée (espaces, crochets IPv6).
    pub(crate) fn host(&self) -> String {
        self.address.trim().trim_start_matches('[').trim_end_matches(']').to_string()
    }
}

#[async_trait::async_trait]
pub trait RemoteFs: Send + Sync {
    /// Dossier de départ (chemin virtuel).
    async fn home(&self) -> Result<String>;
    /// Partages / exports / lecteurs, en chemins virtuels de dossiers terminés par `/`.
    async fn roots(&self) -> Vec<String>;
    /// Contenu d'un dossier, trié par `local_fs::sort_entries`.
    async fn list(&self, dir: &str) -> Result<Vec<FileEntry>>;
    async fn mkdir(&self, path: &str) -> Result<()>;
    /// Suppression (récursive pour un dossier).
    async fn remove(&self, path: &str, is_dir: bool) -> Result<()>;
    async fn rename(&self, from: &str, to: &str) -> Result<()>;
    /// Envoie un fichier ou un dossier local (récursivement) dans `remote_dir`.
    async fn upload(&self, local: &Path, remote_dir: &str, cb: &(dyn Fn(Progress) + Send + Sync)) -> Result<()>;
    /// Télécharge un fichier ou un dossier distant (récursivement) dans `local_dir`.
    async fn download(
        &self,
        remote: &str,
        is_dir: bool,
        local_dir: &Path,
        cb: &(dyn Fn(Progress) + Send + Sync),
    ) -> Result<()>;
    async fn close(&self);
}

/// Sessions de fichiers ouvertes (tous protocoles), indexées comme `SftpManager`.
#[derive(Default)]
pub struct FileManager {
    map: Mutex<HashMap<Uuid, Arc<dyn RemoteFs>>>,
}

impl FileManager {
    pub fn insert(&self, id: Uuid, c: Arc<dyn RemoteFs>) {
        self.map.lock().unwrap().insert(id, c);
    }
    pub fn get(&self, id: Uuid) -> Result<Arc<dyn RemoteFs>> {
        self.map
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("session de fichiers {id}")))
    }
    pub fn remove(&self, id: Uuid) -> Option<Arc<dyn RemoteFs>> {
        self.map.lock().unwrap().remove(&id)
    }
    pub fn drain(&self) -> Vec<Arc<dyn RemoteFs>> {
        self.map.lock().unwrap().drain().map(|(_, v)| v).collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Chemins virtuels
// ---------------------------------------------------------------------------------------------

/// Découpe un chemin virtuel en composants sûrs. Refuse `..`, `.`, les séparateurs Windows,
/// `:` (lecteur, flux NTFS), NUL et caractères de contrôle. Les `/` multiples sont ignorés.
pub fn split_virtual(path: &str) -> Result<Vec<&str>> {
    let mut out = Vec::new();
    for c in path.split('/') {
        if c.is_empty() {
            continue;
        }
        if c == ".." || c == "." || c.contains('\\') || c.contains(':') || c.chars().any(char::is_control) {
            return Err(CoreError::Invalid(format!("chemin refusé : « {path} »")));
        }
        out.push(c);
    }
    Ok(out)
}

/// Normalise un chemin virtuel : `/a/b` (sans `/` final, `/` pour la racine).
pub fn normalize_virtual(path: &str) -> Result<String> {
    let parts = split_virtual(path)?;
    Ok(format!("/{}", parts.join("/")))
}

/// Parent et nom final d'un chemin virtuel (`/a/b/c` → (`/a/b`, `c`)).
pub(crate) fn split_parent(path: &str) -> Result<(String, String)> {
    let mut parts = split_virtual(path)?;
    let name = parts
        .pop()
        .ok_or_else(|| CoreError::Invalid("la racine ne peut pas être modifiée".into()))?
        .to_string();
    Ok((format!("/{}", parts.join("/")), name))
}

// ---------------------------------------------------------------------------------------------
// Moteur de transfert commun (SMB, FTPS, NFS) : même logique et même progression que sftp.rs.
// ---------------------------------------------------------------------------------------------

/// Opérations élémentaires d'un protocole, sur des chemins virtuels déjà validés.
#[async_trait::async_trait]
pub(crate) trait Backend: Send + Sync {
    async fn list_dir(&self, dir: &str) -> Result<Vec<FileEntry>>;
    /// Crée le dossier s'il n'existe pas déjà.
    async fn ensure_dir(&self, path: &str) -> Result<()>;
    /// Supprime un fichier ou un dossier *vide*.
    async fn delete(&self, path: &str, is_dir: bool) -> Result<()>;
    /// Taille d'un fichier (0 si inconnue).
    async fn file_size(&self, path: &str) -> Result<u64>;
    /// Copie un fichier local vers `remote` (écrasé), en signalant la progression via `t.add`.
    async fn put_file(&self, local: &Path, remote: &str, t: &mut Tracker<'_>) -> Result<()>;
    /// Copie le fichier distant `remote` vers `local` (créé / écrasé), progression via `t.add`.
    async fn get_file(&self, remote: &str, local: &Path, t: &mut Tracker<'_>) -> Result<()>;
}

pub(crate) async fn remove_recursive(b: &dyn Backend, path: &str, is_dir: bool) -> Result<()> {
    let mut count = 0usize;
    remove_inner(b, path, is_dir, 0, &mut count).await
}

async fn remove_inner(b: &dyn Backend, path: &str, is_dir: bool, depth: usize, count: &mut usize) -> Result<()> {
    *count += 1;
    if depth > MAX_DEPTH || *count > MAX_ENTRIES {
        return Err(CoreError::Invalid("arborescence trop profonde ou trop volumineuse : suppression interrompue".into()));
    }
    if is_dir {
        for e in b.list_dir(path).await? {
            Box::pin(remove_inner(b, &e.path, e.is_dir, depth + 1, count)).await?;
        }
    }
    b.delete(path, is_dir).await
}

pub(crate) async fn upload(
    b: &dyn Backend,
    local: &Path,
    remote_dir: &str,
    cb: &(dyn Fn(Progress) + Send + Sync),
) -> Result<()> {
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| CoreError::Invalid("chemin local invalide".into()))?;
    let mut plan = Vec::new();
    sftp::plan_local(local, &name, &mut plan)?;
    let mut t = Tracker::new(cb, plan.iter().map(|x| x.3).sum(), plan.iter().filter(|x| !x.2).count());
    for (lpath, rel, is_dir, size) in plan {
        let rpath = sftp::join(remote_dir, &rel);
        // Nom local refusé côté distant (`..`, `:`…) : ignoré plutôt que d'écrire ailleurs.
        if split_virtual(&rpath).is_err() {
            t.p.skipped.push(rel);
            continue;
        }
        if is_dir {
            b.ensure_dir(&rpath).await?;
            continue;
        }
        t.p.file = rel.clone();
        t.p.file_bytes = 0;
        t.p.file_total = size;
        t.tick(true);
        b.put_file(&lpath, &rpath, &mut t).await?;
        t.p.files_done += 1;
    }
    t.p.finished = true;
    t.tick(true);
    Ok(())
}

async fn plan_remote(
    b: &dyn Backend,
    path: &str,
    rel: &str,
    is_dir: bool,
    size: u64,
    depth: usize,
    out: &mut Vec<(String, String, bool, u64)>,
) -> Result<()> {
    if depth > MAX_DEPTH || out.len() >= MAX_ENTRIES {
        return Err(CoreError::Invalid(format!(
            "arborescence distante trop profonde ou trop volumineuse (> {MAX_DEPTH} niveaux ou {MAX_ENTRIES} entrées)"
        )));
    }
    out.push((path.to_string(), rel.to_string(), is_dir, size));
    if is_dir {
        for e in b.list_dir(path).await? {
            Box::pin(plan_remote(b, &e.path, &format!("{rel}/{}", e.name), e.is_dir, e.size, depth + 1, out)).await?;
        }
    }
    Ok(())
}

pub(crate) async fn download(
    b: &dyn Backend,
    remote: &str,
    is_dir: bool,
    local_dir: &Path,
    cb: &(dyn Fn(Progress) + Send + Sync),
) -> Result<()> {
    let size = if is_dir { 0 } else { b.file_size(remote).await.unwrap_or(0) };
    let mut plan = Vec::new();
    plan_remote(b, remote, &sftp::base_name(remote), is_dir, size, 0, &mut plan).await?;
    let mut t = Tracker::new(cb, plan.iter().map(|x| x.3).sum(), plan.iter().filter(|x| !x.2).count());
    let mut skipped_dirs: Vec<String> = Vec::new();
    for (rpath, rel, is_dir, size) in plan {
        if skipped_dirs.iter().any(|d| rel.starts_with(&format!("{d}/"))) {
            continue;
        }
        let lpath: PathBuf = match sftp::safe_local_path(local_dir, &rel) {
            Some(p) if !sftp::crosses_link(local_dir, &p) => p,
            _ => {
                t.p.skipped.push(rel.clone());
                if is_dir {
                    skipped_dirs.push(rel);
                }
                continue;
            }
        };
        if is_dir {
            tokio::fs::create_dir_all(&lpath).await?;
            continue;
        }
        t.p.file = rel.clone();
        t.p.file_bytes = 0;
        t.p.file_total = size;
        t.tick(true);
        b.get_file(&rpath, &lpath, &mut t).await?;
        t.p.files_done += 1;
    }
    t.p.finished = true;
    t.tick(true);
    Ok(())
}

/// Résout un nom d'hôte (premier résultat, IPv4 de préférence) avec le délai de connexion.
pub(crate) async fn resolve(host: &str, port: u16) -> Result<std::net::SocketAddr> {
    let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| CoreError::Connect(format!("résolution de {host} : délai dépassé")))?
        .map_err(|e| CoreError::Connect(format!("résolution de {host} : {e}")))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| CoreError::Connect(format!("{host} : adresse introuvable")))
}

/// Connexion TCP avec délai (vérifie aussi qu'un port est joignable).
pub(crate) async fn tcp_connect(host: &str, port: u16) -> Result<tokio::net::TcpStream> {
    let addr = resolve(host, port).await?;
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        Err(_) => Err(CoreError::Connect(format!("{host}:{port} : délai de connexion dépassé"))),
        Ok(Err(e)) => Err(CoreError::Connect(format!("{host}:{port} : {e}"))),
        Ok(Ok(s)) => Ok(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_paths_refuse_escapes() {
        assert_eq!(split_virtual("/C$/Users//x/").unwrap(), vec!["C$", "Users", "x"]);
        assert_eq!(normalize_virtual("").unwrap(), "/");
        assert_eq!(normalize_virtual("//a//b/").unwrap(), "/a/b");
        for bad in ["/a/../b", "/..", "/a/./b", "/a\\b", "/C:/x", "/a/b\u{0}", "/a/\nb"] {
            assert!(split_virtual(bad).is_err(), "« {bad} » aurait dû être refusé");
        }
        assert_eq!(split_parent("/a/b/c").unwrap(), ("/a/b".to_string(), "c".to_string()));
        assert_eq!(split_parent("/a").unwrap(), ("/".to_string(), "a".to_string()));
        assert!(split_parent("/").is_err());
    }

    #[test]
    fn file_access_defaults_and_old_inventories() {
        // Hôte d'un inventaire antérieur : pas de champ « files ».
        let h: crate::model::Host = serde_json::from_value(serde_json::json!({
            "id": "6f1c1e8e-3c55-4a54-9a43-2f7d1f2b9c01",
            "name": "srv",
            "address": "10.0.0.1"
        }))
        .unwrap();
        assert_eq!(h.files, FileAccess::default());
        assert_eq!(h.files.effective_ftps_port(), 21);
        // Champs partiels, en camelCase.
        let a: FileAccess = serde_json::from_value(serde_json::json!({ "ftpsImplicit": true, "nfsUid": 1000 })).unwrap();
        assert!(a.ftps_implicit);
        assert_eq!(a.effective_ftps_port(), 990);
        assert_eq!(a.nfs_uid, Some(1000));
        assert_eq!(a.nfs_gid, None);
        let v = serde_json::to_value(&a).unwrap();
        assert!(v.get("nfsExport").is_some() && v.get("ftpsPort").is_some());
        assert_eq!(serde_json::to_value(FileProto::Ftps).unwrap(), "ftps");
    }

    /// Les commandes Tauri exigent des futures `Send`.
    #[test]
    fn open_futures_are_send() {
        fn require_send<F: std::future::Future + Send>(_: F) {}
        let dir = tempfile::tempdir().unwrap();
        let known = Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap());
        let t = FileTarget { address: "h".into(), username: None, password: None, access: FileAccess::default() };
        require_send(open_smb(t.clone()));
        require_send(open_nfs(t.clone()));
        require_send(open_ftps(t, &known, None));
    }

    #[test]
    fn target_debug_hides_password() {
        let t = FileTarget {
            address: "h".into(),
            username: Some("u".into()),
            password: Some("secret".into()),
            access: FileAccess::default(),
        };
        assert!(!format!("{t:?}").contains("secret"));
    }
}
