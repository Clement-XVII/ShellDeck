//! Explorateur SFTP : listing, création/suppression/renommage, transferts récursifs
//! avec progression.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh_sftp::client::SftpSession;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::local_fs::{sort_entries, FileEntry};
use crate::ssh::Connection;

pub(crate) const CHUNK: usize = 64 * 1024;

pub struct SftpConn {
    pub sftp: SftpSession,
    conn: Connection,
}

impl SftpConn {
    pub async fn open(conn: Connection) -> Result<Self> {
        let ch = conn.handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        let sftp = SftpSession::new(ch.into_stream()).await?;
        Ok(Self { sftp, conn })
    }

    pub async fn close(&self) {
        let _ = self.sftp.close().await;
        self.conn.disconnect().await;
    }
}

#[derive(Default)]
pub struct SftpManager {
    map: Mutex<HashMap<Uuid, Arc<SftpConn>>>,
}

impl SftpManager {
    pub fn insert(&self, id: Uuid, c: SftpConn) {
        self.map.lock().unwrap().insert(id, Arc::new(c));
    }
    pub fn get(&self, id: Uuid) -> Result<Arc<SftpConn>> {
        self.map
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("session SFTP {id}")))
    }
    pub fn remove(&self, id: Uuid) -> Option<Arc<SftpConn>> {
        self.map.lock().unwrap().remove(&id)
    }
    pub fn drain(&self) -> Vec<Arc<SftpConn>> {
        self.map.lock().unwrap().drain().map(|(_, v)| v).collect()
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub(crate) fn base_name(p: &str) -> String {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p).to_string()
}

pub async fn home(s: &SftpSession) -> Result<String> {
    Ok(s.canonicalize(".").await?)
}

/// Vrai pour un chemin SFTP de serveur Windows (OpenSSH Win32 : `/C:/Users/…`).
pub fn is_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':'
}

/// Points d'entrée du serveur distant : lecteurs (`/C:/`, `/D:/`…) sur Windows ; sinon racine,
/// dossier personnel et montages de `/mnt` et `/media`.
pub async fn roots(s: &SftpSession, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    if is_windows_path(home) {
        for l in b'A'..=b'Z' {
            let p = format!("/{}:/", l as char);
            let ok = tokio::time::timeout(std::time::Duration::from_secs(3), s.metadata(p.clone()))
                .await
                .is_ok_and(|r| r.is_ok());
            if ok {
                out.push(p);
            }
        }
        return out;
    }
    out.push("/".to_string());
    if home != "/" {
        out.push(home.to_string());
    }
    for base in ["/mnt", "/media"] {
        if let Ok(entries) = list(s, base).await {
            for e in entries.into_iter().filter(|e| e.is_dir) {
                // /media/<utilisateur>/<clé USB> : un niveau de plus.
                match list(s, &e.path).await {
                    Ok(sub) if base == "/media" && sub.iter().any(|x| x.is_dir) => {
                        out.extend(sub.into_iter().filter(|x| x.is_dir).map(|x| x.path))
                    }
                    _ => out.push(e.path),
                }
            }
        }
    }
    out
}

pub async fn list(s: &SftpSession, dir: &str) -> Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    for e in s.read_dir(dir).await? {
        let name = e.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let md = e.metadata();
        out.push(FileEntry {
            path: join(dir, &name),
            is_dir: e.file_type().is_dir(),
            size: md.size.unwrap_or(0),
            modified: md.mtime.map(u64::from),
            name,
        });
    }
    sort_entries(&mut out);
    Ok(out)
}

/// Profondeur maximale d'une arborescence parcourue (envoi, téléchargement, suppression).
pub(crate) const MAX_DEPTH: usize = 64;
/// Nombre maximal d'entrées d'une arborescence distante (protection contre un serveur hostile).
pub(crate) const MAX_ENTRIES: usize = 200_000;

pub async fn remove_recursive(s: &SftpSession, path: &str, is_dir: bool) -> Result<()> {
    let mut count = 0usize;
    remove_inner(s, path, is_dir, 0, &mut count).await
}

async fn remove_inner(s: &SftpSession, path: &str, is_dir: bool, depth: usize, count: &mut usize) -> Result<()> {
    *count += 1;
    if depth > MAX_DEPTH || *count > MAX_ENTRIES {
        return Err(CoreError::Invalid("arborescence trop profonde ou trop volumineuse : suppression interrompue".into()));
    }
    if !is_dir {
        s.remove_file(path).await?;
        return Ok(());
    }
    for e in Box::pin(list(s, path)).await? {
        Box::pin(remove_inner(s, &e.path, e.is_dir, depth + 1, count)).await?;
    }
    s.remove_dir(path).await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub file: String,
    pub file_bytes: u64,
    pub file_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub finished: bool,
    /// Entrées ignorées (nom dangereux pour le système local, lien symbolique…).
    pub skipped: Vec<String>,
}

pub(crate) struct Tracker<'a> {
    pub(crate) p: Progress,
    last: Instant,
    cb: &'a (dyn Fn(Progress) + Send + Sync),
}

impl<'a> Tracker<'a> {
    /// Suivi d'un transfert de `files_total` fichiers totalisant `bytes_total` octets
    /// (utilisé par les autres protocoles de fichiers, voir `remotefs`).
    pub(crate) fn new(cb: &'a (dyn Fn(Progress) + Send + Sync), bytes_total: u64, files_total: usize) -> Self {
        Tracker {
            p: Progress {
                file: String::new(),
                file_bytes: 0,
                file_total: 0,
                bytes_done: 0,
                bytes_total,
                files_done: 0,
                files_total,
                finished: false,
                skipped: Vec::new(),
            },
            last: Instant::now(),
            cb,
        }
    }

    /// `n` octets transférés pour le fichier courant.
    pub(crate) fn add(&mut self, n: u64) {
        self.p.file_bytes += n;
        self.p.bytes_done += n;
        self.tick(false);
    }

    pub(crate) fn tick(&mut self, force: bool) {
        if force || self.last.elapsed() >= Duration::from_millis(120) {
            self.last = Instant::now();
            (self.cb)(self.p.clone());
        }
    }
}

/// Nom de fichier reçu d'un serveur, utilisable sans risque comme composant de chemin local.
/// Refuse : vide, `.`, `..`, séparateurs (`/`, `\`), `:` (lecteur, flux NTFS), NUL et caractères de
/// contrôle, noms réservés Windows (CON, PRN, AUX, NUL, COM1-9, LPT1-9, avec ou sans extension),
/// noms finissant par un point ou une espace.
pub fn safe_local_component(name: &str) -> Option<&str> {
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
        return None;
    }
    if name.chars().any(|c| matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || c.is_control()) {
        return None;
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return None;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    (!reserved).then_some(name)
}

/// Chemin local d'une entrée distante (`rel` relatif, séparé par `/`), garanti sous `local_dir`.
pub fn safe_local_path(local_dir: &Path, rel: &str) -> Option<PathBuf> {
    let mut p = local_dir.to_path_buf();
    for c in rel.split('/') {
        p.push(safe_local_component(c)?);
    }
    let tail = p.strip_prefix(local_dir).ok()?;
    if !tail.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
        return None;
    }
    p.starts_with(local_dir).then_some(p)
}

/// Vrai si `path` ou l'un de ses parents sous `root` est un lien symbolique / point de jonction.
pub(crate) fn crosses_link(root: &Path, path: &Path) -> bool {
    let mut cur = path;
    while cur != root && cur.starts_with(root) {
        if std::fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    false
}

/// Inventaire d'un envoi local : (chemin local, chemin distant relatif, est_dossier, taille).
/// Les liens symboliques / points de réanalyse sont ignorés et la profondeur est bornée.
pub(crate) fn plan_local(root: &Path, rel: &str, out: &mut Vec<(PathBuf, String, bool, u64)>) -> Result<()> {
    plan_local_inner(root, rel, 0, out)
}

fn plan_local_inner(root: &Path, rel: &str, depth: usize, out: &mut Vec<(PathBuf, String, bool, u64)>) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(CoreError::Invalid(format!("arborescence locale trop profonde (> {MAX_DEPTH} niveaux)")));
    }
    let md = std::fs::symlink_metadata(root)?;
    if md.file_type().is_symlink() {
        return Ok(()); // lien ou jonction : non suivi
    }
    if md.is_dir() {
        out.push((root.to_path_buf(), rel.to_string(), true, 0));
        for e in std::fs::read_dir(root)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            plan_local_inner(&e.path(), &format!("{rel}/{name}"), depth + 1, out)?;
        }
    } else {
        out.push((root.to_path_buf(), rel.to_string(), false, md.len()));
    }
    Ok(())
}

/// Envoie un fichier ou un dossier local (récursivement) dans `remote_dir`.
pub async fn upload(
    s: &SftpSession,
    local: &Path,
    remote_dir: &str,
    cb: &(dyn Fn(Progress) + Send + Sync),
) -> Result<()> {
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| CoreError::Invalid("chemin local invalide".into()))?;
    let mut plan = Vec::new();
    plan_local(local, &name, &mut plan)?;
    let mut t = Tracker {
        p: Progress {
            file: String::new(),
            file_bytes: 0,
            file_total: 0,
            bytes_done: 0,
            bytes_total: plan.iter().map(|x| x.3).sum(),
            files_done: 0,
            files_total: plan.iter().filter(|x| !x.2).count(),
            finished: false,
            skipped: Vec::new(),
        },
        last: Instant::now(),
        cb,
    };
    let mut buf = vec![0u8; CHUNK];
    for (lpath, rel, is_dir, size) in plan {
        let rpath = join(remote_dir, &rel);
        if is_dir {
            if !s.try_exists(&rpath).await.unwrap_or(false) {
                s.create_dir(&rpath).await?;
            }
            continue;
        }
        t.p.file = rel.clone();
        t.p.file_bytes = 0;
        t.p.file_total = size;
        t.tick(true);
        let mut lf = tokio::fs::File::open(&lpath).await?;
        let mut rf = s.create(&rpath).await?;
        loop {
            let n = lf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            rf.write_all(&buf[..n]).await?;
            t.p.file_bytes += n as u64;
            t.p.bytes_done += n as u64;
            t.tick(false);
        }
        rf.shutdown().await?;
        t.p.files_done += 1;
    }
    t.p.finished = true;
    t.tick(true);
    Ok(())
}

async fn plan_remote(
    s: &SftpSession,
    path: &str,
    rel: &str,
    is_dir: bool,
    size: u64,
    out: &mut Vec<(String, String, bool, u64)>,
) -> Result<()> {
    plan_remote_inner(s, path, rel, is_dir, size, 0, out).await
}

async fn plan_remote_inner(
    s: &SftpSession,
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
        for e in list(s, path).await? {
            Box::pin(plan_remote_inner(s, &e.path, &format!("{rel}/{}", e.name), e.is_dir, e.size, depth + 1, out)).await?;
        }
    }
    Ok(())
}

/// Télécharge un fichier ou dossier distant (récursivement) dans `local_dir`.
/// Les noms dangereux pour le système local et les destinations qui traversent un lien sont
/// ignorés (listés dans `Progress::skipped`) ; rien n'est jamais écrit hors de `local_dir`.
pub async fn download(
    s: &SftpSession,
    remote: &str,
    is_dir: bool,
    local_dir: &Path,
    cb: &(dyn Fn(Progress) + Send + Sync),
) -> Result<()> {
    let size = if is_dir { 0 } else { s.metadata(remote).await?.size.unwrap_or(0) };
    let mut plan = Vec::new();
    plan_remote(s, remote, &base_name(remote), is_dir, size, &mut plan).await?;
    let mut t = Tracker {
        p: Progress {
            file: String::new(),
            file_bytes: 0,
            file_total: 0,
            bytes_done: 0,
            bytes_total: plan.iter().map(|x| x.3).sum(),
            files_done: 0,
            files_total: plan.iter().filter(|x| !x.2).count(),
            finished: false,
            skipped: Vec::new(),
        },
        last: Instant::now(),
        cb,
    };
    let mut buf = vec![0u8; CHUNK];
    // Dossiers refusés : leur contenu est ignoré sans être listé entrée par entrée.
    let mut skipped_dirs: Vec<String> = Vec::new();
    for (rpath, rel, is_dir, size) in plan {
        if skipped_dirs.iter().any(|d| rel.starts_with(&format!("{d}/"))) {
            continue;
        }
        let lpath = match safe_local_path(local_dir, &rel) {
            Some(p) if !crosses_link(local_dir, &p) => p,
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
        let mut rf = s.open(&rpath).await?;
        let mut lf = tokio::fs::File::create(&lpath).await?;
        loop {
            let n = rf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            lf.write_all(&buf[..n]).await?;
            t.p.file_bytes += n as u64;
            t.p.bytes_done += n as u64;
            t.tick(false);
        }
        lf.flush().await?;
        t.p.files_done += 1;
    }
    t.p.finished = true;
    t.tick(true);
    Ok(())
}

/// Accès uniforme (`remotefs::RemoteFs`) : délègue aux fonctions SFTP ci-dessus.
#[async_trait::async_trait]
impl crate::remotefs::RemoteFs for SftpConn {
    async fn home(&self) -> Result<String> {
        home(&self.sftp).await
    }
    async fn roots(&self) -> Vec<String> {
        match home(&self.sftp).await {
            Ok(h) => roots(&self.sftp, &h).await,
            Err(_) => vec!["/".to_string()],
        }
    }
    async fn list(&self, dir: &str) -> Result<Vec<FileEntry>> {
        list(&self.sftp, dir).await
    }
    async fn mkdir(&self, path: &str) -> Result<()> {
        Ok(self.sftp.create_dir(path).await?)
    }
    async fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        remove_recursive(&self.sftp, path, is_dir).await
    }
    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        Ok(self.sftp.rename(from, to).await?)
    }
    async fn upload(&self, local: &Path, remote_dir: &str, cb: &(dyn Fn(Progress) + Send + Sync)) -> Result<()> {
        upload(&self.sftp, local, remote_dir, cb).await
    }
    async fn download(
        &self,
        remote: &str,
        is_dir: bool,
        local_dir: &Path,
        cb: &(dyn Fn(Progress) + Send + Sync),
    ) -> Result<()> {
        download(&self.sftp, remote, is_dir, local_dir, cb).await
    }
    async fn close(&self) {
        SftpConn::close(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dangerous_local_names() {
        for bad in ["..\\..\\x", "C:\\x", "a:b", "\\\\srv\\share\\x", "CON", "nul.txt", "Com1.log", "lpt9", "x.", "x ", "..", ".", "", "a\u{0}b", "f?.txt"] {
            assert!(safe_local_component(bad).is_none(), "« {bad} » aurait dû être refusé");
        }
        for ok in ["ok.txt", "CONFIG.SYS", "com10", "lpt0", "rapport final.pdf", ".bashrc", "consolidé.xlsx"] {
            assert_eq!(safe_local_component(ok), Some(ok), "« {ok} » aurait dû être accepté");
        }
    }

    #[test]
    fn local_paths_never_escape_destination() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert_eq!(safe_local_path(root, "dossier/ok.txt").unwrap(), root.join("dossier").join("ok.txt"));
        for bad in ["dossier/../../x", "..\\..\\x", "C:\\x", "dossier/C:\\Windows\\x", "dossier//x", "\\\\srv\\share\\x", "dossier/nul.txt"] {
            assert!(safe_local_path(root, bad).is_none(), "« {bad} » sort de la destination");
        }
    }

    #[cfg(windows)]
    #[test]
    fn destination_through_junction_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("jonction");
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            return; // mklink indisponible : test manuel
        }
        assert!(crosses_link(dir.path(), &link.join("x.txt")));
        assert!(!crosses_link(dir.path(), &dir.path().join("normal").join("x.txt")));
    }

    #[cfg(unix)]
    #[test]
    fn destination_through_symlink_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("lien")).unwrap();
        assert!(crosses_link(dir.path(), &dir.path().join("lien").join("x.txt")));
        assert!(!crosses_link(dir.path(), &dir.path().join("normal").join("x.txt")));
    }
}
