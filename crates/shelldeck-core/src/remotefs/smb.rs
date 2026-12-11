//! Explorateur SMB.
//!
//! - **Windows** : client SMB natif. Avec un mot de passe, une session est ouverte sur
//!   `\\hôte\IPC$` (`WNetAddConnection2W`, sans lettre de lecteur) puis fermée à la clôture ; sans
//!   nom d'utilisateur, le compte Windows courant est utilisé. Partages : `NetShareEnum` niveau 1
//!   (partages disque, y compris les partages administratifs `C$`, `D$`…). Les fichiers sont
//!   manipulés par chemins UNC.
//! - **Linux** : GVfs (`gio mount smb://hôte/partage`) puis accès sous
//!   `$XDG_RUNTIME_DIR/gvfs/smb-share:server=hôte,share=partage`. Partages listés par
//!   `smbclient -L` s'il est installé, sinon par `gio list smb://hôte/`. Nécessite le paquet
//!   `gvfs-backends` (et `gvfs-fuse` pour le dossier `gvfs`).
//!
//! Chemins virtuels : `/` liste les partages, `/C$/Users/x` ↔ `\\hôte\C$\Users\x`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::error::{CoreError, Result};
use crate::local_fs::{sort_entries, FileEntry};
use crate::sftp::{Progress, Tracker};

use super::{pathfs, split_parent, split_virtual, Backend, FileTarget, RemoteFs};

/// Port SMB (vérification de joignabilité avant toute authentification).
const SMB_PORT: u16 = 445;

// ---------------------------------------------------------------------------------------------
// Correspondance chemins virtuels ↔ UNC / GVfs (fonctions pures, testées sur toutes plateformes)
// ---------------------------------------------------------------------------------------------

/// Chemin UNC d'un chemin virtuel ; `None` pour la racine (liste des partages).
/// La racine d'un partage se termine par `\` (`\\hôte\C$\`).
pub fn virtual_to_unc(host: &str, vpath: &str) -> Result<Option<String>> {
    let parts = split_virtual(vpath)?;
    if host.is_empty() || host.contains(['\\', '/']) {
        return Err(CoreError::Invalid(format!("hôte SMB invalide : « {host} »")));
    }
    Ok(match parts.as_slice() {
        [] => None,
        [share] => Some(format!(r"\\{host}\{share}\")),
        [share, rest @ ..] => Some(format!(r"\\{host}\{share}\{}", rest.join("\\"))),
    })
}

/// Chemin virtuel d'un chemin UNC de `host` (inverse de [`virtual_to_unc`]).
pub fn unc_to_virtual(host: &str, unc: &str) -> Option<String> {
    let rest = unc.strip_prefix(r"\\")?;
    let (h, path) = rest.split_once('\\').unwrap_or((rest, ""));
    if !h.eq_ignore_ascii_case(host) {
        return None;
    }
    let parts: Vec<&str> = path.split('\\').filter(|c| !c.is_empty()).collect();
    if parts.iter().any(|c| *c == ".." || *c == "." || c.contains('/')) {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

/// Décode les `%XX` d'un composant de nom de montage GVfs.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Encode un composant d'URI `smb://` (caractères non réservés et `$` laissés tels quels).
#[cfg_attr(windows, allow(dead_code))]
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'$') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Vrai si `dir_name` (entrée du dossier `gvfs`) est le montage du partage `share` de `host`
/// (ex. `smb-share:domain=CORP,server=srv01,share=c%24,user=admin`). Insensible à la casse.
pub fn gvfs_dir_matches(dir_name: &str, host: &str, share: &str) -> bool {
    let Some(spec) = dir_name.strip_prefix("smb-share:") else {
        return false;
    };
    let mut server_ok = false;
    let mut share_ok = false;
    for kv in spec.split(',') {
        let Some((k, v)) = kv.split_once('=') else { continue };
        let v = percent_decode(v);
        match k {
            "server" => server_ok = v.eq_ignore_ascii_case(host),
            "share" => share_ok = v.eq_ignore_ascii_case(share),
            _ => {}
        }
    }
    server_ok && share_ok
}

/// Chemin réel GVfs d'un chemin virtuel, une fois le dossier de montage du partage connu.
pub fn gvfs_path(mount_dir: &Path, vpath: &str) -> Result<PathBuf> {
    let parts = split_virtual(vpath)?;
    let mut p = mount_dir.to_path_buf();
    for c in parts.iter().skip(1) {
        p.push(c);
    }
    Ok(p)
}

/// « DOMAINE\\user » ou « user@domaine » → (domaine, utilisateur).
pub fn split_domain_user(user: &str) -> (Option<&str>, &str) {
    if let Some((d, u)) = user.split_once('\\') {
        return (Some(d), u);
    }
    (None, user)
}

// ---------------------------------------------------------------------------------------------
// Système de fichiers SMB
// ---------------------------------------------------------------------------------------------

pub struct SmbFs {
    #[cfg_attr(not(windows), allow(dead_code))]
    host: String,
    home: String,
    shares: tokio::sync::Mutex<Option<Vec<String>>>,
    closed: AtomicBool,
    #[cfg(windows)]
    ipc: Option<String>,
    #[cfg(not(windows))]
    gvfs: gvfs::Gvfs,
}

/// Ouvre une session SMB sur `t.address`.
pub async fn open_smb(t: FileTarget) -> Result<Arc<dyn RemoteFs>> {
    let host = t.host();
    if host.is_empty() {
        return Err(CoreError::Invalid("adresse SMB vide".into()));
    }
    // Joignabilité d'abord : un hôte injoignable échoue proprement en 15 s maximum.
    drop(super::tcp_connect(&host, SMB_PORT).await?);
    let fs = SmbFs::connect(&host, &t).await?;
    Ok(Arc::new(fs))
}

impl SmbFs {
    #[cfg(windows)]
    async fn connect(host: &str, t: &FileTarget) -> Result<Self> {
        let ipc = match (t.user(), t.pass()) {
            (Some(user), Some(pass)) => {
                let (h, u, p) = (host.to_string(), user.to_string(), zeroize::Zeroizing::new(pass.to_string()));
                let r = tokio::time::timeout(
                    super::CONNECT_TIMEOUT,
                    tokio::task::spawn_blocking(move || win::add_ipc_connection(&h, &u, &p)),
                )
                .await
                .map_err(|_| CoreError::Connect(format!("{host} : délai d'authentification SMB dépassé")))?
                .map_err(|e| CoreError::Other(e.to_string()))?;
                match r {
                    Ok(name) => Some(name),
                    // Windows n'accepte qu'un compte par serveur : si l'explorateur a déjà ouvert une
                    // session (souvent avec ce même compte), on la réutilise quand elle donne accès.
                    Err(e) if win::is_conflict(&e) => {
                        if Self::probe(host).await.is_ok() {
                            None
                        } else {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => {
                // Compte Windows courant (ou session déjà ouverte) : vérifié tout de suite.
                if let Err(e) = Self::probe(host).await {
                    return Err(match e {
                        CoreError::Connect(m) if m.contains("accès refusé") => CoreError::Connect(format!(
                            "{host} : accès refusé avec votre compte Windows. Indiquez le compte à utiliser \
                             (DOMAINE\\utilisateur) dans la fiche de l'hôte > Accès aux fichiers > Utilisateur SMB."
                        )),
                        e => e,
                    });
                }
                None
            }
        };
        let mut fs = SmbFs {
            host: host.to_string(),
            home: "/".into(),
            shares: tokio::sync::Mutex::new(None),
            closed: AtomicBool::new(false),
            ipc,
        };
        // Dossier de départ : C$ s'il est accessible (compte administrateur).
        let c = format!(r"\\{host}\C$\");
        let ok = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::task::spawn_blocking(move || std::fs::read_dir(&c).is_ok()),
        )
        .await
        .is_ok_and(|r| r.unwrap_or(false));
        if ok {
            fs.home = "/C$/".into();
        }
        Ok(fs)
    }

    /// Liste des partages avec la session actuelle (vérifie l'accès).
    #[cfg(windows)]
    async fn probe(host: &str) -> Result<Vec<String>> {
        let h = host.to_string();
        tokio::time::timeout(super::CONNECT_TIMEOUT, tokio::task::spawn_blocking(move || win::disk_shares(&h)))
            .await
            .map_err(|_| CoreError::Connect(format!("{host} : liste des partages, délai dépassé")))?
            .map_err(|e| CoreError::Other(e.to_string()))?
    }

    #[cfg(not(windows))]
    async fn connect(host: &str, t: &FileTarget) -> Result<Self> {
        let gvfs = gvfs::Gvfs::new(host, t)?;
        Ok(SmbFs {
            host: host.to_string(),
            home: "/".into(),
            shares: tokio::sync::Mutex::new(None),
            closed: AtomicBool::new(false),
            gvfs,
        })
    }

    async fn share_list(&self) -> Result<Vec<String>> {
        let mut g = self.shares.lock().await;
        if let Some(s) = g.as_ref() {
            return Ok(s.clone());
        }
        #[cfg(windows)]
        let list = {
            let h = self.host.clone();
            tokio::time::timeout(super::CONNECT_TIMEOUT, tokio::task::spawn_blocking(move || win::disk_shares(&h)))
                .await
                .map_err(|_| CoreError::Connect(format!("{} : liste des partages, délai dépassé", self.host)))?
                .map_err(|e| CoreError::Other(e.to_string()))??
        };
        #[cfg(not(windows))]
        let list = self.gvfs.shares().await?;
        *g = Some(list.clone());
        Ok(list)
    }

    /// Chemin réel d'un chemin virtuel situé dans un partage.
    async fn real(&self, vpath: &str) -> Result<PathBuf> {
        #[cfg(windows)]
        {
            virtual_to_unc(&self.host, vpath)?
                .map(PathBuf::from)
                .ok_or_else(|| CoreError::Invalid("opération impossible à la racine des partages".into()))
        }
        #[cfg(not(windows))]
        {
            let parts = split_virtual(vpath)?;
            let share = parts
                .first()
                .ok_or_else(|| CoreError::Invalid("opération impossible à la racine des partages".into()))?;
            let dir = self.gvfs.mount_dir(share).await?;
            gvfs_path(&dir, vpath)
        }
    }

    /// Refuse de créer / supprimer / renommer un partage lui-même.
    fn inside_share(vpath: &str) -> Result<()> {
        if split_virtual(vpath)?.len() < 2 {
            return Err(CoreError::Invalid("un partage ne peut pas être créé, supprimé ni renommé ici".into()));
        }
        Ok(())
    }

    async fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(windows)]
        if let Some(ipc) = self.ipc.clone() {
            let _ = tokio::task::spawn_blocking(move || win::cancel_connection(&ipc)).await;
        }
        #[cfg(not(windows))]
        self.gvfs.unmount_all().await;
    }
}

impl Drop for SmbFs {
    fn drop(&mut self) {
        // Filet de sécurité si `close` n'a pas été appelé : la session IPC$ créée est fermée.
        #[cfg(windows)]
        if !self.closed.swap(true, Ordering::SeqCst) {
            if let Some(ipc) = &self.ipc {
                win::cancel_connection(ipc);
            }
        }
    }
}

#[async_trait::async_trait]
impl Backend for SmbFs {
    async fn list_dir(&self, dir: &str) -> Result<Vec<FileEntry>> {
        if split_virtual(dir)?.is_empty() {
            let mut out: Vec<FileEntry> = self
                .share_list()
                .await?
                .into_iter()
                .map(|s| FileEntry { path: format!("/{s}"), name: s, is_dir: true, size: 0, modified: None })
                .collect();
            sort_entries(&mut out);
            return Ok(out);
        }
        pathfs::list(dir, self.real(dir).await?).await
    }
    async fn ensure_dir(&self, path: &str) -> Result<()> {
        Self::inside_share(path)?;
        pathfs::ensure_dir(self.real(path).await?).await
    }
    async fn delete(&self, path: &str, is_dir: bool) -> Result<()> {
        Self::inside_share(path)?;
        pathfs::delete(self.real(path).await?, is_dir).await
    }
    async fn file_size(&self, path: &str) -> Result<u64> {
        pathfs::size(self.real(path).await?).await
    }
    async fn put_file(&self, local: &Path, remote: &str, t: &mut Tracker<'_>) -> Result<()> {
        Self::inside_share(remote)?;
        let dst = self.real(remote).await?;
        pathfs::copy(local, &dst, t).await
    }
    async fn get_file(&self, remote: &str, local: &Path, t: &mut Tracker<'_>) -> Result<()> {
        let src = self.real(remote).await?;
        pathfs::copy(&src, local, t).await
    }
}

#[async_trait::async_trait]
impl RemoteFs for SmbFs {
    async fn home(&self) -> Result<String> {
        Ok(self.home.clone())
    }
    async fn roots(&self) -> Vec<String> {
        self.share_list().await.unwrap_or_default().into_iter().map(|s| format!("/{s}/")).collect()
    }
    async fn list(&self, dir: &str) -> Result<Vec<FileEntry>> {
        self.list_dir(dir).await
    }
    async fn mkdir(&self, path: &str) -> Result<()> {
        Self::inside_share(path)?;
        pathfs::mkdir(self.real(path).await?).await
    }
    async fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        Self::inside_share(path)?;
        super::remove_recursive(self, path, is_dir).await
    }
    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        Self::inside_share(from)?;
        Self::inside_share(to)?;
        let (fp, tp) = (split_parent(from)?, split_parent(to)?);
        let (fs, ts) = (split_virtual(&fp.0)?, split_virtual(&tp.0)?);
        if !fs[0].eq_ignore_ascii_case(ts[0]) {
            return Err(CoreError::Invalid("renommage impossible d'un partage à un autre".into()));
        }
        pathfs::rename(self.real(from).await?, self.real(to).await?).await
    }
    async fn upload(&self, local: &Path, remote_dir: &str, cb: &(dyn Fn(Progress) + Send + Sync)) -> Result<()> {
        if split_virtual(remote_dir)?.is_empty() {
            return Err(CoreError::Invalid("choisissez d'abord un partage".into()));
        }
        super::upload(self, local, remote_dir, cb).await
    }
    async fn download(
        &self,
        remote: &str,
        is_dir: bool,
        local_dir: &Path,
        cb: &(dyn Fn(Progress) + Send + Sync),
    ) -> Result<()> {
        super::download(self, remote, is_dir, local_dir, cb).await
    }
    async fn close(&self) {
        self.shutdown().await;
    }
}

// ---------------------------------------------------------------------------------------------
// Windows : WNet / NetShareEnum
// ---------------------------------------------------------------------------------------------

#[cfg(windows)]
mod win {
    use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, MAX_PREFERRED_LENGTH};
    use windows_sys::Win32::NetworkManagement::WNet::{
        WNetAddConnection2W, WNetCancelConnection2W, CONNECT_TEMPORARY, NETRESOURCEW, RESOURCETYPE_ANY,
    };
    use windows_sys::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_1, STYPE_DISKTREE, STYPE_MASK};
    use zeroize::Zeroize;

    use crate::error::{CoreError, Result};

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_BAD_NETPATH: u32 = 53;
    const ERROR_INVALID_PASSWORD: u32 = 86;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_SESSION_CREDENTIAL_CONFLICT: u32 = 1219;
    const ERROR_LOGON_FAILURE: u32 = 1326;
    const ERROR_ACCOUNT_RESTRICTION: u32 = 1327;
    const ERROR_ACCOUNT_DISABLED: u32 = 1331;
    const ERROR_PASSWORD_EXPIRED: u32 = 1330;
    const ERROR_ACCOUNT_LOCKED_OUT: u32 = 1909;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn os_message(code: u32) -> String {
        std::io::Error::from_raw_os_error(code as i32).to_string()
    }

    /// Ouvre `\\host\IPC$` avec les identifiants donnés ; renvoie le nom à fermer.
    pub(super) fn add_ipc_connection(host: &str, user: &str, pass: &str) -> Result<String> {
        let remote = format!(r"\\{host}\IPC$");
        let mut w_remote = wide(&remote);
        let w_user = wide(user);
        let mut w_pass = wide(pass);
        // SAFETY : NETRESOURCEW est une structure C de pointeurs et d'entiers ; zéro est valide.
        let mut nr: NETRESOURCEW = unsafe { std::mem::zeroed() };
        nr.dwType = RESOURCETYPE_ANY;
        nr.lpRemoteName = w_remote.as_mut_ptr();
        // SAFETY : chaînes UTF-16 terminées par NUL, vivantes pendant l'appel.
        let rc = unsafe { WNetAddConnection2W(&nr, w_pass.as_ptr(), w_user.as_ptr(), CONNECT_TEMPORARY) };
        w_pass.zeroize();
        match rc {
            0 => Ok(remote),
            ERROR_SESSION_CREDENTIAL_CONFLICT => Err(CoreError::Connect(format!(
                "Une connexion à {host} est déjà ouverte avec d'autres identifiants (erreur 1219). \
                 Windows n'autorise qu'un compte par serveur : fermez les connexions existantes \
                 (« net use \\\\{host}\\IPC$ /delete », lecteurs réseau, explorateur) ou utilisez \
                 l'autre nom de la machine (adresse IP au lieu du nom DNS, ou l'inverse)."
            ))),
            ERROR_LOGON_FAILURE | ERROR_INVALID_PASSWORD => Err(CoreError::AuthFailed {
                host: host.to_string(),
                tried: vec!["password".into()],
            }),
            ERROR_ACCOUNT_LOCKED_OUT => Err(CoreError::Connect(format!("{host} : compte verrouillé (erreur 1909)"))),
            ERROR_ACCOUNT_DISABLED | ERROR_ACCOUNT_RESTRICTION | ERROR_PASSWORD_EXPIRED => {
                Err(CoreError::Connect(format!("{host} : {} (erreur {rc})", os_message(rc))))
            }
            ERROR_BAD_NETPATH => Err(CoreError::Connect(format!(
                "{host} : chemin réseau introuvable (service Serveur arrêté ou partage de fichiers bloqué)"
            ))),
            _ => Err(CoreError::Connect(format!("{host} : {} (erreur {rc})", os_message(rc)))),
        }
    }

    /// Erreur « autre compte déjà connecté à ce serveur » (1219).
    pub(super) fn is_conflict(e: &CoreError) -> bool {
        matches!(e, CoreError::Connect(m) if m.contains("(erreur 1219)"))
    }

    pub(super) fn cancel_connection(name: &str) {
        let w = wide(name);
        // SAFETY : chaîne terminée par NUL ; fermeture forcée de la seule connexion créée par nous.
        unsafe {
            WNetCancelConnection2W(w.as_ptr(), 0, 1);
        }
    }

    /// Partages disque de `host` (y compris les partages cachés `C$`, `ADMIN$`…).
    pub(super) fn disk_shares(host: &str) -> Result<Vec<String>> {
        let server = wide(&format!(r"\\{host}"));
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total, mut resume) = (0u32, 0u32, 0u32);
        // SAFETY : paramètres de sortie valides ; le tampon est libéré par NetApiBufferFree.
        let rc = unsafe {
            NetShareEnum(server.as_ptr(), 1, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume)
        };
        if rc != 0 && rc != ERROR_MORE_DATA {
            if !buf.is_null() {
                // SAFETY : tampon alloué par NetShareEnum.
                unsafe { NetApiBufferFree(buf as *const _) };
            }
            return Err(match rc {
                ERROR_ACCESS_DENIED => CoreError::Connect(format!("{host} : liste des partages refusée (accès refusé)")),
                _ => CoreError::Connect(format!("{host} : liste des partages impossible : {} (erreur {rc})", os_message(rc))),
            });
        }
        let mut out = Vec::new();
        if !buf.is_null() {
            // SAFETY : NetShareEnum niveau 1 renvoie `read` structures SHARE_INFO_1 contiguës.
            let items = unsafe { std::slice::from_raw_parts(buf as *const SHARE_INFO_1, read as usize) };
            for it in items {
                if it.shi1_type & STYPE_MASK != STYPE_DISKTREE || it.shi1_netname.is_null() {
                    continue;
                }
                // SAFETY : nom UTF-16 terminé par NUL fourni par l'API.
                let name = unsafe {
                    let mut n = 0;
                    while *it.shi1_netname.add(n) != 0 {
                        n += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(it.shi1_netname, n))
                };
                // Un nom contenant un séparateur ne serait pas représentable en chemin virtuel.
                if !name.is_empty() && !name.contains(['/', '\\', ':']) && name != ".." && name != "." {
                    out.push(name);
                }
            }
            // SAFETY : tampon alloué par NetShareEnum.
            unsafe { NetApiBufferFree(buf as *const _) };
        }
        out.sort_by_key(|s| s.to_lowercase());
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Linux (et autres Unix) : GVfs
// ---------------------------------------------------------------------------------------------

#[cfg(not(windows))]
mod gvfs {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::process::Command;
    use zeroize::Zeroizing;

    use super::{gvfs_dir_matches, percent_encode, split_domain_user};
    use crate::error::{CoreError, Result};
    use crate::remotefs::FileTarget;

    const GIO_TIMEOUT: Duration = Duration::from_secs(30);

    pub(super) struct Gvfs {
        host: String,
        user: Option<String>,
        domain: Option<String>,
        password: Zeroizing<String>,
        root: PathBuf,
        /// Partages montés par cette session (démontés à la fermeture).
        mounted: tokio::sync::Mutex<HashSet<String>>,
    }

    fn runtime_dir() -> PathBuf {
        if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
            return PathBuf::from(d);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = std::fs::metadata("/proc/self") {
                return PathBuf::from(format!("/run/user/{}", m.uid()));
            }
        }
        PathBuf::from("/run/user/0")
    }

    impl Gvfs {
        pub(super) fn new(host: &str, t: &FileTarget) -> Result<Self> {
            let (domain, user) = match t.user() {
                Some(u) => {
                    let (d, u) = split_domain_user(u);
                    (d.map(str::to_string), Some(u.to_string()))
                }
                None => (None, None),
            };
            Ok(Gvfs {
                host: host.to_string(),
                user,
                domain,
                password: Zeroizing::new(t.pass().unwrap_or_default().to_string()),
                root: runtime_dir().join("gvfs"),
                mounted: tokio::sync::Mutex::new(HashSet::new()),
            })
        }

        fn uri(&self, share: &str) -> String {
            format!("smb://{}/{}", percent_encode(&self.host), percent_encode(share))
        }

        fn find_mount(&self, share: &str) -> Option<PathBuf> {
            std::fs::read_dir(&self.root).ok()?.flatten().find_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                gvfs_dir_matches(&n, &self.host, share).then(|| e.path())
            })
        }

        /// Dossier GVfs du partage, monté au besoin.
        pub(super) async fn mount_dir(&self, share: &str) -> Result<PathBuf> {
            if let Some(p) = self.find_mount(share) {
                return Ok(p);
            }
            let uri = self.uri(share);
            self.gio_mount(&uri).await?;
            let p = self.find_mount(share).ok_or_else(|| {
                CoreError::Connect(format!(
                    "{uri} monté mais introuvable sous {} (paquet gvfs-fuse installé ?)",
                    self.root.display()
                ))
            })?;
            self.mounted.lock().await.insert(uri);
            Ok(p)
        }

        /// `gio mount` en répondant aux invites (anglais forcé) : utilisateur, domaine, mot de passe.
        async fn gio_mount(&self, uri: &str) -> Result<()> {
            let mut cmd = Command::new("gio");
            cmd.arg("mount");
            if self.user.is_none() {
                cmd.arg("--anonymous");
            }
            cmd.arg(uri)
                .env("LC_ALL", "C")
                .env("LANGUAGE", "C")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn().map_err(|e| {
                CoreError::Connect(format!("commande « gio » introuvable ({e}) : installez gvfs et gvfs-backends"))
            })?;
            let mut stdin = child.stdin.take();
            let mut stdout = child.stdout.take().expect("stdout");
            let mut stderr = child.stderr.take().expect("stderr");
            let user = self.user.clone().unwrap_or_default();
            let domain = self.domain.clone().unwrap_or_default();
            let password = self.password.clone();
            let dialog = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                let mut asked_password = 0;
                loop {
                    let n = stdout.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let last = text.rsplit('\n').next().unwrap_or("").trim_end().to_string();
                    if !last.ends_with(':') {
                        continue;
                    }
                    let answer: Zeroizing<String> = if last.starts_with("User") {
                        Zeroizing::new(user.clone())
                    } else if last.starts_with("Domain") {
                        Zeroizing::new(domain.clone())
                    } else if last.starts_with("Password") {
                        asked_password += 1;
                        if asked_password > 1 {
                            return false; // mot de passe refusé : gio redemande
                        }
                        password.clone()
                    } else {
                        continue;
                    };
                    buf.clear();
                    if let Some(w) = stdin.as_mut() {
                        let mut line = Zeroizing::new(format!("{}\n", answer.as_str()));
                        if w.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = w.flush().await;
                        zeroize::Zeroize::zeroize(&mut *line);
                    }
                }
                true
            };
            let outcome = tokio::time::timeout(GIO_TIMEOUT, dialog).await;
            drop(stdin);
            let mut err = String::new();
            match outcome {
                Err(_) => {
                    let _ = child.kill().await;
                    return Err(CoreError::Connect(format!("{uri} : délai de montage dépassé")));
                }
                Ok(false) => {
                    let _ = child.kill().await;
                    return Err(CoreError::AuthFailed { host: self.host.clone(), tried: vec!["password".into()] });
                }
                Ok(true) => {}
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), stderr.read_to_string(&mut err)).await;
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            let ok = matches!(status, Ok(Ok(s)) if s.success());
            // « déjà monté » n'est pas une erreur : le dossier sera retrouvé par l'appelant.
            if ok || err.to_lowercase().contains("already mounted") {
                return Ok(());
            }
            let msg = err.trim();
            if msg.to_lowercase().contains("permission denied") || msg.to_lowercase().contains("password") {
                return Err(CoreError::AuthFailed { host: self.host.clone(), tried: vec!["password".into()] });
            }
            Err(CoreError::Connect(format!("gio mount {uri} : {}", if msg.is_empty() { "échec" } else { msg })))
        }

        async fn run(cmd: &mut Command) -> Option<String> {
            cmd.env("LC_ALL", "C").stdin(Stdio::null()).kill_on_drop(true);
            let out = tokio::time::timeout(GIO_TIMEOUT, cmd.output()).await.ok()?.ok()?;
            out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
        }

        /// Partages disque : `smbclient -L` (inclut `C$`…) sinon `gio list smb://hôte/`.
        pub(super) async fn shares(&self) -> Result<Vec<String>> {
            let mut cmd = Command::new("smbclient");
            cmd.arg("-g").arg("-L").arg(format!("//{}", self.host));
            match &self.user {
                Some(u) => {
                    cmd.arg("-U").arg(u).env("PASSWD", self.password.as_str());
                    if let Some(d) = &self.domain {
                        cmd.arg("-W").arg(d);
                    }
                }
                None => {
                    cmd.arg("-N");
                }
            }
            if let Some(out) = Self::run(&mut cmd).await {
                let mut v: Vec<String> = out
                    .lines()
                    .filter_map(|l| l.strip_prefix("Disk|"))
                    .filter_map(|l| l.split('|').next())
                    .filter(|n| !n.is_empty() && !n.contains(['/', '\\', ':']))
                    .map(str::to_string)
                    .collect();
                v.sort_by_key(|s| s.to_lowercase());
                return Ok(v);
            }
            // Repli GVfs : montage du navigateur de serveur puis liste.
            let uri = format!("smb://{}/", percent_encode(&self.host));
            let _ = self.gio_mount(&uri).await;
            let out = Self::run(Command::new("gio").arg("list").arg(&uri)).await.ok_or_else(|| {
                CoreError::Connect(format!(
                    "{} : liste des partages impossible (installez smbclient ou gvfs-backends)",
                    self.host
                ))
            })?;
            let _ = Self::run(Command::new("gio").arg("mount").arg("-u").arg(&uri)).await;
            let mut v: Vec<String> = out
                .lines()
                .map(str::trim)
                .filter(|n| !n.is_empty() && !n.contains(['/', '\\', ':']))
                .map(str::to_string)
                .collect();
            v.sort_by_key(|s| s.to_lowercase());
            Ok(v)
        }

        pub(super) async fn unmount_all(&self) {
            let uris: Vec<String> = self.mounted.lock().await.drain().collect();
            for uri in uris {
                let _ = Self::run(Command::new("gio").arg("mount").arg("-u").arg(&uri)).await;
            }
        }
    }
}

/// Opérations de fichiers réelles via `\127.0.0.1\<lecteur>$\…` (dossier temporaire local).
#[cfg(all(windows, test))]
async fn file_ops_through_admin_share(fs: &dyn RemoteFs) {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().canonicalize().unwrap();
    let s = real.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let Some((drive, rest)) = s.split_once(":\\") else { return };
    let base = format!("/{drive}$/{}", rest.replace('\\', "/"));
    fs.mkdir(&format!("{base}/dossier")).await.unwrap();
    let src = tempfile::tempdir().unwrap();
    let f = src.path().join("donnees.bin");
    std::fs::write(&f, vec![3u8; 3_000_000]).unwrap();
    let last = std::sync::Mutex::new(None::<Progress>);
    let cb = |p: Progress| *last.lock().unwrap() = Some(p);
    fs.upload(&f, &format!("{base}/dossier"), &cb).await.unwrap();
    let p = last.lock().unwrap().clone().unwrap();
    assert!(p.finished && p.bytes_done == 3_000_000);
    assert_eq!(std::fs::metadata(real.join("dossier").join("donnees.bin")).unwrap().len(), 3_000_000);
    let l = fs.list(&format!("{base}/dossier")).await.unwrap();
    assert_eq!((l[0].name.as_str(), l[0].size), ("donnees.bin", 3_000_000));
    fs.rename(&format!("{base}/dossier"), &format!("{base}/renomme")).await.unwrap();
    let dl = tempfile::tempdir().unwrap();
    fs.download(&format!("{base}/renomme"), true, dl.path(), &cb).await.unwrap();
    assert_eq!(std::fs::read(dl.path().join("renomme").join("donnees.bin")).unwrap().len(), 3_000_000);
    fs.remove(&format!("{base}/renomme"), true).await.unwrap();
    assert!(!real.join("renomme").exists());
    assert!(fs.mkdir("/C$").await.is_err(), "un partage ne se crée pas");
    assert!(fs.remove("/C$", true).await.is_err(), "un partage ne se supprime pas");
    eprintln!("opérations de fichiers via {base} : OK");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unc_mapping_roundtrip() {
        assert_eq!(virtual_to_unc("srv", "/").unwrap(), None);
        assert_eq!(virtual_to_unc("srv", "/C$").unwrap().unwrap(), r"\\srv\C$\");
        assert_eq!(virtual_to_unc("srv", "/C$/Users/x").unwrap().unwrap(), r"\\srv\C$\Users\x");
        assert_eq!(virtual_to_unc("srv", "//C$//Users/x/").unwrap().unwrap(), r"\\srv\C$\Users\x");
        assert_eq!(unc_to_virtual("srv", r"\\SRV\C$\Users\x").unwrap(), "/C$/Users/x");
        assert_eq!(unc_to_virtual("srv", r"\\srv\C$\").unwrap(), "/C$");
        assert!(unc_to_virtual("autre", r"\\srv\C$\x").is_none());
        assert!(unc_to_virtual("srv", r"\\srv\C$\..\x").is_none());
        for bad in ["/C$/../../x", "/C$/a\\..\\b", "/C$/x:flux", "/.."] {
            assert!(virtual_to_unc("srv", bad).is_err(), "« {bad} » aurait dû être refusé");
        }
        assert!(virtual_to_unc(r"srv\x", "/a").is_err());
    }

    #[test]
    fn gvfs_mapping() {
        assert!(gvfs_dir_matches("smb-share:server=srv01,share=c%24", "SRV01", "C$"));
        assert!(gvfs_dir_matches("smb-share:domain=CORP,server=srv01,share=data,user=adm", "srv01", "Data"));
        assert!(!gvfs_dir_matches("smb-share:server=srv01,share=data", "srv02", "data"));
        assert!(!gvfs_dir_matches("smb-share:server=srv01,share=data2", "srv01", "data"));
        assert!(!gvfs_dir_matches("sftp:host=srv01", "srv01", "data"));
        assert_eq!(percent_decode("partage%20commun%24"), "partage commun$");
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_encode("C$"), "C$");
        assert_eq!(percent_encode("mes docs"), "mes%20docs");
        let m = Path::new("/run/user/1000/gvfs/smb-share:server=srv01,share=data");
        assert_eq!(gvfs_path(m, "/data/a/b.txt").unwrap(), m.join("a").join("b.txt"));
        assert_eq!(gvfs_path(m, "/data").unwrap(), m.to_path_buf());
        assert!(gvfs_path(m, "/data/../../etc").is_err());
        assert_eq!(split_domain_user(r"CORP\adm"), (Some("CORP"), "adm"));
        assert_eq!(split_domain_user("adm"), (None, "adm"));
    }

    /// Liste les partages de la machine locale avec le compte courant. Ignoré proprement si
    /// le service Serveur est arrêté ou si l'accès est refusé (le test ne doit pas casser la CI).
    #[cfg(windows)]
    #[tokio::test]
    async fn lists_local_shares_with_current_account() {
        let t = FileTarget {
            address: "127.0.0.1".into(),
            username: None,
            password: None,
            access: Default::default(),
        };
        let fs = match open_smb(t).await {
            Ok(fs) => fs,
            Err(e) => {
                eprintln!("SMB local indisponible, test ignoré : {e}");
                return;
            }
        };
        match fs.list("/").await {
            Ok(shares) => {
                eprintln!("partages : {:?}", shares.iter().map(|s| &s.name).collect::<Vec<_>>());
                assert!(shares.iter().all(|s| s.is_dir && s.path == format!("/{}", s.name)));
                assert!(!shares.iter().any(|s| s.name.eq_ignore_ascii_case("IPC$")), "IPC$ n'est pas un partage disque");
                let home = fs.home().await.unwrap();
                if home == "/C$/" {
                    let entries = fs.list("/C$").await.unwrap();
                    assert!(entries.iter().any(|e| e.is_dir && e.name.eq_ignore_ascii_case("Windows")));
                    file_ops_through_admin_share(&*fs).await;
                }
            }
            Err(e) => eprintln!("liste des partages refusée, test ignoré : {e}"),
        }
        fs.close().await;
    }
}

