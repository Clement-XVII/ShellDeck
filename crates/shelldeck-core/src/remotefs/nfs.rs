//! Explorateur NFSv3 en Rust pur (`nfs3_client`) sur TCP : portmapper → MOUNT (liste des exports,
//! montage) → NFSv3 (READDIRPLUS, LOOKUP, READ, WRITE, CREATE, MKDIR, REMOVE, RMDIR, RENAME).
//! Aucune fonctionnalité « Client pour NFS » de Windows n'est requise.
//!
//! Authentification AUTH_SYS : uid / gid de [`FileAccess`](crate::model::FileAccess), par défaut
//! ceux du processus sous Unix et 65534 / 65534 (nobody / nogroup) sous Windows. Les connexions
//! partent d'un port source privilégié (< 1024) quand c'est possible : la plupart des serveurs
//! Linux l'exigent (option `secure`) ; sinon repli sur un port quelconque (option `insecure`).
//!
//! Chemins virtuels : `/` (et les dossiers intermédiaires) listent les exports ; un chemin situé
//! dans un export (`/srv/data/sous-dossier`) est résolu par LOOKUP depuis la racine montée.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use nfs3_client::nfs3_types::mount::dirpath;
use nfs3_client::nfs3_types::nfs3::{
    self, cookie3, cookieverf3, createhow3, diropargs3, fattr3, filename3, ftype3, nfs_fh3, nfsstat3, sattr3,
    Nfs3Option, Nfs3Result,
};
use nfs3_client::nfs3_types::rpc::{auth_unix, opaque_auth};
use nfs3_client::nfs3_types::xdr_codec::Opaque;
use nfs3_client::net::Connector;
use nfs3_client::tokio::{TokioConnector, TokioIo};
use nfs3_client::{MountClient, Nfs3Client, PortmapperClient, RpcError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{CoreError, Result};
use crate::local_fs::{sort_entries, FileEntry};
use crate::sftp::{self, Progress, Tracker};

use super::{normalize_virtual, split_parent, split_virtual, Backend, FileTarget, RemoteFs, CONNECT_TIMEOUT};

type Io = TokioIo<TcpStream>;

const PMAP_PORT: u16 = 111;
/// Taille maximale d'un bloc READ / WRITE (bornée par FSINFO).
const MAX_IO: u32 = 1024 * 1024;
const DEFAULT_IO: u32 = 64 * 1024;
const NOBODY: u32 = 65534;

/// Identité AUTH_SYS par défaut (voir l'en-tête du module).
pub fn default_identity() -> (u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata("/proc/self") {
            return (m.uid(), m.gid());
        }
    }
    (NOBODY, NOBODY)
}

fn nfs_err(stat: nfsstat3, what: &str) -> CoreError {
    use nfsstat3::*;
    match stat {
        NFS3ERR_NOENT => CoreError::NotFound(what.to_string()),
        NFS3ERR_ACCES | NFS3ERR_PERM => CoreError::Io(format!("{what} : accès refusé par le serveur NFS ({stat})")),
        NFS3ERR_EXIST => CoreError::Io(format!("{what} : existe déjà")),
        NFS3ERR_NOTEMPTY => CoreError::Io(format!("{what} : dossier non vide")),
        NFS3ERR_ROFS => CoreError::Io(format!("{what} : export en lecture seule")),
        NFS3ERR_NOSPC | NFS3ERR_DQUOT => CoreError::Io(format!("{what} : espace disque ou quota épuisé ({stat})")),
        NFS3ERR_XDEV => CoreError::Io(format!("{what} : déplacement entre exports impossible")),
        NFS3ERR_STALE | NFS3ERR_BADHANDLE => CoreError::Io(format!("{what} : référence NFS périmée, rouvrez la session")),
        _ => CoreError::Io(format!("{what} : erreur NFS {stat}")),
    }
}

fn rpc_err(e: &RpcError) -> CoreError {
    match e {
        RpcError::Auth(a) => CoreError::Connect(format!("authentification NFS refusée ({a:?}) : vérifiez uid / gid")),
        _ => CoreError::Io(format!("NFS : {e}")),
    }
}

fn name3(name: &str) -> filename3<'_> {
    filename3(Opaque::borrowed(name.as_bytes()))
}

/// Connexion TCP à un service RPC, depuis un port privilégié si possible.
async fn connect_rpc(addr: SocketAddr) -> Result<Io> {
    let attempt = async {
        if addr.is_ipv4() {
            let mut port: u16 = 1023 - (std::process::id() % 200) as u16;
            for _ in 0..40 {
                match TokioConnector.connect_with_port(addr, port).await {
                    Ok(io) => return Ok(io),
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                    // Non-root sous Unix : aucun port privilégié possible.
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && cfg!(unix) => break,
                    // Plage exclue sous Windows (WSAEACCES) : port suivant.
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {}
                    Err(e) => return Err(e),
                }
                port = if port <= 600 { 1023 } else { port - 1 };
            }
        }
        TokioConnector.connect(addr).await
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
        Err(_) => Err(CoreError::Connect(format!("{addr} : délai de connexion dépassé"))),
        Ok(Err(e)) => Err(CoreError::Connect(format!("{addr} : {e}"))),
        Ok(Ok(io)) => Ok(io),
    }
}

#[derive(Clone)]
struct Mounted {
    root: nfs_fh3,
    rtmax: u32,
    wtmax: u32,
}

pub struct NfsFs {
    host: String,
    ip: IpAddr,
    mount_port: u16,
    nfs_port: u16,
    cred: opaque_auth<'static>,
    /// Exports normalisés (« /srv/data », « / »).
    exports: Vec<String>,
    mounts: tokio::sync::Mutex<HashMap<String, Mounted>>,
    client: tokio::sync::Mutex<Option<Nfs3Client<Io>>>,
}

/// Ouvre une session NFSv3 sur `t.address` (portmapper sur le port 111).
pub async fn open_nfs(t: FileTarget) -> Result<Arc<dyn RemoteFs>> {
    Ok(Arc::new(NfsFs::open(&t, PMAP_PORT).await?))
}

/// Liste des exports (protocole MOUNT), sans monter.
pub async fn list_exports(t: &FileTarget) -> Result<Vec<String>> {
    let fs = NfsFs::open(t, PMAP_PORT).await?;
    Ok(fs.exports.clone())
}

type ClientGuard<'a> = tokio::sync::MutexGuard<'a, Option<Nfs3Client<Io>>>;

impl NfsFs {
    pub(crate) async fn open(t: &FileTarget, pmap_port: u16) -> Result<Self> {
        let host = t.host();
        if host.is_empty() {
            return Err(CoreError::Invalid("adresse NFS vide".into()));
        }
        let ip = super::resolve(&host, pmap_port).await?.ip();
        let (uid, gid) = {
            let (du, dg) = default_identity();
            (t.access.nfs_uid.unwrap_or(du), t.access.nfs_gid.unwrap_or(dg))
        };
        let machine = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "shelldeck".into());
        let machine: String = machine.chars().filter(char::is_ascii_graphic).take(64).collect();
        let au = auth_unix::new(0, machine.as_bytes(), uid, gid, vec![gid])
            .map_err(|e| CoreError::Invalid(format!("identité NFS : {e}")))?;
        let cred = opaque_auth::auth_unix(&au).map_err(|e| CoreError::Invalid(format!("identité NFS : {e}")))?;

        // Portmapper : ports MOUNT et NFS (TCP).
        let io = match tokio::time::timeout(CONNECT_TIMEOUT, TokioConnector.connect(SocketAddr::new(ip, pmap_port))).await {
            Err(_) => return Err(CoreError::Connect(format!("{host} : portmapper (port {pmap_port}) injoignable, délai dépassé"))),
            Ok(Err(e)) => return Err(CoreError::Connect(format!("{host} : portmapper (port {pmap_port}) : {e}"))),
            Ok(Ok(io)) => io,
        };
        let mut pm = PortmapperClient::new(io);
        let tcp = nfs3_client::nfs3_types::portmap::IPPROTO_TCP;
        let (mprog, mvers) = (nfs3_client::nfs3_types::mount::PROGRAM, nfs3_client::nfs3_types::mount::VERSION);
        let mount_port = match tokio::time::timeout(CONNECT_TIMEOUT, pm.getport(mprog, mvers, tcp)).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Err(CoreError::Connect(format!("{host} : service MOUNT v3 indisponible ({e})"))),
            Err(_) => return Err(CoreError::Connect(format!("{host} : portmapper muet"))),
        };
        let nfs_port = match tokio::time::timeout(CONNECT_TIMEOUT, pm.getport(nfs3::PROGRAM, nfs3::VERSION, tcp)).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Err(CoreError::Connect(format!("{host} : NFSv3 sur TCP indisponible ({e})"))),
            Err(_) => return Err(CoreError::Connect(format!("{host} : portmapper muet"))),
        };
        drop(pm);

        let mut fs = NfsFs {
            host: host.clone(),
            ip,
            mount_port,
            nfs_port,
            cred,
            exports: Vec::new(),
            mounts: tokio::sync::Mutex::new(HashMap::new()),
            client: tokio::sync::Mutex::new(None),
        };
        fs.exports = match t.access.nfs_export.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
            Some(e) => vec![normalize_virtual(e)?],
            None => fs.fetch_exports().await?,
        };
        if fs.exports.is_empty() {
            return Err(CoreError::NotFound(format!("aucun export NFS sur {host}")));
        }
        // Connexion NFS établie d'emblée : une erreur de pare-feu apparaît à l'ouverture.
        drop(fs.client().await?);
        if t.access.nfs_export.is_some() {
            // Export imposé : le montage est vérifié tout de suite (droits, chemin).
            let e = fs.exports[0].clone();
            fs.mount(&e).await?;
        }
        Ok(fs)
    }

    async fn mount_client(&self) -> Result<MountClient<Io>> {
        let io = connect_rpc(SocketAddr::new(self.ip, self.mount_port)).await?;
        Ok(MountClient::new_with_auth(io, self.cred.clone(), opaque_auth::default()))
    }

    async fn fetch_exports(&self) -> Result<Vec<String>> {
        let mut mc = self.mount_client().await?;
        let list = tokio::time::timeout(CONNECT_TIMEOUT, mc.export())
            .await
            .map_err(|_| CoreError::Connect(format!("{} : liste des exports, délai dépassé", self.host)))?
            .map_err(|e| CoreError::Connect(format!("{} : liste des exports impossible ({e})", self.host)))?;
        let mut out: Vec<String> = list
            .into_inner()
            .into_iter()
            .filter_map(|n| std::str::from_utf8(n.ex_dir.0.as_ref()).ok().map(str::to_string))
            .filter_map(|p| normalize_virtual(&p).ok())
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Client NFS (reconnecté si la connexion précédente est inutilisable).
    async fn client(&self) -> Result<ClientGuard<'_>> {
        let mut g = self.client.lock().await;
        if g.is_none() {
            let io = connect_rpc(SocketAddr::new(self.ip, self.nfs_port)).await?;
            *g = Some(Nfs3Client::new_with_auth(io, self.cred.clone(), opaque_auth::default()));
        }
        Ok(g)
    }

    /// Erreur RPC : la connexion est abandonnée si elle n'est plus réutilisable.
    fn fail(g: &mut ClientGuard<'_>, e: RpcError) -> CoreError {
        let err = rpc_err(&e);
        if !e.is_connection_reusable() {
            **g = None;
        }
        err
    }

    async fn mount(&self, export: &str) -> Result<Mounted> {
        if let Some(m) = self.mounts.lock().await.get(export) {
            return Ok(m.clone());
        }
        let mut mc = self.mount_client().await?;
        let dp = dirpath::from_slice(export.as_bytes()).map_err(|e| CoreError::Invalid(format!("export « {export} » : {e}")))?;
        let ok = match tokio::time::timeout(CONNECT_TIMEOUT, mc.mnt(dp)).await {
            Err(_) => return Err(CoreError::Connect(format!("{} : montage de {export}, délai dépassé", self.host))),
            Ok(Err(nfs3_client::MountError::Denied(s))) => {
                use nfs3_client::nfs3_types::mount::mountstat3::*;
                return Err(match s {
                    MNT3ERR_NOENT => CoreError::NotFound(format!("export {export} sur {}", self.host)),
                    MNT3ERR_ACCES | MNT3ERR_PERM => CoreError::Connect(format!(
                        "{} : montage de {export} refusé (cette machine n'est pas autorisée dans /etc/exports ?)",
                        self.host
                    )),
                    _ => CoreError::Connect(format!("{} : montage de {export} refusé ({s})", self.host)),
                });
            }
            Ok(Err(e)) => return Err(CoreError::Connect(format!("{} : montage de {export} : {e}", self.host))),
            Ok(Ok(ok)) => ok,
        };
        let _ = mc.umnt(dirpath::from_slice(export.as_bytes()).expect("déjà validé")).await;
        let root = nfs_fh3 { data: ok.fhandle.0 };
        let (mut rtmax, mut wtmax) = (DEFAULT_IO, DEFAULT_IO);
        {
            let mut g = self.client().await?;
            let c = g.as_mut().expect("client");
            match c.fsinfo(&nfs3::FSINFO3args { fsroot: root.clone() }).await {
                Ok(Nfs3Result::Ok(i)) => {
                    if i.rtmax > 0 {
                        rtmax = i.rtmax.min(MAX_IO);
                    }
                    if i.wtmax > 0 {
                        wtmax = i.wtmax.min(MAX_IO);
                    }
                }
                Ok(Nfs3Result::Err(_)) => {}
                Err(e) => return Err(Self::fail(&mut g, e)),
            }
        }
        let m = Mounted { root, rtmax, wtmax };
        self.mounts.lock().await.insert(export.to_string(), m.clone());
        Ok(m)
    }

    /// Export contenant `vpath` (le plus long préfixe) et composants restants.
    fn locate<'p>(&self, parts: &[&'p str]) -> Option<(String, Vec<&'p str>)> {
        let mut best: Option<(usize, &String)> = None;
        for e in &self.exports {
            let ep = split_virtual(e).unwrap_or_default();
            if ep.len() <= parts.len() && ep.iter().zip(parts).all(|(a, b)| a == b) && best.is_none_or(|(n, _)| ep.len() > n) {
                best = Some((ep.len(), e));
            }
        }
        best.map(|(n, e)| (e.clone(), parts[n..].to_vec()))
    }

    /// Dossiers virtuels au-dessus des exports : noms des composants suivants.
    fn virtual_children(&self, parts: &[&str]) -> Option<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for e in &self.exports {
            let ep = split_virtual(e).unwrap_or_default();
            if ep.len() > parts.len() && ep.iter().zip(parts).all(|(a, b)| a == b) {
                let n = ep[parts.len()].to_string();
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        }
        (!out.is_empty() || parts.is_empty()).then_some(out)
    }

    async fn lookup(&self, dir: &nfs_fh3, name: &str) -> Result<(nfs_fh3, Option<fattr3>)> {
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        let args = nfs3::LOOKUP3args { what: diropargs3 { dir: dir.clone(), name: name3(name) } };
        match c.lookup(&args).await {
            Ok(Nfs3Result::Ok(r)) => Ok((r.object, match r.obj_attributes {
                Nfs3Option::Some(a) => Some(a),
                Nfs3Option::None => None,
            })),
            Ok(Nfs3Result::Err((s, _))) => Err(nfs_err(s, name)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }

    async fn getattr(&self, fh: &nfs_fh3, what: &str) -> Result<fattr3> {
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        match c.getattr(&nfs3::GETATTR3args { object: fh.clone() }).await {
            Ok(Nfs3Result::Ok(r)) => Ok(r.obj_attributes),
            Ok(Nfs3Result::Err((s, _))) => Err(nfs_err(s, what)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }

    /// Handle (et export monté) d'un chemin situé dans un export.
    async fn resolve(&self, vpath: &str) -> Result<(nfs_fh3, Mounted)> {
        let parts = split_virtual(vpath)?;
        let (export, rest) = self
            .locate(&parts)
            .ok_or_else(|| CoreError::Invalid(format!("« {vpath} » n'est dans aucun export NFS")))?;
        let m = self.mount(&export).await?;
        let mut fh = m.root.clone();
        for c in rest {
            fh = self.lookup(&fh, c).await?.0;
        }
        Ok((fh, m))
    }

    /// Dossier parent (handle) et nom final d'un chemin à modifier, à l'intérieur d'un export.
    async fn parent_of(&self, vpath: &str) -> Result<(nfs_fh3, String, Mounted)> {
        let parts = split_virtual(vpath)?;
        match self.locate(&parts) {
            Some((_, rest)) if !rest.is_empty() => {}
            _ => return Err(CoreError::Invalid("un export NFS ne peut pas être créé, supprimé ni renommé".into())),
        }
        let (parent, name) = split_parent(vpath)?;
        let (fh, m) = self.resolve(&parent).await?;
        Ok((fh, name, m))
    }

    fn entry(dir: &str, name: String, a: Option<&fattr3>) -> FileEntry {
        let is_dir = a.is_some_and(|a| matches!(a.type_, ftype3::NF3DIR));
        FileEntry {
            path: sftp::join(dir, &name),
            is_dir,
            size: if is_dir { 0 } else { a.map(|a| a.size).unwrap_or(0) },
            modified: a.map(|a| u64::from(a.mtime.seconds)),
            name,
        }
    }

    async fn list_nfs(&self, dir: &str, fh: nfs_fh3) -> Result<Vec<FileEntry>> {
        let mut out = Vec::new();
        let mut cookie = cookie3::default();
        let mut verf = cookieverf3::default();
        let mut missing: Vec<String> = Vec::new();
        loop {
            let mut g = self.client().await?;
            let c = g.as_mut().expect("client");
            let args = nfs3::READDIRPLUS3args { dir: fh.clone(), cookie, cookieverf: verf, dircount: 64 * 1024, maxcount: 256 * 1024 };
            let res = match c.readdirplus(&args).await {
                Ok(r) => r,
                Err(e) => return Err(Self::fail(&mut g, e)),
            };
            drop(g);
            let ok = match res {
                Nfs3Result::Ok(ok) => ok,
                Nfs3Result::Err((nfsstat3::NFS3ERR_NOTSUPP, _)) => return self.list_nfs_plain(dir, fh).await,
                Nfs3Result::Err((s, _)) => return Err(nfs_err(s, dir)),
            };
            verf = ok.cookieverf;
            let entries = ok.reply.entries.into_inner();
            let n = entries.len();
            for e in entries {
                cookie = e.cookie;
                let name = String::from_utf8_lossy(e.name.as_ref()).into_owned();
                if name == "." || name == ".." {
                    continue;
                }
                match e.name_attributes {
                    Nfs3Option::Some(a) => out.push(Self::entry(dir, name, Some(&a))),
                    Nfs3Option::None => missing.push(name),
                }
            }
            if ok.reply.eof || n == 0 {
                break;
            }
            if out.len() + missing.len() > sftp::MAX_ENTRIES {
                return Err(CoreError::Invalid(format!("{dir} : trop d'entrées")));
            }
        }
        for name in missing {
            let a = self.lookup(&fh, &name).await.ok().and_then(|x| x.1);
            out.push(Self::entry(dir, name, a.as_ref()));
        }
        sort_entries(&mut out);
        Ok(out)
    }

    /// Repli READDIR + LOOKUP (serveurs sans READDIRPLUS).
    async fn list_nfs_plain(&self, dir: &str, fh: nfs_fh3) -> Result<Vec<FileEntry>> {
        let mut names = Vec::new();
        let mut cookie = cookie3::default();
        let mut verf = cookieverf3::default();
        loop {
            let mut g = self.client().await?;
            let c = g.as_mut().expect("client");
            let args = nfs3::READDIR3args { dir: fh.clone(), cookie, cookieverf: verf, count: 64 * 1024 };
            let res = match c.readdir(&args).await {
                Ok(r) => r,
                Err(e) => return Err(Self::fail(&mut g, e)),
            };
            drop(g);
            let ok = match res {
                Nfs3Result::Ok(ok) => ok,
                Nfs3Result::Err((s, _)) => return Err(nfs_err(s, dir)),
            };
            verf = ok.cookieverf;
            let entries = ok.reply.entries.into_inner();
            let n = entries.len();
            for e in entries {
                cookie = e.cookie;
                let name = String::from_utf8_lossy(e.name.as_ref()).into_owned();
                if name != "." && name != ".." {
                    names.push(name);
                }
            }
            if ok.reply.eof || n == 0 || names.len() > sftp::MAX_ENTRIES {
                break;
            }
        }
        let mut out = Vec::new();
        for name in names {
            let a = self.lookup(&fh, &name).await.ok().and_then(|x| x.1);
            out.push(Self::entry(dir, name, a.as_ref()));
        }
        sort_entries(&mut out);
        Ok(out)
    }

    async fn truncate(&self, fh: &nfs_fh3, what: &str) -> Result<()> {
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        let args = nfs3::SETATTR3args {
            object: fh.clone(),
            new_attributes: sattr3 { size: Nfs3Option::Some(0), ..Default::default() },
            guard: Nfs3Option::None,
        };
        match c.setattr(&args).await {
            Ok(Nfs3Result::Ok(_)) => Ok(()),
            Ok(Nfs3Result::Err((s, _))) => Err(nfs_err(s, what)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }

    async fn mkdir_at(&self, path: &str) -> Result<()> {
        let (dir, name, _) = self.parent_of(path).await?;
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        let args = nfs3::MKDIR3args {
            where_: diropargs3 { dir, name: name3(&name) },
            attributes: sattr3 { mode: Nfs3Option::Some(0o755), ..Default::default() },
        };
        match c.mkdir(&args).await {
            Ok(Nfs3Result::Ok(_)) => Ok(()),
            Ok(Nfs3Result::Err((s, _))) => Err(nfs_err(s, path)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }
}

#[async_trait::async_trait]
impl Backend for NfsFs {
    async fn list_dir(&self, dir: &str) -> Result<Vec<FileEntry>> {
        let parts = split_virtual(dir)?;
        if self.locate(&parts).is_none() {
            let names = self
                .virtual_children(&parts)
                .ok_or_else(|| CoreError::NotFound(format!("{dir} (hors des exports NFS)")))?;
            let base = normalize_virtual(dir)?;
            let mut out: Vec<FileEntry> = names
                .into_iter()
                .map(|n| FileEntry { path: sftp::join(&base, &n), name: n, is_dir: true, size: 0, modified: None })
                .collect();
            sort_entries(&mut out);
            return Ok(out);
        }
        let (fh, _) = self.resolve(dir).await?;
        self.list_nfs(dir, fh).await
    }

    async fn ensure_dir(&self, path: &str) -> Result<()> {
        match self.resolve(path).await {
            Ok((fh, _)) => {
                let a = self.getattr(&fh, path).await?;
                if matches!(a.type_, ftype3::NF3DIR) {
                    Ok(())
                } else {
                    Err(CoreError::Invalid(format!("{path} existe et n'est pas un dossier")))
                }
            }
            Err(CoreError::NotFound(_)) => self.mkdir_at(path).await,
            Err(e) => Err(e),
        }
    }

    async fn delete(&self, path: &str, is_dir: bool) -> Result<()> {
        let (dir, name, _) = self.parent_of(path).await?;
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        let object = diropargs3 { dir, name: name3(&name) };
        let res = if is_dir {
            c.rmdir(&nfs3::RMDIR3args { object }).await.map(|r| match r {
                Nfs3Result::Ok(_) => None,
                Nfs3Result::Err((s, _)) => Some(s),
            })
        } else {
            c.remove(&nfs3::REMOVE3args { object }).await.map(|r| match r {
                Nfs3Result::Ok(_) => None,
                Nfs3Result::Err((s, _)) => Some(s),
            })
        };
        match res {
            Ok(None) => Ok(()),
            Ok(Some(s)) => Err(nfs_err(s, path)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }

    async fn file_size(&self, path: &str) -> Result<u64> {
        let (fh, _) = self.resolve(path).await?;
        Ok(self.getattr(&fh, path).await?.size)
    }

    async fn put_file(&self, local: &Path, remote: &str, t: &mut Tracker<'_>) -> Result<()> {
        let (dir, name, m) = self.parent_of(remote).await?;
        let mut lf = tokio::fs::File::open(local).await?;
        // Création (ou troncature d'un fichier existant).
        let created = {
            let mut g = self.client().await?;
            let c = g.as_mut().expect("client");
            let args = nfs3::CREATE3args {
                where_: diropargs3 { dir: dir.clone(), name: name3(&name) },
                how: createhow3::UNCHECKED(sattr3 {
                    mode: Nfs3Option::Some(0o644),
                    size: Nfs3Option::Some(0),
                    ..Default::default()
                }),
            };
            match c.create(&args).await {
                Ok(Nfs3Result::Ok(r)) => match r.obj {
                    Nfs3Option::Some(fh) => Ok(Some(fh)),
                    Nfs3Option::None => Ok(None),
                },
                // Serveur qui refuse UNCHECKED sur un fichier existant : troncature explicite.
                Ok(Nfs3Result::Err((nfsstat3::NFS3ERR_EXIST, _))) => Err(()),
                Ok(Nfs3Result::Err((s, _))) => return Err(nfs_err(s, remote)),
                Err(e) => return Err(Self::fail(&mut g, e)),
            }
        };
        let fh = match created {
            Ok(Some(fh)) => fh,
            Ok(None) => self.lookup(&dir, &name).await?.0,
            Err(()) => {
                let (fh, a) = self.lookup(&dir, &name).await?;
                if a.is_some_and(|a| !matches!(a.type_, ftype3::NF3REG)) {
                    return Err(CoreError::Invalid(format!("{remote} existe et n'est pas un fichier")));
                }
                self.truncate(&fh, remote).await?;
                fh
            }
        };
        let mut buf = vec![0u8; m.wtmax as usize];
        let mut offset: u64 = 0;
        loop {
            let n = lf.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let mut sent = 0usize;
            while sent < n {
                let chunk = &buf[sent..n];
                let mut g = self.client().await?;
                let c = g.as_mut().expect("client");
                let args = nfs3::WRITE3args {
                    file: fh.clone(),
                    offset,
                    count: chunk.len() as u32,
                    stable: nfs3::stable_how::FILE_SYNC,
                    data: Opaque::borrowed(chunk),
                };
                let w = match c.write(&args).await {
                    Ok(Nfs3Result::Ok(r)) => r.count as usize,
                    Ok(Nfs3Result::Err((s, _))) => return Err(nfs_err(s, remote)),
                    Err(e) => return Err(Self::fail(&mut g, e)),
                };
                drop(g);
                if w == 0 {
                    return Err(CoreError::Io(format!("{remote} : écriture NFS refusée (0 octet écrit)")));
                }
                let w = w.min(chunk.len());
                sent += w;
                offset += w as u64;
                t.add(w as u64);
            }
        }
        Ok(())
    }

    async fn get_file(&self, remote: &str, local: &Path, t: &mut Tracker<'_>) -> Result<()> {
        let (fh, m) = self.resolve(remote).await?;
        let mut lf = tokio::fs::File::create(local).await?;
        let mut offset: u64 = 0;
        loop {
            let mut g = self.client().await?;
            let c = g.as_mut().expect("client");
            let args = nfs3::READ3args { file: fh.clone(), offset, count: m.rtmax };
            let r = match c.read(&args).await {
                Ok(Nfs3Result::Ok(r)) => r,
                Ok(Nfs3Result::Err((s, _))) => return Err(nfs_err(s, remote)),
                Err(e) => return Err(Self::fail(&mut g, e)),
            };
            drop(g);
            let data: &[u8] = r.data.as_ref();
            if !data.is_empty() {
                lf.write_all(data).await?;
                offset += data.len() as u64;
                t.add(data.len() as u64);
            }
            if r.eof || data.is_empty() {
                break;
            }
        }
        lf.flush().await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl RemoteFs for NfsFs {
    async fn home(&self) -> Result<String> {
        Ok(match self.exports.as_slice() {
            [one] => sftp::join(one, ""),
            _ => "/".into(),
        })
    }
    async fn roots(&self) -> Vec<String> {
        self.exports.iter().map(|e| sftp::join(e, "")).collect()
    }
    async fn list(&self, dir: &str) -> Result<Vec<FileEntry>> {
        self.list_dir(dir).await
    }
    async fn mkdir(&self, path: &str) -> Result<()> {
        self.mkdir_at(path).await
    }
    async fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        // Refus anticipé de supprimer un export.
        self.parent_of(path).await?;
        super::remove_recursive(self, path, is_dir).await
    }
    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (fdir, fname, _) = self.parent_of(from).await?;
        let (tdir, tname, _) = self.parent_of(to).await?;
        // Destination existante : refus (comme SFTP), plutôt qu'un écrasement silencieux.
        if self.lookup(&tdir, &tname).await.is_ok() {
            return Err(CoreError::Io(format!("{to} : existe déjà")));
        }
        let mut g = self.client().await?;
        let c = g.as_mut().expect("client");
        let args = nfs3::RENAME3args {
            from: diropargs3 { dir: fdir, name: name3(&fname) },
            to: diropargs3 { dir: tdir, name: name3(&tname) },
        };
        match c.rename(&args).await {
            Ok(Nfs3Result::Ok(_)) => Ok(()),
            Ok(Nfs3Result::Err((s, _))) => Err(nfs_err(s, from)),
            Err(e) => Err(Self::fail(&mut g, e)),
        }
    }
    async fn upload(&self, local: &Path, remote_dir: &str, cb: &(dyn Fn(Progress) + Send + Sync)) -> Result<()> {
        if self.locate(&split_virtual(remote_dir)?).is_none() {
            return Err(CoreError::Invalid("choisissez d'abord un export".into()));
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
        self.client.lock().await.take();
        self.mounts.lock().await.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfs3_server::memfs::{MemFs, MemFsConfig};
    use nfs3_server::tcp::{NFSTcp, NFSTcpListener};

    async fn server(export: &str) -> u16 {
        let mut cfg = MemFsConfig::default();
        cfg.add_dir("/docs");
        cfg.add_file("/docs/a.txt", b"bonjour".to_vec());
        cfg.add_file("/racine.bin", vec![7u8; 300_000]);
        let fs = MemFs::new(cfg).unwrap();
        let l: NFSTcpListener<MemFs> = nfs3_server::tcp::Builder::new()
            .filesystem(fs)
            .export_name(export)
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let port = l.get_listen_port();
        tokio::spawn(async move {
            let _ = l.handle_forever().await;
        });
        port
    }

    fn target(export: Option<&str>) -> FileTarget {
        FileTarget {
            address: "127.0.0.1".into(),
            username: None,
            password: None,
            access: crate::model::FileAccess { nfs_export: export.map(str::to_string), ..Default::default() },
        }
    }

    #[tokio::test]
    async fn nfs_end_to_end_with_memfs() {
        let port = server("/srv/data").await;
        let fs = NfsFs::open(&target(None), port).await.unwrap();
        assert_eq!(fs.exports, vec!["/srv/data".to_string()]);
        assert_eq!(fs.home().await.unwrap(), "/srv/data/");
        assert_eq!(fs.roots().await, vec!["/srv/data/".to_string()]);

        // Dossiers virtuels au-dessus de l'export.
        let root = fs.list("/").await.unwrap();
        assert_eq!(root.iter().map(|e| (e.name.as_str(), e.path.as_str(), e.is_dir)).collect::<Vec<_>>(), vec![("srv", "/srv", true)]);
        let srv = fs.list("/srv").await.unwrap();
        assert_eq!(srv[0].path, "/srv/data");
        assert!(fs.list("/autre").await.is_err());
        assert!(fs.mkdir("/srv/nouveau").await.is_err(), "hors export");
        assert!(fs.remove("/srv/data", true).await.is_err(), "un export ne se supprime pas");

        // Contenu de l'export.
        let l = fs.list("/srv/data").await.unwrap();
        let names: Vec<_> = l.iter().map(|e| (e.name.as_str(), e.is_dir)).collect();
        assert_eq!(names, vec![("docs", true), ("racine.bin", false)]);
        assert_eq!(l[1].size, 300_000);
        assert!(fs.list("/srv/data/../x").await.is_err());

        // Téléchargement d'un dossier puis d'un gros fichier.
        let dl = tempfile::tempdir().unwrap();
        let last = std::sync::Mutex::new(None::<Progress>);
        let cb = |p: Progress| *last.lock().unwrap() = Some(p);
        fs.download("/srv/data/docs", true, dl.path(), &cb).await.unwrap();
        assert_eq!(std::fs::read(dl.path().join("docs").join("a.txt")).unwrap(), b"bonjour");
        fs.download("/srv/data/racine.bin", false, dl.path(), &cb).await.unwrap();
        assert_eq!(std::fs::read(dl.path().join("racine.bin")).unwrap(), vec![7u8; 300_000]);
        let p = last.lock().unwrap().clone().unwrap();
        assert!(p.finished && p.bytes_done == 300_000 && p.files_done == 1);

        // Envoi d'une arborescence locale.
        let up = tempfile::tempdir().unwrap();
        let src = up.path().join("envoi");
        std::fs::create_dir_all(src.join("sous")).unwrap();
        std::fs::write(src.join("sous").join("b.txt"), vec![1u8; 200_000]).unwrap();
        std::fs::write(src.join("c.txt"), b"c").unwrap();
        fs.upload(&src, "/srv/data/docs", &cb).await.unwrap();
        let p = last.lock().unwrap().clone().unwrap();
        assert!(p.finished && p.files_done == 2 && p.bytes_done == 200_001);
        let l = fs.list("/srv/data/docs/envoi/sous").await.unwrap();
        assert_eq!((l[0].name.as_str(), l[0].size), ("b.txt", 200_000));
        // Ré-envoi : le fichier est écrasé (tronqué), pas concaténé.
        fs.upload(&src, "/srv/data/docs", &cb).await.unwrap();
        let l = fs.list("/srv/data/docs/envoi/sous").await.unwrap();
        assert_eq!(l[0].size, 200_000);

        // mkdir / rename / suppression récursive.
        fs.mkdir("/srv/data/vide").await.unwrap();
        fs.rename("/srv/data/vide", "/srv/data/renomme").await.unwrap();
        assert!(fs.rename("/srv/data/renomme", "/srv/data/docs").await.is_err(), "destination existante");
        fs.remove("/srv/data/renomme", true).await.unwrap();
        fs.remove("/srv/data/docs", true).await.unwrap();
        let names: Vec<_> = fs.list("/srv/data").await.unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["racine.bin".to_string()]);
        fs.close().await;
    }

    #[tokio::test]
    async fn nfs_configured_export_and_errors() {
        let port = server("/").await;
        let fs = NfsFs::open(&target(Some("/")), port).await.unwrap();
        assert_eq!(fs.home().await.unwrap(), "/");
        let l = fs.list("/").await.unwrap();
        assert!(l.iter().any(|e| e.name == "docs" && e.is_dir));
        assert!(matches!(fs.list("/absent").await, Err(CoreError::NotFound(_))));
        // Export inexistant : refus au montage.
        assert!(NfsFs::open(&target(Some("/inexistant")), port).await.is_err());
        // Hôte sans portmapper : échec propre.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(matches!(NfsFs::open(&target(None), closed).await, Err(CoreError::Connect(_))));
    }
}
