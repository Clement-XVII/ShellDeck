//! Explorateur FTPS (`suppaftp`, rustls + ring). TLS explicite (`AUTH TLS`, port 21) par défaut,
//! implicite (port 990) sur option ; mode passif. Le FTP en clair n'est pas proposé.
//!
//! Confiance au premier usage, comme pour le Bureau à distance : la clé publique du certificat
//! serveur est épinglée dans `known_hosts` sous la clé `ftps://hôte:port` (algorithme
//! `ftps-tls`, empreinte `SHA256:<base64>` de la clé publique). La chaîne d'autorités n'est pas
//! exigée (serveurs internes à certificat auto-signé) : l'épinglage fait la sécurité. La décision
//! est prise juste après la poignée de main TLS, **avant** tout envoi d'identifiants ; les
//! connexions de données TLS doivent présenter la même clé.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::{Digest, Sha256};
use suppaftp::list::File as FtpFile;
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::tokio_rustls::rustls;
use suppaftp::types::FileType;
use suppaftp::{FtpError, Mode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::known_hosts::{Check, KnownHosts};
use crate::local_fs::{sort_entries, FileEntry};
use crate::sftp::{self, Progress, Tracker};
use crate::ssh::AcceptKey;

use super::{split_parent, split_virtual, Backend, FileTarget, RemoteFs, CONNECT_TIMEOUT};

/// Algorithme enregistré dans `known_hosts` pour les certificats FTPS.
pub const ALGO: &str = "ftps-tls";
/// Au-delà de ce délai d'inactivité, la connexion de contrôle est vérifiée (NOOP) avant usage.
const IDLE_CHECK: Duration = Duration::from_secs(45);
const CHUNK: usize = 256 * 1024;

/// Clé `known_hosts` d'un serveur FTPS.
pub fn known_key(host: &str, port: u16) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_lowercase();
    if h.contains(':') {
        format!("ftps://[{h}]:{port}")
    } else {
        format!("ftps://{h}:{port}")
    }
}

/// Empreinte `SHA256:<base64 sans remplissage>` de la clé publique d'un certificat DER
/// (même calcul que le Bureau à distance : bits de `subjectPublicKey`).
pub fn cert_fingerprint(der: &[u8]) -> Result<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| CoreError::Connect(format!("certificat FTPS illisible : {e}")))?;
    let pk = cert.public_key().subject_public_key.data.as_ref();
    Ok(format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(pk))))
}

/// Décision de confiance (avant identifiants). `Ok` = certificat accepté (et enregistré s'il
/// était inconnu et approuvé par l'utilisateur via `accept`).
pub fn decide_trust(known: &Mutex<KnownHosts>, key: &str, fp: &str, accept: Option<&AcceptKey>) -> Result<()> {
    let check = known.lock().unwrap().check(key, fp);
    match check {
        Check::Match => Ok(()),
        Check::Unknown if accept.is_some_and(|a| a.host == key && a.fingerprint == fp) => {
            known.lock().unwrap().add(key, ALGO, fp, fp)?;
            Ok(())
        }
        Check::Unknown => Err(CoreError::UnknownHostKey { host: key.into(), algorithm: ALGO.into(), fingerprint: fp.into() }),
        Check::Changed(old) => Err(CoreError::HostKeyChanged {
            host: key.into(),
            algorithm: ALGO.into(),
            old_fingerprint: old.fingerprint,
            new_fingerprint: fp.into(),
        }),
    }
}

/// Vérificateur rustls : capture l'empreinte du certificat présenté ; une fois épinglé, toute
/// autre clé est refusée (connexions de données). Les signatures de la poignée de main sont
/// vérifiées normalement : le serveur doit détenir la clé privée du certificat épinglé.
#[derive(Debug)]
pub(crate) struct PinVerifier {
    seen: Mutex<Option<String>>,
    pinned: Mutex<Option<String>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinVerifier {
    pub(crate) fn new() -> Self {
        PinVerifier {
            seen: Mutex::new(None),
            pinned: Mutex::new(None),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
    pub(crate) fn seen(&self) -> Option<String> {
        self.seen.lock().unwrap().clone()
    }
    pub(crate) fn pin(&self, fp: &str) {
        *self.pinned.lock().unwrap() = Some(fp.to_string());
    }
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let fp = cert_fingerprint(end_entity.as_ref()).map_err(|e| rustls::Error::General(e.to_string()))?;
        *self.seen.lock().unwrap() = Some(fp.clone());
        match self.pinned.lock().unwrap().as_deref() {
            Some(p) if p != fp => Err(rustls::Error::General("certificat FTPS différent du certificat épinglé".into())),
            _ => Ok(rustls::client::danger::ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn ftp_err(e: FtpError) -> CoreError {
    match e {
        FtpError::ConnectionError(e) => CoreError::Connect(format!("FTPS : {e}")),
        FtpError::SecureError(e) => CoreError::Connect(format!("FTPS (TLS) : {e}")),
        FtpError::UnexpectedResponse(r) => CoreError::Io(format!("réponse du serveur FTPS : {r}")),
        other => CoreError::Io(format!("FTPS : {other}")),
    }
}

/// Erreur qui rend la connexion de contrôle inutilisable.
fn is_fatal(e: &FtpError) -> bool {
    matches!(e, FtpError::ConnectionError(_) | FtpError::SecureError(_) | FtpError::BadResponse)
}

struct Conn {
    s: AsyncRustlsFtpStream,
    mlsd: bool,
    last: Instant,
}

pub struct FtpsFs {
    host: String,
    port: u16,
    implicit: bool,
    user: String,
    pass: Zeroizing<String>,
    /// Empreinte approuvée pour cette session (reconnexions comprises).
    pin: String,
    home: String,
    conn: tokio::sync::Mutex<Option<Conn>>,
}

/// Connexion TCP + TLS (explicite ou implicite). Aucun identifiant n'est envoyé ici.
async fn handshake(host: &str, port: u16, implicit: bool, v: Arc<PinVerifier>) -> Result<AsyncRustlsFtpStream> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Other(format!("TLS : {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(v)
        .with_no_client_auth();
    let connector = AsyncRustlsConnector::from(suppaftp::tokio_rustls::TlsConnector::from(Arc::new(cfg)));
    // Nom présenté (SNI) : le nom d'hôte s'il est valide ; il n'est pas vérifié (épinglage).
    let domain = if rustls::pki_types::ServerName::try_from(host.to_string()).is_ok() { host.to_string() } else { "ftps.invalid".into() };
    let tcp = super::tcp_connect(host, port).await?;
    let fut = async {
        if implicit {
            AsyncRustlsFtpStream::connect_secure_implicit_with_stream(tcp, connector, &domain).await
        } else {
            AsyncRustlsFtpStream::connect_with_stream(tcp).await?.into_secure(connector, &domain).await
        }
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
        Err(_) => Err(CoreError::Connect(format!("{host}:{port} : délai de négociation FTPS dépassé"))),
        Ok(Err(FtpError::UnexpectedResponse(r))) if !implicit => Err(CoreError::Connect(format!(
            "{host}:{port} : le serveur refuse AUTH TLS ({r}) ; FTP en clair non proposé (essayez le mode implicite ?)"
        ))),
        Ok(Err(e)) => Err(ftp_err(e)),
        Ok(Ok(s)) => Ok(s),
    }
}

/// Ouvre une session FTPS avec confiance au premier usage du certificat serveur.
///
/// `known` : la base `known_hosts` de l'application (`state.known`). Certificat inconnu →
/// [`CoreError::UnknownHostKey`] ; différent → [`CoreError::HostKeyChanged`] (mêmes détails que
/// SSH / RDP). `accept` porte l'empreinte approuvée par l'utilisateur (clé `ftps://hôte:port`).
pub async fn open_ftps(t: FileTarget, known: &Mutex<KnownHosts>, accept: Option<&AcceptKey>) -> Result<Arc<dyn RemoteFs>> {
    Ok(Arc::new(FtpsFs::open(&t, known, accept).await?))
}

impl FtpsFs {
    pub(crate) async fn open(t: &FileTarget, known: &Mutex<KnownHosts>, accept: Option<&AcceptKey>) -> Result<Self> {
        let host = t.host();
        if host.is_empty() {
            return Err(CoreError::Invalid("adresse FTPS vide".into()));
        }
        let port = t.access.effective_ftps_port();
        let implicit = t.access.ftps_implicit;
        let v = Arc::new(PinVerifier::new());
        let mut s = handshake(&host, port, implicit, v.clone()).await?;
        let fp = v.seen().ok_or_else(|| CoreError::Connect("certificat FTPS absent".into()))?;
        if let Err(e) = decide_trust(known, &known_key(&host, port), &fp, accept) {
            let _ = tokio::time::timeout(Duration::from_secs(3), s.quit()).await;
            return Err(e);
        }
        v.pin(&fp);
        let mut fs = FtpsFs {
            host,
            port,
            implicit,
            user: t.user().unwrap_or("anonymous").to_string(),
            pass: Zeroizing::new(match t.user() {
                Some(_) => t.pass().unwrap_or_default().to_string(),
                None => "anonymous@".to_string(),
            }),
            pin: fp,
            home: "/".into(),
            conn: tokio::sync::Mutex::new(None),
        };
        let mut c = fs.login(s).await?;
        if let Ok(p) = c.s.pwd().await {
            if p.starts_with('/') {
                fs.home = p;
            }
        }
        c.last = Instant::now();
        *fs.conn.lock().await = Some(c);
        Ok(fs)
    }

    async fn login(&self, mut s: AsyncRustlsFtpStream) -> Result<Conn> {
        let r = tokio::time::timeout(CONNECT_TIMEOUT, s.login(self.user.as_str(), self.pass.as_str())).await;
        match r {
            Err(_) => return Err(CoreError::Connect(format!("{} : délai d'authentification dépassé", self.host))),
            Ok(Err(FtpError::UnexpectedResponse(r))) if r.status.code() == 530 || r.status.code() == 430 => {
                let _ = s.quit().await;
                return Err(CoreError::AuthFailed { host: self.host.clone(), tried: vec!["password".into()] });
            }
            Ok(Err(e)) => return Err(ftp_err(e)),
            Ok(Ok(())) => {}
        }
        s.transfer_type(FileType::Binary).await.map_err(ftp_err)?;
        let feats = s.feat().await.unwrap_or_default();
        let has = |k: &str| feats.keys().any(|f| f.eq_ignore_ascii_case(k));
        if has("EPSV") {
            s.set_mode(Mode::ExtendedPassive);
        } else {
            s.set_mode(Mode::Passive);
            // Serveur derrière un NAT annonçant une adresse privée : on garde l'adresse connue.
            s.set_passive_nat_workaround(true);
        }
        Ok(Conn { s, mlsd: has("MLST") || has("MLSD"), last: Instant::now() })
    }

    /// Reconnexion (certificat comparé à l'empreinte approuvée, avant identifiants).
    async fn reconnect(&self) -> Result<Conn> {
        let v = Arc::new(PinVerifier::new());
        let mut s = handshake(&self.host, self.port, self.implicit, v.clone()).await?;
        let fp = v.seen().unwrap_or_default();
        if fp != self.pin {
            let _ = tokio::time::timeout(Duration::from_secs(3), s.quit()).await;
            return Err(CoreError::HostKeyChanged {
                host: known_key(&self.host, self.port),
                algorithm: ALGO.into(),
                old_fingerprint: self.pin.clone(),
                new_fingerprint: fp,
            });
        }
        v.pin(&fp);
        self.login(s).await
    }

    /// Connexion de contrôle vivante (vérifiée après inactivité, rétablie au besoin).
    async fn conn(&self) -> Result<tokio::sync::MutexGuard<'_, Option<Conn>>> {
        let mut g = self.conn.lock().await;
        if let Some(c) = g.as_mut() {
            if c.last.elapsed() > IDLE_CHECK {
                let alive = matches!(tokio::time::timeout(Duration::from_secs(10), c.s.noop()).await, Ok(Ok(())));
                if !alive {
                    *g = None;
                }
            }
        }
        if g.is_none() {
            *g = Some(self.reconnect().await?);
        }
        if let Some(c) = g.as_mut() {
            c.last = Instant::now();
        }
        Ok(g)
    }

    /// Exécute une commande ; une erreur de transport abandonne la connexion.
    async fn run<T>(
        &self,
        f: impl for<'a> FnOnce(&'a mut Conn) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<T, FtpError>> + Send + 'a>>,
    ) -> Result<T> {
        let mut g = self.conn().await?;
        let c = g.as_mut().expect("connexion");
        let r = f(c).await;
        if let Some(c) = g.as_mut() {
            c.last = Instant::now();
        }
        r.map_err(|e| {
            if is_fatal(&e) {
                *g = None;
            }
            ftp_err(e)
        })
    }

    fn parse_listing(dir: &str, lines: &[String], mlsd: bool) -> Vec<FileEntry> {
        let mut out = Vec::new();
        for l in lines {
            // En-tête « total N » de `ls -l` (sinon pris pour un nom de fichier).
            if !mlsd && l.trim_start().to_ascii_lowercase().starts_with("total ") {
                continue;
            }
            let f = if mlsd { suppaftp::list::ListParser::parse_mlsd(l) } else { l.parse::<FtpFile>() };
            let Ok(f) = f else { continue };
            let name = f.name().to_string();
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                continue;
            }
            let is_dir = f.is_directory();
            out.push(FileEntry {
                path: sftp::join(dir, &name),
                is_dir,
                size: if is_dir { 0 } else { f.size() as u64 },
                modified: f.modified().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()).filter(|s| *s > 0),
                name,
            });
        }
        sort_entries(&mut out);
        out
    }

    fn check(path: &str) -> Result<()> {
        split_virtual(path).map(|_| ())
    }
}

#[async_trait::async_trait]
impl Backend for FtpsFs {
    async fn list_dir(&self, dir: &str) -> Result<Vec<FileEntry>> {
        Self::check(dir)?;
        let d = dir.to_string();
        let (lines, mlsd) = self
            .run(move |c| {
                Box::pin(async move {
                    if c.mlsd {
                        c.s.mlsd(Some(&d)).await.map(|l| (l, true))
                    } else {
                        c.s.list(Some(&d)).await.map(|l| (l, false))
                    }
                })
            })
            .await?;
        Ok(Self::parse_listing(dir, &lines, mlsd))
    }

    async fn ensure_dir(&self, path: &str) -> Result<()> {
        Self::check(path)?;
        let p = path.to_string();
        if self.run(move |c| Box::pin(async move { c.s.mkdir(&p).await })).await.is_ok() {
            return Ok(());
        }
        // Déjà présent ? (le serveur répond 550 dans les deux cas)
        let (parent, name) = split_parent(path)?;
        let exists = self.list_dir(&parent).await?.into_iter().any(|e| e.is_dir && e.name == name);
        if exists {
            Ok(())
        } else {
            Err(CoreError::Io(format!("{path} : création du dossier refusée")))
        }
    }

    async fn delete(&self, path: &str, is_dir: bool) -> Result<()> {
        Self::check(path)?;
        let p = path.to_string();
        self.run(move |c| Box::pin(async move { if is_dir { c.s.rmdir(&p).await } else { c.s.rm(&p).await } }))
            .await
    }

    async fn file_size(&self, path: &str) -> Result<u64> {
        Self::check(path)?;
        let p = path.to_string();
        Ok(self.run(move |c| Box::pin(async move { c.s.size(&p).await })).await? as u64)
    }

    async fn put_file(&self, local: &Path, remote: &str, t: &mut Tracker<'_>) -> Result<()> {
        Self::check(remote)?;
        let mut lf = tokio::fs::File::open(local).await?;
        let mut g = self.conn().await?;
        let c = g.as_mut().expect("connexion");
        let mut ds = match c.s.put_with_stream(remote).await {
            Ok(ds) => ds,
            Err(e) => {
                if is_fatal(&e) {
                    *g = None;
                }
                return Err(ftp_err(e));
            }
        };
        let mut buf = vec![0u8; CHUNK];
        let copy: std::io::Result<()> = async {
            loop {
                let n = lf.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                ds.write_all(&buf[..n]).await?;
                t.add(n as u64);
            }
            Ok(())
        }
        .await;
        if let Err(e) = copy {
            drop(ds);
            *g = None; // transfert interrompu : état du canal de contrôle incertain
            return Err(CoreError::Io(format!("{remote} : {e}")));
        }
        let r = ds.finish().await;
        if let Some(c) = g.as_mut() {
            c.last = Instant::now();
        }
        r.map_err(|e| {
            if is_fatal(&e) {
                *g = None;
            }
            ftp_err(e)
        })
    }

    async fn get_file(&self, remote: &str, local: &Path, t: &mut Tracker<'_>) -> Result<()> {
        Self::check(remote)?;
        let mut lf = tokio::fs::File::create(local).await?;
        let mut g = self.conn().await?;
        let c = g.as_mut().expect("connexion");
        let mut ds = match c.s.retr_as_stream(remote).await {
            Ok(ds) => ds,
            Err(e) => {
                if is_fatal(&e) {
                    *g = None;
                }
                return Err(ftp_err(e));
            }
        };
        let mut buf = vec![0u8; CHUNK];
        let copy: std::io::Result<()> = async {
            loop {
                let n = ds.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                lf.write_all(&buf[..n]).await?;
                t.add(n as u64);
            }
            lf.flush().await
        }
        .await;
        if let Err(e) = copy {
            drop(ds);
            *g = None;
            return Err(CoreError::Io(format!("{remote} : {e}")));
        }
        let r = ds.finish().await;
        if let Some(c) = g.as_mut() {
            c.last = Instant::now();
        }
        r.map_err(|e| {
            if is_fatal(&e) {
                *g = None;
            }
            ftp_err(e)
        })
    }
}

#[async_trait::async_trait]
impl RemoteFs for FtpsFs {
    async fn home(&self) -> Result<String> {
        Ok(self.home.clone())
    }
    async fn roots(&self) -> Vec<String> {
        let mut v = vec!["/".to_string()];
        if self.home != "/" {
            v.push(sftp::join(&self.home, ""));
        }
        v
    }
    async fn list(&self, dir: &str) -> Result<Vec<FileEntry>> {
        self.list_dir(dir).await
    }
    async fn mkdir(&self, path: &str) -> Result<()> {
        Self::check(path)?;
        let p = path.to_string();
        self.run(move |c| Box::pin(async move { c.s.mkdir(&p).await })).await
    }
    async fn remove(&self, path: &str, is_dir: bool) -> Result<()> {
        split_parent(path)?; // jamais la racine
        super::remove_recursive(self, path, is_dir).await
    }
    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        split_parent(from)?;
        split_parent(to)?;
        let (f, t) = (from.to_string(), to.to_string());
        self.run(move |c| Box::pin(async move { c.s.rename(&f, &t).await })).await
    }
    async fn upload(&self, local: &Path, remote_dir: &str, cb: &(dyn Fn(Progress) + Send + Sync)) -> Result<()> {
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
        if let Some(mut c) = self.conn.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), c.s.quit()).await;
        }
    }
}

#[cfg(test)]
mod tests;
