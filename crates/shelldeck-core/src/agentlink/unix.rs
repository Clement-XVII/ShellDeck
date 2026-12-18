//! Transport Unix : socket de domaine Unix privée.
//!
//! - dossier parent 0700 appartenant au compte courant (refus s'il appartient à un autre compte
//!   ou s'il s'agit d'un lien symbolique), socket 0600 ;
//! - socket orpheline (processus disparu) supprimée ; socket active = refus (autre instance) ;
//!   un fichier qui n'est pas une socket n'est jamais supprimé ;
//! - identité du pair par `SO_PEERCRED` (uid, pid) et `/proc/<pid>/exe` ; uid différent = refus.
//!   Côté client, l'uid du serveur est vérifié de la même façon.

use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use super::{wait_shutdown, Connections, LinkHandler, LinkLimits, LinkStream, PeerInfo};
use crate::{CoreError, Result};

/// uid effectif du processus courant.
pub(super) fn current_uid() -> u32 {
    // SAFETY : geteuid n'a pas de précondition et ne peut pas échouer.
    unsafe { libc::geteuid() }
}

fn peer_of(stream: &UnixStream) -> std::io::Result<PeerInfo> {
    let cred = stream.peer_cred()?;
    let pid = cred.pid().and_then(|p| u32::try_from(p).ok());
    let exe = pid.and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok());
    Ok(PeerInfo { pid, user: Some(cred.uid().to_string()), exe })
}

fn check_same_user(stream: &UnixStream) -> std::result::Result<PeerInfo, String> {
    let peer = peer_of(stream).map_err(|e| format!("identité du pair : {e}"))?;
    let me = current_uid().to_string();
    if peer.user.as_deref() == Some(me.as_str()) {
        Ok(peer)
    } else {
        Err(format!("pid {:?} sous un autre compte (uid {:?})", peer.pid, peer.user))
    }
}

/// Crée ou vérifie le dossier privé (0700, à nous, pas un lien symbolique).
fn prepare_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| CoreError::Io(format!("dossier du canal agent {} : {e}", dir.display())))?;
    }
    let md = std::fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() {
        return Err(CoreError::Invalid(format!("{} n'est pas un dossier", dir.display())));
    }
    if md.uid() != current_uid() {
        return Err(CoreError::Invalid(format!("{} appartient à un autre compte", dir.display())));
    }
    if md.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Supprime une socket orpheline ; refuse si une instance écoute encore ou si ce n'est pas une socket.
async fn clear_stale(path: &Path) -> Result<()> {
    let Ok(md) = std::fs::symlink_metadata(path) else { return Ok(()) };
    if !md.file_type().is_socket() {
        return Err(CoreError::Invalid(format!("{} existe et n'est pas une socket", path.display())));
    }
    if md.uid() != current_uid() {
        return Err(CoreError::Invalid(format!("{} appartient à un autre compte", path.display())));
    }
    if UnixStream::connect(path).await.is_ok() {
        return Err(CoreError::Io(format!("canal agent {} déjà utilisé par un autre processus", path.display())));
    }
    std::fs::remove_file(path)?;
    Ok(())
}

pub(super) async fn serve(
    endpoint: &str,
    handler: Arc<dyn LinkHandler>,
    mut shutdown: watch::Receiver<bool>,
    limits: LinkLimits,
) -> Result<()> {
    let path = PathBuf::from(endpoint);
    if !path.is_absolute() {
        return Err(CoreError::Invalid(format!("point d'écoute invalide : {endpoint}")));
    }
    // sun_path : 108 octets sous Linux, 104 sous macOS (zéro final compris).
    if endpoint.len() >= 104 {
        return Err(CoreError::Invalid(format!("chemin de socket trop long : {endpoint}")));
    }
    let dir = path.parent().ok_or_else(|| CoreError::Invalid(format!("point d'écoute invalide : {endpoint}")))?;
    prepare_dir(dir)?;
    clear_stale(&path).await?;
    let listener = UnixListener::bind(&path)
        .map_err(|e| CoreError::Io(format!("canal agent {endpoint} indisponible : {e}")))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let ours = std::fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino()))?;
    let mut conns = Connections::new(handler, limits);
    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            r = listener.accept() => match r {
                Ok((stream, _)) => {
                    let peer = check_same_user(&stream);
                    conns.spawn(stream, peer);
                }
                Err(e) => {
                    tracing::warn!("agentlink : accept : {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
    conns.shutdown().await;
    drop(listener);
    // Ne supprime la socket que si c'est encore la nôtre (pas celle d'une instance suivante).
    if std::fs::symlink_metadata(&path).is_ok_and(|m| (m.dev(), m.ino()) == ours) {
        let _ = std::fs::remove_file(&path);
    }
    Ok(())
}

pub(super) async fn connect(endpoint: &str) -> Result<(Box<dyn LinkStream>, PeerInfo)> {
    let stream = UnixStream::connect(endpoint).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => CoreError::Connect(
            "ShellDeck n'écoute pas (application fermée, pont agent désactivé ou coffre verrouillé)".into(),
        ),
        _ => CoreError::Connect(format!("canal ShellDeck : {e}")),
    })?;
    let server = check_same_user(&stream).map_err(|why| CoreError::Connect(format!("serveur du canal refusé : {why}")))?;
    Ok((Box::new(stream), server))
}
