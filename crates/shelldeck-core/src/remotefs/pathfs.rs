//! Opérations de fichiers sur un chemin réel accessible par le système (chemin UNC Windows,
//! montage GVfs Linux), utilisées par le backend SMB. Toutes les E/S bloquantes passent par
//! `spawn_blocking` (directement ou via `tokio::fs`).

use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{CoreError, Result};
use crate::local_fs::{sort_entries, FileEntry};
use crate::sftp::{self, Tracker};

/// Taille des blocs copiés (les partages réseau préfèrent de gros blocs).
const COPY_CHUNK: usize = 1024 * 1024;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| CoreError::Other(format!("tâche interrompue : {e}")))?
        .map_err(CoreError::from)
}

/// Liste le dossier réel `real` ; les chemins des entrées sont construits sous `vdir`.
/// Les liens symboliques sont présentés comme des fichiers (jamais suivis récursivement).
pub(crate) async fn list(vdir: &str, real: PathBuf) -> Result<Vec<FileEntry>> {
    let vdir = vdir.to_string();
    blocking(move || {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&real)? {
            let Ok(e) = e else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let md = e.metadata().ok();
            out.push(FileEntry {
                path: sftp::join(&vdir, &name),
                is_dir,
                size: if is_dir { 0 } else { md.as_ref().map(|m| m.len()).unwrap_or(0) },
                modified: md
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
                name,
            });
        }
        sort_entries(&mut out);
        Ok(out)
    })
    .await
}

pub(crate) async fn mkdir(real: PathBuf) -> Result<()> {
    blocking(move || std::fs::create_dir(&real)).await
}

pub(crate) async fn ensure_dir(real: PathBuf) -> Result<()> {
    blocking(move || {
        if std::fs::metadata(&real).is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
        std::fs::create_dir(&real)
    })
    .await
}

pub(crate) async fn delete(real: PathBuf, is_dir: bool) -> Result<()> {
    blocking(move || if is_dir { std::fs::remove_dir(&real) } else { std::fs::remove_file(&real) }).await
}

pub(crate) async fn rename(from: PathBuf, to: PathBuf) -> Result<()> {
    blocking(move || {
        if std::fs::symlink_metadata(&to).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "la destination existe déjà"));
        }
        std::fs::rename(&from, &to)
    })
    .await
}

pub(crate) async fn size(real: PathBuf) -> Result<u64> {
    blocking(move || std::fs::metadata(&real).map(|m| m.len())).await
}

/// Copie par blocs avec progression (pas de `fs::copy` : progression et annulation possibles).
pub(crate) async fn copy(from: &Path, to: &Path, t: &mut Tracker<'_>) -> Result<()> {
    let mut src = tokio::fs::File::open(from).await?;
    let mut dst = tokio::fs::File::create(to).await?;
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).await?;
        t.add(n as u64);
    }
    dst.flush().await?;
    Ok(())
}
