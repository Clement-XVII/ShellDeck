//! Enregistrement des sessions au format asciicast v2 (F14), **désactivé par défaut**. Seule la
//! sortie du terminal est enregistrée (jamais la frappe) : un mot de passe saisi à une invite
//! masquée n'apparaît donc pas. Les fichiers restent dans le dossier de données (réservé à
//! l'utilisateur).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

use crate::error::{CoreError, Result};

pub struct Recorder {
    file: std::fs::File,
    start: Instant,
}

impl Recorder {
    pub fn create(dir: &Path, title: &str, cols: u32, rows: u32) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let safe: String = title.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(60).collect();
        let name = format!("{}-{safe}.cast", chrono::Local::now().format("%Y%m%d-%H%M%S"));
        let path = dir.join(name);
        let mut file = std::fs::OpenOptions::new().create_new(true).write(true).open(&path)?;
        crate::fsutil::restrict_to_owner(&path);
        let header = serde_json::json!({
            "version": 2, "width": cols, "height": rows,
            "timestamp": chrono::Utc::now().timestamp(), "title": title
        });
        writeln!(file, "{header}")?;
        Ok(Recorder { file, start: Instant::now() })
    }

    pub fn output(&mut self, bytes: &[u8]) {
        let t = self.start.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(bytes);
        if let Ok(line) = serde_json::to_string(&(t, "o", text)) {
            let _ = writeln!(self.file, "{line}");
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingInfo {
    pub name: String,
    pub size: u64,
    pub modified: Option<chrono::DateTime<chrono::Utc>>,
}

pub fn list(dir: &Path) -> Vec<RecordingInfo> {
    let mut v: Vec<RecordingInfo> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".cast"))
        .filter_map(|e| {
            let md = e.metadata().ok()?;
            Some(RecordingInfo {
                name: e.file_name().to_string_lossy().into_owned(),
                size: md.len(),
                modified: md.modified().ok().map(chrono::DateTime::<chrono::Utc>::from),
            })
        })
        .collect();
    v.sort_by(|a, b| b.name.cmp(&a.name));
    v
}

fn checked(dir: &Path, name: &str) -> Result<PathBuf> {
    if !name.ends_with(".cast") || name.contains(['/', '\\', ':']) || name.starts_with('.') {
        return Err(CoreError::Invalid("nom d'enregistrement invalide".into()));
    }
    Ok(dir.join(name))
}

pub fn read(dir: &Path, name: &str) -> Result<String> {
    let p = checked(dir, name)?;
    if std::fs::metadata(&p)?.len() > 64 * 1024 * 1024 {
        return Err(CoreError::Invalid("enregistrement trop volumineux pour la relecture (64 Mio)".into()));
    }
    Ok(std::fs::read_to_string(p)?)
}

pub fn delete(dir: &Path, name: &str) -> Result<()> {
    Ok(std::fs::remove_file(checked(dir, name)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asciicast_roundtrip_and_name_checks() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Recorder::create(dir.path(), "srv 01/../x", 120, 30).unwrap();
        r.output(b"bonjour\r\n");
        drop(r);
        let l = list(dir.path());
        assert_eq!(l.len(), 1);
        assert!(!l[0].name.contains('/'));
        let text = read(dir.path(), &l[0].name).unwrap();
        let mut lines = text.lines();
        let head: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(head["version"], 2);
        let ev: (f64, String, String) = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(ev.1, "o");
        assert_eq!(ev.2, "bonjour\r\n");
        assert!(read(dir.path(), "../audit.jsonl").is_err());
        delete(dir.path(), &l[0].name).unwrap();
    }
}
