//! Listing du système de fichiers local (volet gauche de l'explorateur SFTP).

use std::path::Path;

use serde::Serialize;

use crate::error::Result;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    /// Secondes depuis l'époque Unix.
    pub modified: Option<u64>,
}

pub fn list(dir: &Path) -> Result<Vec<FileEntry>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let Ok(e) = e else { continue };
        let Ok(md) = e.metadata() else { continue };
        out.push(FileEntry {
            name: e.file_name().to_string_lossy().into_owned(),
            path: e.path().to_string_lossy().into_owned(),
            is_dir: md.is_dir(),
            size: md.len(),
            modified: md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
        });
    }
    sort_entries(&mut out);
    Ok(out)
}

pub fn sort_entries(v: &mut [FileEntry]) {
    v.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// Racines disponibles : lecteurs sous Windows, `/` ailleurs.
pub fn roots() -> Vec<String> {
    if cfg!(windows) {
        (b'A'..=b'Z')
            .map(|c| format!("{}:\\", c as char))
            .filter(|p| Path::new(p).exists())
            .collect()
    } else {
        vec!["/".into()]
    }
}

/// Vrai pour un dossier système (Windows, Program Files) où aucun fichier reçu ne doit être écrit.
pub fn is_system_location(p: &Path) -> bool {
    let norm = |s: &str| s.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let target = norm(&p.to_string_lossy());
    let mut roots: Vec<String> = ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .map(|v| norm(&v))
        .collect();
    if cfg!(windows) && roots.is_empty() {
        roots.push("c:\\windows".into());
    }
    if cfg!(unix) {
        for r in ["/bin", "/sbin", "/usr", "/etc", "/boot", "/lib", "/lib64", "/proc", "/sys"] {
            roots.push(r.to_string());
        }
        let t = p.to_string_lossy().trim_end_matches('/').to_string();
        return roots.iter().any(|r| t == *r || t.starts_with(&format!("{r}/")));
    }
    roots.iter().filter(|r| !r.is_empty()).any(|r| target == *r || target.starts_with(&format!("{r}\\")))
}

#[cfg(test)]
mod system_tests {
    use super::*;

    #[test]
    fn system_locations_are_detected() {
        if cfg!(windows) {
            assert!(is_system_location(Path::new("C:\\Windows\\System32")));
            assert!(is_system_location(Path::new("c:/windows")));
            assert!(!is_system_location(Path::new("C:\\Users\\Public\\Downloads")));
            assert!(!is_system_location(Path::new("C:\\WindowsApps-copie")));
        } else {
            assert!(is_system_location(Path::new("/etc")));
            assert!(!is_system_location(Path::new("/home/u/Téléchargements")));
        }
    }
}
