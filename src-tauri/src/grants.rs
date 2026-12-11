//! Droits d'accès aux fichiers (S11) : l'interface ne transmet jamais de chemin arbitraire aux
//! commandes sensibles. Les boîtes de dialogue sont ouvertes côté Rust ; elles renvoient un jeton
//! lié au chemin choisi et au mode (lecture ou écriture), valable 10 minutes. Une faille de script
//! dans l'interface ne permet donc pas de lire ou d'écrire un fichier que l'utilisateur n'a pas
//! choisi lui-même.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use shelldeck_core::CoreError;
use tauri::State;
use tauri_plugin_dialog::DialogExt;

use crate::{AppState, CmdResult};

const VALIDITY: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PickKind {
    /// Fichier existant à lire.
    Open,
    /// Fichier à créer ou remplacer.
    Save,
    /// Dossier existant (lecture : envoi d'un dossier).
    Folder,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileFilter {
    pub name: String,
    pub extensions: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Picked {
    pub token: String,
    /// Chemin choisi, pour affichage uniquement.
    pub path: String,
}

struct Grant {
    path: PathBuf,
    write: bool,
    expires: Instant,
}

#[derive(Default)]
pub struct Grants(Mutex<HashMap<String, Grant>>);

impl Grants {
    fn insert(&self, path: PathBuf, write: bool) -> String {
        let mut b = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let mut m = self.0.lock().unwrap();
        m.retain(|_, g| g.expires > Instant::now());
        m.insert(token.clone(), Grant { path, write, expires: Instant::now() + VALIDITY });
        token
    }

    /// Chemin associé au jeton, pour l'usage demandé (une lecture ne peut pas servir à écrire).
    pub fn path(&self, token: &str, write: bool) -> CmdResult<PathBuf> {
        let m = self.0.lock().unwrap();
        match m.get(token) {
            Some(g) if g.expires > Instant::now() && (g.write || !write) => Ok(g.path.clone()),
            Some(g) if g.expires <= Instant::now() => Err(CoreError::Invalid("choix de fichier expiré : choisissez-le à nouveau".into())),
            Some(_) => Err(CoreError::Invalid("ce fichier a été choisi en lecture seule".into())),
            None => Err(CoreError::Invalid("accès fichier refusé : le fichier doit être choisi dans une boîte de dialogue".into())),
        }
    }
}

/// Ouvre une boîte de dialogue native et renvoie un jeton d'accès au fichier choisi.
#[tauri::command]
pub async fn pick_path(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    kind: PickKind,
    title: String,
    default_name: Option<String>,
    filters: Option<Vec<FileFilter>>,
) -> CmdResult<Option<Picked>> {
    let mut b = app.dialog().file().set_title(title);
    for f in filters.unwrap_or_default() {
        let exts: Vec<&str> = f.extensions.iter().map(String::as_str).collect();
        b = b.add_filter(f.name, &exts);
    }
    if let Some(n) = default_name.filter(|n| !n.is_empty()) {
        b = b.set_file_name(n);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    match kind {
        PickKind::Open => b.pick_file(move |p| {
            let _ = tx.send(p);
        }),
        PickKind::Save => b.save_file(move |p| {
            let _ = tx.send(p);
        }),
        PickKind::Folder => b.pick_folder(move |p| {
            let _ = tx.send(p);
        }),
    }
    let Some(fp) = rx.await.map_err(|e| CoreError::Other(e.to_string()))? else { return Ok(None) };
    let path = fp.into_path().map_err(|e| CoreError::Other(e.to_string()))?;
    let token = state.grants.insert(path.clone(), kind == PickKind::Save);
    Ok(Some(Picked { token, path: path.to_string_lossy().into_owned() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_bound_to_mode_and_unknown_tokens_rejected() {
        let g = Grants::default();
        let r = g.insert(PathBuf::from("C:/x/lecture.json"), false);
        let w = g.insert(PathBuf::from("C:/x/ecriture.json"), true);
        assert!(g.path(&r, false).is_ok());
        assert!(g.path(&r, true).is_err(), "jeton de lecture inutilisable pour écrire");
        assert!(g.path(&w, true).is_ok());
        assert!(g.path("C:/Windows/System32/config/SAM", false).is_err());
        assert!(g.path("deadbeef", false).is_err());
    }
}
