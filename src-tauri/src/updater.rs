//! Mise à jour automatique : manifeste `latest.json` publié sur un serveur HTTPS choisi dans
//! les paramètres, installeur signé par la clé ShellDeck (vérifiée avant installation, version
//! signée exigée : pas de retour forcé vers une ancienne version).
//!
//! La version portable n'est pas mise à jour ainsi (remplacer le dossier).

use serde::Serialize;
use shelldeck_core::error::CoreError;
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tauri_plugin_updater::{Updater, UpdaterExt};

use crate::{AppState, CmdResult};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub current: String,
    pub notes: Option<String>,
    pub date: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

fn err(e: impl std::fmt::Display) -> CoreError {
    CoreError::Other(format!("mise à jour : {e}"))
}

fn updater(app: &AppHandle, url: &str) -> CmdResult<Updater> {
    if crate::is_portable() {
        return Err(CoreError::Invalid("version portable : remplacez le dossier par la nouvelle version".into()));
    }
    let url = tauri::Url::parse(url.trim()).map_err(|_| CoreError::Invalid("adresse du serveur de mises à jour invalide".into()))?;
    if url.scheme() != "https" {
        return Err(CoreError::Invalid("le serveur de mises à jour doit être en HTTPS".into()));
    }
    app.updater_builder()
        .endpoints(vec![url])
        .map_err(err)?
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(err)
}

/// Recherche une version plus récente (None : à jour).
#[tauri::command]
pub async fn update_check(app: AppHandle, url: String) -> CmdResult<Option<UpdateInfo>> {
    let u = updater(&app, &url)?.check().await.map_err(err)?;
    Ok(u.map(|u| UpdateInfo { version: u.version.clone(), current: u.current_version.clone(), notes: u.body.clone(), date: u.date.map(|d| d.to_string()) }))
}

/// Télécharge, vérifie la signature et lance l'installeur (l'application se ferme).
#[tauri::command]
pub async fn update_install(app: AppHandle, state: State<'_, AppState>, url: String, on_progress: Channel<UpdateProgress>) -> CmdResult<()> {
    let Some(u) = updater(&app, &url)?.check().await.map_err(err)? else {
        return Err(CoreError::Other("aucune mise à jour disponible".into()));
    };
    state.audit.log("mise à jour", &u.version, "installation d'une nouvelle version");
    let mut done = 0u64;
    u.download_and_install(
        |chunk, total| {
            done += chunk as u64;
            let _ = on_progress.send(UpdateProgress { downloaded: done, total });
        },
        || {},
    )
    .await
    .map_err(err)?;
    // Windows : l'installeur a déjà fermé l'application. Ailleurs : redémarrage.
    app.restart();
}

/// Version courante et mode portable (la mise à jour automatique n'y est pas disponible).
#[tauri::command]
pub fn app_version(app: AppHandle) -> (String, bool) {
    (app.package_info().version.to_string(), crate::is_portable())
}
