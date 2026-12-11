//! Commandes de la page « Statut » (F2) : contrôles, états, notifications Windows.

use std::sync::Arc;

use serde::Serialize;
use shelldeck_core::monitor::{self, Check, CheckState, MonitorEvent, Status};
use shelldeck_core::CoreError;
use tauri::{Emitter, State};
use tauri_plugin_notification::NotificationExt;
use uuid::Uuid;

use crate::{AppState, CmdResult};

/// Branche le moteur sur l'interface (événement « monitor-event ») et les notifications.
pub fn wire(app: &tauri::AppHandle, m: &Arc<monitor::Monitor>) {
    let app = app.clone();
    m.set_sink(Arc::new(move |e: MonitorEvent| {
        if let MonitorEvent::Transition { name, status, message, .. } = &e {
            let (title, body) = match status {
                Status::Down => (format!("⚠ {name} est en panne"), message.clone()),
                Status::Up => (format!("{name} répond à nouveau"), message.clone()),
                Status::Warn => (format!("{name} : attention"), message.clone()),
                Status::Unknown => return,
            };
            let _ = app.notification().builder().title(title).body(body).show();
        }
        let _ = app.emit("monitor-event", &e);
    }));
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorView {
    checks: Vec<Check>,
    states: Vec<CheckState>,
}

#[tauri::command]
pub fn monitor_list(state: State<'_, AppState>) -> MonitorView {
    MonitorView { checks: state.monitor.checks(), states: state.monitor.states() }
}

#[tauri::command]
pub async fn monitor_save(state: State<'_, AppState>, check: Check) -> CmdResult<Check> {
    state.monitor.upsert(check)
}

#[tauri::command]
pub fn monitor_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.monitor.delete(id)
}

#[tauri::command]
pub fn monitor_ack(state: State<'_, AppState>, id: Uuid) {
    state.monitor.acknowledge(id);
}

/// Exécute un contrôle tout de suite (bouton « Tester » ou « Vérifier maintenant »).
#[tauri::command]
pub async fn monitor_run(state: State<'_, AppState>, id: Uuid) -> CmdResult<CheckState> {
    let c = state.monitor.checks().into_iter().find(|c| c.id == id).ok_or_else(|| CoreError::NotFound("contrôle".into()))?;
    Ok(state.monitor.run_once(&c).await)
}

/// Essai d'un contrôle non enregistré (formulaire).
#[tauri::command]
pub async fn monitor_try(check: Check) -> CmdResult<String> {
    monitor::Monitor::validate(&check)?;
    let p = monitor::run_check(&check).await;
    if p.ok {
        Ok(p.message)
    } else {
        Err(CoreError::Connect(p.message))
    }
}

/// Export CSV ou HTML (selon l'extension du fichier choisi).
#[tauri::command]
pub fn monitor_export(state: State<'_, AppState>, token: String) -> CmdResult<()> {
    let path = state.grants.path(&token, true)?;
    let (checks, states) = (state.monitor.checks(), state.monitor.states());
    let html = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
    let bytes = if html { monitor::export_html(&checks, &states).into_bytes() } else { monitor::export_csv(&checks, &states) };
    shelldeck_core::fsutil::atomic_write(&path, &bytes)?;
    Ok(())
}
