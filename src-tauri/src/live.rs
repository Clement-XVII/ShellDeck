//! Supervision en direct d'un hôte et gestionnaire de tâches distant.
//! Une connexion SSH par vue (la boucle de mesure, les actions et les lancements partagent la
//! connexion) ; en WinRM, une session pour la mesure et une session courte par action.
//!
//! Robustesse (VPN : latence, pertes, renégociations) : le flux est découpé en lignes quel que
//! soit le découpage des paquets, un chien de garde détecte un lien bloqué sans fermeture TCP,
//! et la supervision se reconnecte d'elle-même (délais croissants) après une coupure passagère.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use shelldeck_core::livestats::{self, LinuxLaunch, LiveAction, LiveLine};
use shelldeck_core::model::{MachineType, Protocol};
use shelldeck_core::remote::Remote;
use shelldeck_core::ssh::{self, exec::Interpreter, Connection};
use shelldeck_core::winrm::{self, WinrmTarget};
use shelldeck_core::CoreError;
use tauri::ipc::Channel;
use tauri::{Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AppState, CmdResult};

enum LiveLink {
    Ssh(Arc<Connection>),
    Winrm { target: Arc<WinrmTarget>, cancel: Arc<tokio::sync::Notify> },
}

impl LiveLink {
    fn runner(&self) -> Runner {
        match self {
            LiveLink::Ssh(c) => Runner::Ssh(c.clone()),
            LiveLink::Winrm { target, cancel } => Runner::Winrm(target.clone(), cancel.clone()),
        }
    }
    async fn close(&self) {
        match self {
            LiveLink::Ssh(c) => c.disconnect().await,
            LiveLink::Winrm { cancel, .. } => cancel.notify_one(),
        }
    }
}

struct LiveSession {
    link: LiveLink,
    windows: bool,
    host_name: String,
    task: tauri::async_runtime::JoinHandle<()>,
}

#[derive(Default)]
pub struct LiveSessions(Mutex<HashMap<Uuid, LiveSession>>);

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum LiveEvent {
    Connected { windows: bool },
    Sample { data: serde_json::Value },
    Ended { message: String },
    /// Sortie inattendue du poste (erreurs du script), pour le diagnostic.
    Log { text: String },
    /// Liaison perdue : nouvelle tentative dans `delay_secs` secondes.
    #[serde(rename_all = "camelCase")]
    Reconnecting { message: String, attempt: u32, max: u32, delay_secs: u64 },
}

/// Paramètres de connexion conservés pour les reconnexions.
struct Reconnect {
    host_id: Uuid,
    password: Option<Zeroizing<String>>,
    accept: Option<ssh::AcceptKey>,
}

/// Délai d'émission des messages keepalive SSH quand l'hôte n'en définit pas : un lien mort
/// (VPN coupé sans fermeture TCP) est détecté en moins d'une minute.
const LIVE_KEEPALIVE_SECS: u32 = 15;

async fn connect_ssh(app: &tauri::AppHandle, r: &Reconnect) -> Result<Connection, CoreError> {
    let state = app.state::<AppState>();
    let mut chain = {
        let inv = state.inventory.lock().unwrap();
        let vault = state.vault.lock().unwrap();
        ssh::build_chain(&inv, &vault, r.host_id, r.password.clone(), r.accept.clone())?
    };
    for t in chain.iter_mut() {
        t.keepalive_secs.get_or_insert(LIVE_KEEPALIVE_SECS);
    }
    ssh::connect(chain, state.known.clone()).await
}

/// Système du poste SSH : `uname` répond sous Linux/BSD, pas sous Windows (cmd.exe).
/// Délai large et une nouvelle tentative : sur un VPN lent, un échec ne doit pas faire
/// prendre un Linux pour un Windows (le script PowerShell échouerait alors).
async fn detect_windows(conn: &Connection) -> Result<bool, CoreError> {
    let mut last = None;
    for _ in 0..2 {
        match ssh::exec::exec_collect(conn, "uname -s", Duration::from_secs(30)).await {
            Ok((_, out)) => {
                let o = out.to_lowercase();
                return Ok(!["linux", "bsd", "darwin", "sunos"].iter().any(|k| o.contains(k)));
            }
            Err(e) if livestats::is_transient(&e) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| CoreError::Other("détection du système impossible".into())))
}

/// Démarre la supervision ; renvoie l'identifiant de la vue (arrêt : `live_stop`).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn live_start(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    host_id: Uuid,
    interval_secs: u32,
    password: Option<String>,
    accept: Option<ssh::AcceptKey>,
    on_event: Channel<LiveEvent>,
) -> CmdResult<Uuid> {
    let host = state.inventory.lock().unwrap().host(host_id)?.clone();
    let rc = Reconnect { host_id, password: password.filter(|p| !p.is_empty()).map(Zeroizing::new), accept };
    let link = match host.protocol {
        Protocol::Ssh => LiveLink::Ssh(Arc::new(connect_ssh(&app, &rc).await?)),
        Protocol::Winrm => {
            let mut t = {
                let vault = state.vault.lock().unwrap();
                WinrmTarget::from_host(&host, &vault)?
            };
            if t.password.is_none() {
                t.password = rc.password.clone();
            }
            winrm::probe(&t).await?;
            LiveLink::Winrm { target: Arc::new(t), cancel: Arc::new(tokio::sync::Notify::new()) }
        }
        _ => return Err(CoreError::Invalid(format!("{} n'est pas un hôte SSH ni WinRM", host.name))),
    };
    // Système distant : type de l'hôte, sinon détection.
    let windows = match (&link, host.machine_type) {
        (LiveLink::Winrm { .. }, _) => true,
        (LiveLink::Ssh(_), MachineType::Windows) => true,
        (LiveLink::Ssh(_), MachineType::Linux | MachineType::Ubuntu | MachineType::Debian) => false,
        (LiveLink::Ssh(conn), _) => match detect_windows(conn).await {
            Ok(w) => w,
            Err(e) => {
                conn.disconnect().await;
                return Err(e);
            }
        },
    };
    let _ = on_event.send(LiveEvent::Connected { windows });
    let id = Uuid::new_v4();
    let sessions = state.live.clone();
    // Session enregistrée avant le lancement de la tâche (une fin immédiate la retrouve).
    let ready = Arc::new(tokio::sync::Notify::new());
    let ready2 = ready.clone();
    let ev = on_event.clone();
    let task = tauri::async_runtime::spawn(async move {
        ready2.notified().await;
        supervise(app, sessions, id, rc, windows, interval_secs, ev).await;
    });
    state.live.0.lock().unwrap().insert(id, LiveSession { link, windows, host_name: host.name.clone(), task });
    ready.notify_one();
    Ok(id)
}

/// Fin d'un passage du flux de mesure.
struct RoundEnd {
    result: Result<Option<u32>, CoreError>,
    samples: usize,
    /// Dernières lignes qui ne sont pas des mesures (erreurs du script).
    tail: String,
}

/// Exécute le script de mesure jusqu'à sa fin, une erreur ou un silence anormal.
async fn run_round(runner: Runner, windows: bool, interval_secs: u32, ev: &Channel<LiveEvent>) -> RoundEnd {
    let mut samples = 0usize;
    let mut other: Vec<String> = Vec::new();
    let handle = |line: &str, samples: &mut usize, other: &mut Vec<String>| match livestats::parse_line(line) {
        LiveLine::Sample(data) => {
            *samples += 1;
            let _ = ev.send(LiveEvent::Sample { data });
        }
        LiveLine::Bad(len, e) => {
            let _ = ev.send(LiveEvent::Log { text: format!("mesure illisible ({len} octets) : {e}") });
        }
        LiveLine::Text(t) => {
            if other.len() < 40 {
                let _ = ev.send(LiveEvent::Log { text: t.clone() });
            }
            other.push(t);
            if other.len() > 40 {
                other.remove(0);
            }
        }
        LiveLine::Empty => {}
    };
    let mut out = livestats::LineFramer::default();
    let mut err = livestats::LineFramer::default();
    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let last2 = last.clone();
    let stall = livestats::stall_after(interval_secs);
    let result = {
        let mut on_bytes = |b: &[u8], is_err: bool| {
            last2.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
            let f = if is_err { &mut err } else { &mut out };
            for l in f.push(b) {
                handle(&l, &mut samples, &mut other);
            }
        };
        let week = Duration::from_secs(7 * 24 * 3600);
        let stream = async {
            match &runner {
                Runner::Winrm(t, cancel) => winrm::run_script(t, Interpreter::Powershell, &livestats::windows_script(interval_secs), week, Some(cancel.clone()), &mut on_bytes).await,
                Runner::Ssh(c) if windows => ssh::exec::run_script(c, Interpreter::Powershell, &livestats::windows_script(interval_secs), week, &mut on_bytes).await,
                Runner::Ssh(c) => {
                    let cmd = format!("bash -c {}", livestats::sh_quote(&livestats::linux_script(interval_secs)));
                    ssh::exec::exec_stream(c, &cmd, week, &mut on_bytes).await
                }
            }
        };
        // Chien de garde : aucune donnée depuis `stall` (lien mort sans fermeture TCP).
        let watchdog = async {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let quiet = start.elapsed().saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
                if quiet > stall {
                    return quiet;
                }
            }
        };
        tokio::select! {
            r = stream => r,
            q = watchdog => Err(CoreError::Connect(format!("aucune donnée du poste depuis {} s : liaison bloquée", q.as_secs()))),
        }
    };
    for f in [&mut out, &mut err] {
        if let Some(rest) = f.finish() {
            handle(&rest, &mut samples, &mut other);
        }
    }
    let tail = other.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | ");
    RoundEnd { result, samples, tail }
}

/// Boucle de supervision : flux de mesure, puis reconnexion après une coupure passagère.
async fn supervise(app: tauri::AppHandle, sessions: Arc<LiveSessions>, id: Uuid, rc: Reconnect, windows: bool, interval_secs: u32, ev: Channel<LiveEvent>) {
    let mut attempt = 0u32;
    let message = loop {
        let Some(runner) = sessions.0.lock().unwrap().get(&id).map(|s| s.link.runner()) else { return };
        let end = run_round(runner, windows, interval_secs, &ev).await;
        if !sessions.0.lock().unwrap().contains_key(&id) {
            return; // arrêt demandé (live_stop)
        }
        if end.samples > 0 {
            attempt = 0;
        }
        // Erreur définitive, ou script qui s'arrête sans rien produire : pas de nouvelle tentative.
        let lost = match end.result {
            Err(e) if livestats::is_transient(&e) => e.to_string(),
            Err(e) => break e.to_string(),
            Ok(code) if end.samples == 0 => {
                break format!(
                    "le script de mesure s'est arrêté sans rien renvoyer (code {}){}",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                    if end.tail.is_empty() { String::new() } else { format!(" : {}", end.tail) }
                )
            }
            Ok(_) => "flux de mesure interrompu".to_string(),
        };
        // Reconnexion avec délais croissants.
        let mut reason = lost;
        let reconnected = loop {
            attempt += 1;
            if attempt > livestats::MAX_RECONNECTS {
                break None;
            }
            let delay = livestats::reconnect_delay(attempt);
            let _ = ev.send(LiveEvent::Log { text: format!("liaison perdue ({reason}) : nouvelle tentative {attempt}/{} dans {} s", livestats::MAX_RECONNECTS, delay.as_secs()) });
            let _ = ev.send(LiveEvent::Reconnecting { message: reason.clone(), attempt, max: livestats::MAX_RECONNECTS, delay_secs: delay.as_secs() });
            // Ancienne connexion SSH fermée (les actions en cours échouent proprement).
            let old = sessions.0.lock().unwrap().get(&id).map(|s| s.link.runner());
            if let Some(Runner::Ssh(c)) = old {
                c.disconnect().await;
            }
            tokio::time::sleep(delay).await;
            if !sessions.0.lock().unwrap().contains_key(&id) {
                return;
            }
            let res = match sessions.0.lock().unwrap().get(&id).map(|s| s.link.runner()) {
                Some(Runner::Winrm(t, _)) => Err(t),
                Some(Runner::Ssh(_)) => Ok(()),
                None => return,
            };
            let r = match res {
                Ok(()) => connect_ssh(&app, &rc).await.map(|c| Some(Arc::new(c))),
                Err(t) => winrm::probe(&t).await.map(|_| None),
            };
            match r {
                Ok(conn) => break Some(conn),
                Err(e) if livestats::is_transient(&e) => reason = e.to_string(),
                // Erreur définitive (identifiants, clé d'hôte…) : abandon.
                Err(e) => {
                    reason = e.to_string();
                    break None;
                }
            }
        };
        match reconnected {
            None => break format!("liaison perdue : {reason}"),
            Some(conn) => {
                let kept = match sessions.0.lock().unwrap().get_mut(&id) {
                    Some(s) => {
                        if let Some(c) = &conn {
                            s.link = LiveLink::Ssh(c.clone());
                        }
                        true
                    }
                    None => false,
                };
                if !kept {
                    // Vue fermée pendant la reconnexion.
                    if let Some(c) = conn {
                        c.disconnect().await;
                    }
                    return;
                }
                let _ = ev.send(LiveEvent::Log { text: "liaison rétablie".into() });
                let _ = ev.send(LiveEvent::Connected { windows });
            }
        }
    };
    let _ = ev.send(LiveEvent::Ended { message });
    let s = sessions.0.lock().unwrap().remove(&id);
    if let Some(s) = s {
        s.link.close().await;
    }
}

enum Runner {
    Ssh(Arc<Connection>),
    Winrm(Arc<WinrmTarget>, Arc<tokio::sync::Notify>),
}

impl Runner {
    /// Exécute un script court sur la liaison de la vue (SSH : connexion partagée ; WinRM :
    /// session courte, réessayée si son ouverture échoue sur une erreur réseau passagère —
    /// rien n'a alors été exécuté).
    async fn run(&self, windows: bool, interp: Interpreter, script: &str, timeout: Duration) -> Result<(Option<u32>, String), CoreError> {
        let mut attempt = 0;
        loop {
            let mut out = Vec::new();
            let collect = |b: &[u8], _: bool| {
                if out.len() < 4 * 1024 * 1024 {
                    out.extend_from_slice(b)
                }
            };
            let r = match self {
                Runner::Winrm(t, _) => Remote::Winrm(t).run_script(interp, script, timeout, collect).await,
                Runner::Ssh(c) if windows => Remote::Ssh(c).run_script(interp, script, timeout, collect).await,
                Runner::Ssh(c) => ssh::exec::exec_stream(c, script, timeout, collect).await,
            };
            match r {
                Err(e @ CoreError::Connect(_)) if matches!(self, Runner::Winrm(..)) && attempt < 2 && livestats::is_transient(&e) => {
                    attempt += 1;
                    tokio::time::sleep(livestats::reconnect_delay(attempt)).await;
                }
                Err(e) => return Err(e),
                Ok(code) => return Ok((code, shelldeck_core::textdec::decode(&out).trim().to_string())),
            }
        }
    }
}

/// Arrête la supervision et ferme la connexion.
#[tauri::command]
pub async fn live_stop(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    let s = state.live.0.lock().unwrap().remove(&id);
    if let Some(s) = s {
        match &s.link {
            // WinRM : arrêt propre de la boucle distante, puis fin de la tâche.
            LiveLink::Winrm { cancel, .. } => {
                cancel.notify_one();
                let mut task = s.task;
                if tokio::time::timeout(Duration::from_secs(20), &mut task).await.is_err() {
                    task.abort();
                }
            }
            LiveLink::Ssh(conn) => {
                s.task.abort();
                conn.disconnect().await;
            }
        }
    }
    Ok(())
}

fn live_runner(state: &AppState, id: Uuid) -> Result<(Runner, bool, String), CoreError> {
    let map = state.live.0.lock().unwrap();
    let s = map.get(&id).ok_or_else(|| CoreError::NotFound("supervision fermée".into()))?;
    Ok((s.link.runner(), s.windows, s.host_name.clone()))
}

/// Action du gestionnaire de tâches (journalisée dans l'audit). Renvoie le message du poste.
#[tauri::command]
pub async fn live_action(state: State<'_, AppState>, id: Uuid, action: LiveAction) -> CmdResult<String> {
    let (runner, windows, name) = live_runner(&state, id)?;
    let cmd = action.command(windows)?;
    state.audit.log("gestionnaire de tâches", &name, &action.describe());
    let (code, text) = runner.run(windows, Interpreter::Powershell, &cmd, Duration::from_secs(120)).await?;
    if code == Some(0) {
        Ok(text)
    } else {
        // Le message reprend la sortie de la commande : secrets du coffre masqués (C4).
        Err(CoreError::Other(if text.is_empty() { format!("échec (code {code:?})") } else { crate::security::mask(&state.masker, &text) }))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveExecResult {
    pub exit_code: Option<u32>,
    pub output: String,
}

/// Exécute un script sur la liaison de la vue (liste des applications, lancement dans la
/// session) sans rouvrir de connexion SSH : sur un VPN, une négociation de moins.
/// `label` est journalisé dans l'audit. Linux : `script` est une commande shell.
#[tauri::command]
pub async fn live_exec(state: State<'_, AppState>, id: Uuid, interpreter: Interpreter, script: String, timeout_secs: u64, label: String) -> CmdResult<LiveExecResult> {
    let (runner, windows, name) = live_runner(&state, id)?;
    state.audit.log("supervision", &name, &label);
    let (exit_code, output) = runner.run(windows, interpreter, &script, Duration::from_secs(timeout_secs.clamp(10, 1800))).await?;
    let output = state.masker.read().unwrap_or_else(|p| p.into_inner()).mask_exact(&output);
    Ok(LiveExecResult { exit_code, output })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxLaunchScript {
    /// Script lisible (copie, revue).
    pub script: String,
    /// Commande à exécuter par SSH (script encodé, indépendant du shell de connexion).
    pub command: String,
}

/// Script de lancement dans la session graphique d'un poste Linux.
#[tauri::command]
pub fn live_linux_launch_script(options: LinuxLaunch) -> CmdResult<LinuxLaunchScript> {
    Ok(LinuxLaunchScript { script: options.script()?, command: options.ssh_command()? })
}
