//! Couche Tauri : expose le cœur métier (`shelldeck-core`) au frontend via des commandes
//! IPC. Aucune logique métier ici, uniquement de l'adaptation et de la gestion d'état.

mod admin;
mod grants;
mod tunnels;
mod live;
mod monitoring;
mod updater;
mod rdp;
pub mod security;
mod factors;
mod keywatch;
mod unlock2fa;
mod agent;
mod crashlog;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use shelldeck_core::backup::{Backup, BackupSummary, RestoreReport};
use shelldeck_core::csv_import::{self, CsvMapping, CsvPreview, ImportDefaults, ImportReport};
use shelldeck_core::history::History;
use shelldeck_core::inventory::{Inventory, InventoryData};
use shelldeck_core::known_hosts::{KnownHostEntry, KnownHosts};
use shelldeck_core::local_fs::{self, FileEntry};
use shelldeck_core::model::{Folder, Host, MachineType, Protocol};
use shelldeck_core::netscan::NetState;
use shelldeck_core::rawterm;
use shelldeck_core::session::{EventSink, SessionEvent, SessionInput, SessionManager};
use shelldeck_core::remotefs::{self, FileManager, FileProto, FileTarget, RemoteFs};
use shelldeck_core::sftp::{Progress, SftpConn};
use shelldeck_core::ssh::{self, forward, shell, AcceptKey};
use shelldeck_core::vault::{CredentialSummary, Secret, Vault, VaultFolder};
use shelldeck_core::CoreError;
use tauri::ipc::Channel;
use tauri::{Emitter, Manager, RunEvent, State};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

type CmdResult<T> = Result<T, CoreError>;

pub struct AppState {
    pub(crate) inventory: Mutex<Inventory>,
    pub(crate) vault: Arc<Mutex<Vault>>,
    pub(crate) known: Arc<Mutex<KnownHosts>>,
    pub(crate) sessions: Arc<SessionManager>,
    /// Explorateurs de fichiers ouverts (SFTP, SMB, FTPS, NFS).
    pub(crate) files: FileManager,
    pub(crate) history: Arc<History>,
    pub(crate) net: Arc<NetState>,
    /// Tâches longues annulables (actions de masse, scans).
    pub(crate) jobs: Arc<Mutex<HashMap<Uuid, tauri::async_runtime::JoinHandle<()>>>>,
    /// Relais de sortie des sessions interactives (permet le détachement en fenêtre).
    pub(crate) outputs: Arc<Mutex<HashMap<Uuid, Arc<SessionOutput>>>>,
    /// Onglets en transit vers une fenêtre détachée.
    pub(crate) detached: Mutex<HashMap<String, serde_json::Value>>,
    /// Jetons d'accès aux fichiers choisis dans une boîte de dialogue (S11).
    pub(crate) grants: grants::Grants,
    /// Tunnels nommés (F11).
    pub(crate) tunnels: tunnels::Tunnels,
    /// Surveillance (page Statut, F2).
    pub(crate) monitor: Arc<shelldeck_core::monitor::Monitor>,
    /// Sauvegardes de configuration des équipements (F5).
    pub(crate) configs_dir: PathBuf,
    /// Reprise des jobs par vagues (F8).
    pub(crate) wave_gates: Arc<Mutex<HashMap<Uuid, Arc<tokio::sync::Notify>>>>,
    /// Historique IP ↔ MAC (F10).
    pub(crate) arp: shelldeck_core::drift::ArpHistory,
    /// Dossier de données de l'application.
    pub(crate) data_dir: PathBuf,
    /// Journal d'audit chaîné (F14).
    pub(crate) audit: shelldeck_core::audit::AuditLog,
    /// Vues de supervision en direct ouvertes.
    pub(crate) live: Arc<live::LiveSessions>,
    /// Bureaux à distance intégrés ouverts.
    pub(crate) rdp: Arc<rdp::RdpSessions>,
    /// Dictionnaire de masquage des secrets du coffre (C4), vide quand le coffre est verrouillé.
    pub(crate) masker: Arc<std::sync::RwLock<shelldeck_core::redact::SecretMasker>>,
    /// Crochets appelés par `security::lock_all` (pont agent…).
    pub(crate) lock_hooks: Mutex<Vec<security::LockHook>>,
    /// Minuteur d'inactivité et réglages de verrouillage (C1, C2).
    pub(crate) security: security::Security,
    /// Pont « Agent IA » (courtier, canal local, intégrité de l'inventaire).
    pub(crate) agent: agent::AgentBridge,
}

fn secret(mut s: String) -> Secret {
    let out = Secret::new(s.clone());
    s.zeroize();
    out
}

fn opt_secret(s: Option<String>) -> Option<Secret> {
    s.filter(|s| !s.is_empty()).map(secret)
}

// ───────────────────────────── Inventaire ─────────────────────────────

#[tauri::command]
fn inventory_get(state: State<'_, AppState>) -> InventoryData {
    state.inventory.lock().unwrap().data.clone()
}

#[tauri::command]
fn host_save(state: State<'_, AppState>, host: Host) -> CmdResult<Host> {
    state.inventory.lock().unwrap().upsert_host(host)
}

/// Lecture des ordinateurs de l'annuaire depuis ce poste (identifiants du coffre facultatifs).
#[tauri::command]
async fn ad_query_local(state: State<'_, AppState>, server: String, base: String, credential_id: Option<Uuid>) -> CmdResult<String> {
    let (user, pw) = match credential_id {
        Some(id) => {
            let v = state.vault.lock().unwrap();
            let user = match &v.get(id)?.secret {
                shelldeck_core::vault::CredentialSecret::Password { username, .. } => username.clone(),
                _ => None,
            };
            let user = user.filter(|u| !u.is_empty()).ok_or_else(|| shelldeck_core::error::CoreError::Invalid("l'entrée du coffre doit contenir un nom d'utilisateur (DOMAINE\\utilisateur)".into()))?;
            (Some(user), Some(v.reveal_password(id)?))
        }
        None => (None, None),
    };
    state.audit.log("annuaire", if server.trim().is_empty() { "domaine du poste" } else { server.trim() }, "lecture des ordinateurs Active Directory");
    shelldeck_core::ad::query_local(&server, &base, user.as_deref(), pw.as_deref().map(|p| p.as_str())).await
}

/// Mot de passe LAPS d'un hôte, lu dans l'annuaire avec le compte Windows courant (action journalisée).
#[tauri::command]
async fn laps_read(state: State<'_, AppState>, host_id: Uuid) -> CmdResult<shelldeck_core::laps::LapsPassword> {
    let (address, name) = {
        let inv = state.inventory.lock().unwrap();
        let h = inv.host(host_id)?;
        (h.address.clone(), h.name.clone())
    };
    let computer = shelldeck_core::laps::computer_name(&address, &name);
    state.audit.log("laps", &computer, "lecture du mot de passe LAPS");
    shelldeck_core::laps::read(&computer, "", None, None).await
}

/// Script de lecture de l'annuaire, à exécuter via SSH sur un contrôleur de domaine.
#[tauri::command]
fn ad_script(server: String, base: String) -> String {
    shelldeck_core::ad::script(&server, &base, None)
}

#[tauri::command]
fn hosts_reorder(state: State<'_, AppState>, folder_id: Option<Uuid>, ids: Vec<Uuid>) -> CmdResult<()> {
    state.inventory.lock().unwrap().reorder_hosts(folder_id, &ids)
}

#[tauri::command]
fn host_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    let name = state.inventory.lock().unwrap().host(id).map(|h| h.name.clone()).unwrap_or_default();
    state.audit.log("inventaire", &name, "suppression de l'hôte");
    state.inventory.lock().unwrap().delete_host(id)
}

#[tauri::command]
fn folder_save(state: State<'_, AppState>, folder: Folder) -> CmdResult<Folder> {
    state.inventory.lock().unwrap().upsert_folder(folder)
}

#[tauri::command]
fn folder_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.inventory.lock().unwrap().delete_folder(id)
}

#[tauri::command]
fn csv_preview(state: State<'_, AppState>, token: String) -> CmdResult<CsvPreview> {
    csv_import::preview(&state.grants.path(&token, false)?)
}

#[tauri::command]
fn csv_import(
    state: State<'_, AppState>,
    token: String,
    mapping: CsvMapping,
    defaults: ImportDefaults,
) -> CmdResult<ImportReport> {
    let path = state.grants.path(&token, false)?;
    let mut inv = state.inventory.lock().unwrap();
    csv_import::import(&path, &mapping, &defaults, &mut inv)
}

// ───────────────────────────── Coffre ─────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultStatus {
    exists: bool,
    unlocked: bool,
}

#[tauri::command]
fn vault_status(state: State<'_, AppState>) -> VaultStatus {
    let v = state.vault.lock().unwrap();
    VaultStatus {
        exists: v.exists(),
        unlocked: v.is_unlocked(),
    }
}

/// Exécute une opération coûteuse (Argon2id) hors du thread d'E/S.
async fn with_vault_blocking<T: Send + 'static>(
    vault: Arc<Mutex<Vault>>,
    f: impl FnOnce(&mut Vault) -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(move || f(&mut vault.lock().unwrap()))
        .await
        .map_err(|e| CoreError::Other(e.to_string()))?
}

#[tauri::command]
async fn vault_create(state: State<'_, AppState>, password: String) -> CmdResult<()> {
    let pw = Zeroizing::new(password);
    let r = with_vault_blocking(state.vault.clone(), move |v| v.create(&pw)).await;
    security::refresh_masker(&state);
    r
}

#[tauri::command]
async fn vault_unlock(app: tauri::AppHandle, state: State<'_, AppState>, password: String) -> CmdResult<unlock2fa::UnlockOutcome> {
    // Second facteur éventuel (A2F au déverrouillage, clé de sécurité absente) : voir `unlock2fa`.
    unlock2fa::vault_unlock(&app, &state, password).await
}

/// Verrouillage manuel : passe par le verrouillage centralisé (tâches annulées, crochets, audit).
#[tauri::command]
fn vault_lock(app: tauri::AppHandle, state: State<'_, AppState>) {
    security::lock_all(&app, &state, security::LockReason::Manual);
}

#[tauri::command]
async fn vault_change_password(state: State<'_, AppState>, current: String, new: String) -> CmdResult<()> {
    let (c, n) = (Zeroizing::new(current), Zeroizing::new(new));
    with_vault_blocking(state.vault.clone(), move |v| v.change_password(&c, &n)).await
}

#[tauri::command]
async fn vault_export(state: State<'_, AppState>, token: String, password: String) -> CmdResult<()> {
    let pw = Zeroizing::new(password);
    let path = state.grants.path(&token, true)?;
    with_vault_blocking(state.vault.clone(), move |v| v.export(&path, &pw)).await
}

#[tauri::command]
fn vault_list(state: State<'_, AppState>) -> CmdResult<Vec<CredentialSummary>> {
    state.vault.lock().unwrap().list()
}

#[tauri::command]
fn vault_add_key(
    state: State<'_, AppState>,
    name: String,
    private_key: String,
    passphrase: Option<String>,
) -> CmdResult<CredentialSummary> {
    security::vault_change(&state, |v| v.add_private_key(name, secret(private_key), opt_secret(passphrase)))
}

#[tauri::command]
fn vault_import_key_file(
    state: State<'_, AppState>,
    name: String,
    token: String,
    passphrase: Option<String>,
) -> CmdResult<CredentialSummary> {
    let path = state.grants.path(&token, false)?;
    let pem = std::fs::read_to_string(&path)?;
    let name = if name.trim().is_empty() {
        PathBuf::from(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        name
    };
    security::vault_change(&state, |v| v.add_private_key(name, secret(pem), opt_secret(passphrase)))
}

#[tauri::command]
fn vault_generate_key(state: State<'_, AppState>, name: String, comment: String) -> CmdResult<CredentialSummary> {
    security::vault_change(&state, |v| v.generate_key(name, comment))
}

#[tauri::command]
fn vault_add_password(
    state: State<'_, AppState>,
    name: String,
    username: Option<String>,
    password: String,
) -> CmdResult<CredentialSummary> {
    security::vault_change(&state, |v| v.add_password(name, username.filter(|u| !u.is_empty()), secret(password)))
}

#[tauri::command]
async fn vault_import_backup(state: State<'_, AppState>, token: String, password: String) -> CmdResult<usize> {
    let pw = Zeroizing::new(password);
    let path = state.grants.path(&token, false)?;
    let r = with_vault_blocking(state.vault.clone(), move |v| v.import_backup(&path, &pw)).await;
    security::refresh_masker(&state);
    r
}

// ───────────────────────────── Sauvegarde complète ─────────────────────────────

/// Exporte inventaire, clés d'hôte, corrections et préférences dans une sauvegarde chiffrée
/// (v2, mot de passe obligatoire) ; le coffre est inclus si `include_vault`.
#[tauri::command]
async fn backup_export(
    state: State<'_, AppState>,
    token: String,
    ui_prefs: serde_json::Value,
    password: String,
    include_vault: bool,
) -> CmdResult<BackupSummary> {
    let password = Zeroizing::new(password);
    let inventory = state.inventory.lock().unwrap().data.clone();
    let known = state.known.lock().unwrap().entries();
    let corrections = state.net.corrections.read().unwrap().clone();
    let vault = if include_vault {
        let pw = password.clone();
        Some(with_vault_blocking(state.vault.clone(), move |v| v.export_bytes(&pw)).await?)
    } else {
        None
    };
    let b = Backup::new(inventory, known, corrections, ui_prefs, vault)?;
    let summary = b.summary();
    state.audit.log("sauvegarde", "export", &format!("{} hôte(s), coffre {}", summary.hosts, if summary.has_vault { "inclus" } else { "exclu" }));
    let path = state.grants.path(&token, true)?;
    tauri::async_runtime::spawn_blocking(move || b.write_encrypted(&path, &password))
        .await
        .map_err(|e| CoreError::Other(e.to_string()))??;
    Ok(summary)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupInspection {
    summary: BackupSummary,
    /// Changements sensibles sur des hôtes existants (adresse, identifiants…).
    changes: Vec<shelldeck_core::inventory::SensitiveChange>,
}

/// Lit le résumé d'une sauvegarde (mot de passe obligatoire pour une v2) et les changements
/// sensibles qu'elle apporterait à l'inventaire actuel.
#[tauri::command]
async fn backup_inspect(state: State<'_, AppState>, token: String, password: Option<String>) -> CmdResult<BackupInspection> {
    let pw = password.map(Zeroizing::new);
    let path = state.grants.path(&token, false)?;
    let b = tauri::async_runtime::spawn_blocking(move || Backup::open(&path, pw.as_deref().map(|s| s.as_str())))
        .await
        .map_err(|e| CoreError::Other(e.to_string()))??;
    let changes = b.changes_against(&state.inventory.lock().unwrap().data);
    Ok(BackupInspection { summary: b.summary(), changes })
}

/// Restaure une sauvegarde. Le coffre est traité en premier : un mauvais mot de passe arrête
/// tout avant la moindre modification. Les changements sensibles ne sont appliqués que si
/// `apply_sensitive_changes`.
#[tauri::command]
async fn backup_restore(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    token: String,
    password: Option<String>,
    replace: bool,
    apply_sensitive_changes: bool,
) -> CmdResult<RestoreReport> {
    let pw = password.filter(|p| !p.is_empty()).map(Zeroizing::new);
    let pw2 = pw.clone();
    let path = state.grants.path(&token, false)?;
    let b = tauri::async_runtime::spawn_blocking(move || Backup::open(&path, pw2.as_deref().map(|s| s.as_str())))
        .await
        .map_err(|e| CoreError::Other(e.to_string()))??;
    let (b, credentials) = match pw {
        Some(pw) if b.vault.is_some() => {
            with_vault_blocking(state.vault.clone(), move |v| {
                let n = b.restore_vault(v, &pw)?;
                Ok((b, n))
            })
            .await?
        }
        _ => (b, None),
    };
    let mut report = {
        let mut inv = state.inventory.lock().unwrap();
        let mut known = state.known.lock().unwrap();
        b.restore_config(replace, apply_sensitive_changes, &mut inv, &mut known, &state.net)?
    };
    report.credentials = credentials;
    security::refresh_masker(&state);
    state.audit.log("sauvegarde", "restauration", &format!("{} hôte(s), {} changement(s) sensible(s){}", report.hosts, report.changes.len(), if report.applied_sensitive { " appliqués" } else { "" }));
    let _ = app.emit("inventory-changed", ());
    Ok(report)
}

#[tauri::command]
fn vault_rename(state: State<'_, AppState>, id: Uuid, name: String) -> CmdResult<()> {
    state.vault.lock().unwrap().rename(id, name)
}

/// Affiche un mot de passe du coffre (action journalisée).
#[tauri::command]
fn vault_reveal_password(state: State<'_, AppState>, id: Uuid, master: Option<String>) -> CmdResult<String> {
    let master = master.map(Zeroizing::new);
    let pw = state.vault.lock().unwrap().reveal_password_reauth(id, master.as_deref().map(|s| s.as_str()))?;
    state.audit.log("coffre", &id.to_string(), "affichage d'un mot de passe");
    Ok(pw.to_string())
}

/// Modifie l'utilisateur et éventuellement le mot de passe d'une entrée (action journalisée).
#[tauri::command]
fn vault_update_password(state: State<'_, AppState>, id: Uuid, username: Option<String>, password: Option<String>) -> CmdResult<()> {
    let pw = password.filter(|p| !p.is_empty()).map(secret);
    let changed = pw.is_some();
    security::vault_change(&state, |v| v.update_password(id, username, pw))?;
    state.audit.log("coffre", &id.to_string(), if changed { "modification d'un mot de passe" } else { "modification de l'utilisateur" });
    Ok(())
}

/// Supprime plusieurs machines connues en une fois.
#[tauri::command]
fn known_hosts_remove_many(state: State<'_, AppState>, hosts: Vec<String>) -> CmdResult<usize> {
    let n = state.known.lock().unwrap().remove_many(&hosts)?;
    state.audit.log("known_hosts", &format!("{n} machine(s)"), "suppression groupée");
    Ok(n)
}

#[tauri::command]
fn vault_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.audit.log("coffre", &id.to_string(), "suppression d'une entrée");
    security::vault_change(&state, |v| v.delete(id))
}

#[tauri::command]
fn vault_folders(state: State<'_, AppState>) -> CmdResult<Vec<VaultFolder>> {
    state.vault.lock().unwrap().folders()
}

#[tauri::command]
fn vault_folder_save(state: State<'_, AppState>, folder: VaultFolder) -> CmdResult<VaultFolder> {
    state.vault.lock().unwrap().folder_save(folder)
}

#[tauri::command]
fn vault_folder_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.vault.lock().unwrap().folder_delete(id)
}

#[tauri::command]
fn vault_set_folder(state: State<'_, AppState>, id: Uuid, folder_id: Option<Uuid>) -> CmdResult<()> {
    state.vault.lock().unwrap().set_folder(id, folder_id)
}

// ───────────────────────────── Clés d'hôte ─────────────────────────────

#[tauri::command]
fn known_hosts_list(state: State<'_, AppState>) -> Vec<KnownHostEntry> {
    state.known.lock().unwrap().list()
}

#[tauri::command]
fn known_hosts_remove(state: State<'_, AppState>, host: String) -> CmdResult<()> {
    state.known.lock().unwrap().remove(&host)
}

// ───────────────────────────── SSH ─────────────────────────────

pub(crate) fn prepare_chain(
    state: &AppState,
    host_id: Uuid,
    password: Option<String>,
    accept: Option<AcceptKey>,
) -> CmdResult<(Vec<ssh::Target>, Host)> {
    let inv = state.inventory.lock().unwrap();
    let vault = state.vault.lock().unwrap();
    let host = inv.host(host_id)?.clone();
    let chain = ssh::build_chain(
        &inv,
        &vault,
        host_id,
        password.filter(|p| !p.is_empty()).map(Zeroizing::new),
        accept,
    )?;
    Ok((chain, host))
}

/// Ouvre une session interactive selon le protocole de l'hôte (SSH, Telnet, TCP brut, série).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn session_open(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    host_id: Uuid,
    cols: u32,
    rows: u32,
    password: Option<String>,
    accept: Option<AcceptKey>,
    on_event: Channel<SessionEvent>,
    record: Option<bool>,
) -> CmdResult<Uuid> {
    let host = state.inventory.lock().unwrap().host(host_id)?.clone();
    let (cols, rows) = (cols.max(10), rows.max(4));
    let id = Uuid::new_v4();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let output = SessionOutput::new(on_event);
    if record == Some(true) {
        match shelldeck_core::recording::Recorder::create(&state.data_dir.join("recordings"), &host.name, cols, rows) {
            Ok(r) => output.start_recording(r),
            Err(e) => tracing::warn!("enregistrement impossible : {e}"),
        }
    }
    state.audit.log("session", &host.name, &format!("ouverture {:?} {}{}", host.protocol, host.address, if record == Some(true) { " (enregistrée)" } else { "" }));
    let relay = output.clone();
    let sink: EventSink = Arc::new(move |e| relay.push(e));
    let sessions = state.sessions.clone();
    let outputs = state.outputs.clone();
    outputs.lock().unwrap().insert(id, output);
    // Échec d'ouverture : le relais est retiré (aucune session derrière).
    let guard = OutputGuard { outputs: outputs.clone(), id, armed: true };

    match host.protocol {
        Protocol::Ssh => {
            let (chain, _) = prepare_chain(&state, host_id, password, accept)?;
            let conn = Arc::new(ssh::connect(chain, state.known.clone()).await?);
            let ch = shell::open_channel(&conn, &host.ssh, cols, rows).await?;
            if let Some(l) = &conn.legacy_used {
                sink(SessionEvent::Notice {
                    level: "warn".into(),
                    text: format!("Algorithmes SSH anciens utilisés : {l}"),
                });
                sink(SessionEvent::data(
                    format!("\x1b[33m⚠ Algorithmes SSH anciens utilisés (repli autorisé pour cet hôte) : {l}\x1b[0m\r\n").as_bytes(),
                ));
            }
            if conn.auth_none {
                sink(SessionEvent::Notice {
                    level: "info".into(),
                    text: "Aucune authentification SSH : identification dans la console".into(),
                });
                sink(SessionEvent::data(
                    "\x1b[36mℹ Le serveur n'exige pas d'authentification SSH : l'identification se fait dans la console \
                     (Ctrl+Maj+P pour coller un mot de passe du coffre).\x1b[0m\r\n"
                        .as_bytes(),
                ));
            }
            let mut tasks = Vec::new();
            for f in &host.ssh.forwards {
                let s = sink.clone();
                let log: forward::Log = Arc::new(move |m: String| {
                    s(SessionEvent::data(format!("\x1b[36m[{m}]\x1b[0m\r\n").as_bytes()))
                });
                match forward::start(conn.clone(), f.clone(), log.clone()).await {
                    Ok(t) => tasks.push(t),
                    Err(e) => log(format!("redirection ignorée : {e}")),
                }
            }
            // Connexion « console » (S0c) : serveur sans authentification SSH et option de l'hôte
            // activée → réponse unique aux invites Username: / Password: avec ses identifiants.
            let sink: EventSink = match (conn.auth_none && host.ssh.cli_login).then(|| {
                let vault = state.vault.lock().unwrap();
                match (host.username.clone().filter(|u| !u.is_empty()), admin::vault_password(&vault, host.password_id)) {
                    (Some(user), Some(password)) => Some(shelldeck_core::cli::CliLogin { user, password }),
                    _ => None,
                }
            }) {
                Some(Some(login)) => {
                    let auto = Mutex::new(shelldeck_core::cli::ConsoleAutoLogin::new(login));
                    let (tx2, inner) = (tx.clone(), sink.clone());
                    Arc::new(move |e: SessionEvent| {
                        if let Some(b) = e.bytes() {
                            if let Some(reply) = auto.lock().unwrap().observe(&b) {
                                let _ = tx2.send(SessionInput::Data(reply.to_vec()));
                            }
                        }
                        inner(e)
                    })
                }
                _ => sink,
            };
            state.sessions.register(id, tx, Protocol::Ssh);
            tauri::async_runtime::spawn(async move {
                shell::run(conn, ch, rx, sink, tasks).await;
                sessions.remove(id);
                outputs.lock().unwrap().remove(&id);
            });
            if host.machine_type == MachineType::Unknown {
                spawn_detection(app, host_id);
            }
        }
        Protocol::Telnet | Protocol::Raw => {
            let port = match host.protocol {
                Protocol::Telnet => host.effective_port(),
                _ => host
                    .port
                    .ok_or_else(|| CoreError::Invalid("TCP brut : le port est obligatoire".into()))?,
            };
            let stream = rawterm::connect_tcp(&host.address, port).await?;
            state.sessions.register(id, tx, host.protocol);
            let telnet = host.protocol == Protocol::Telnet;
            tauri::async_runtime::spawn(async move {
                if telnet {
                    rawterm::run_telnet(stream, host.term, cols, rows, rx, sink).await;
                } else {
                    rawterm::run_raw(stream, host.term, rx, sink).await;
                }
                sessions.remove(id);
                outputs.lock().unwrap().remove(&id);
            });
        }
        Protocol::Serial => {
            let opts = host.serial.clone();
            let port = tauri::async_runtime::spawn_blocking(move || rawterm::open_serial(&opts))
                .await
                .map_err(|e| CoreError::Other(e.to_string()))??;
            state.sessions.register(id, tx, Protocol::Serial);
            tauri::async_runtime::spawn(async move {
                rawterm::run_serial(port, host.term, rx, sink).await;
                sessions.remove(id);
                outputs.lock().unwrap().remove(&id);
            });
        }
        Protocol::Winrm => {
            // Console PowerShell distante (Enter-PSSession) dans un pseudo-terminal local.
            let target = {
                let vault = state.vault.lock().unwrap();
                let mut t = shelldeck_core::winrm::WinrmTarget::from_host(&host, &vault)?;
                if t.password.is_none() {
                    t.password = password.clone().filter(|p| !p.is_empty()).map(zeroize::Zeroizing::new);
                }
                t
            };
            let profile = shelldeck_core::localshell::ShellProfile {
                id: format!("winrm:{host_id}"),
                name: format!("{} (WinRM)", host.name),
                program: if cfg!(windows) { "powershell.exe".into() } else { "pwsh".into() },
                args: vec![
                    "-NoLogo".into(),
                    "-NoProfile".into(),
                    "-NoExit".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-EncodedCommand".into(),
                    ssh::exec::encode_ps(&shelldeck_core::winrm::interactive_script(&target)),
                ],
            };
            let initial = target.password.as_ref().filter(|_| !target.username.is_empty()).map(|p| {
                let mut v = zeroize::Zeroizing::new(p.as_bytes().to_vec());
                v.push(b'\r');
                v
            });
            state.sessions.register(id, tx, Protocol::Winrm);
            tauri::async_runtime::spawn(async move {
                let err_sink = sink.clone();
                if let Err(e) = shelldeck_core::localshell::run(profile, cols.clamp(10, 1000) as u16, rows.clamp(4, 500) as u16, vec![], initial, rx, sink).await {
                    err_sink(SessionEvent::data(format!("\x1b[31m✖ {e}\x1b[0m\r\n").as_bytes()));
                    err_sink(SessionEvent::Closed { reason: Some(e.to_string()), exit_status: None });
                }
                sessions.remove(id);
                outputs.lock().unwrap().remove(&id);
            });
        }
        Protocol::Local => return Err(CoreError::Invalid("type d'hôte invalide".into())),
    }
    guard.disarm();
    Ok(id)
}



// ───────────────────────────── Import depuis d'autres outils (F12) ─────────────────────────────

/// Emplacement habituel d'une source (lecture d'un chemin fixe, jamais choisi par l'interface).
fn default_source_path(source: &str) -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    match source {
        "sshConfig" => home.map(|h| h.join(".ssh").join("config")),
        "knownHosts" => home.map(|h| h.join(".ssh").join("known_hosts")),
        "mobaxterm" => appdata.map(|a| a.join("MobaXterm").join("MobaXterm.ini")),
        "mremoteng" => appdata.map(|a| a.join("mRemoteNG").join("confCons.xml")),
        _ => None,
    }
}

fn read_source(state: &AppState, source: &str, token: Option<String>) -> CmdResult<String> {
    let path = match token.filter(|t| !t.is_empty()) {
        Some(t) => state.grants.path(&t, false)?,
        None => default_source_path(source).ok_or_else(|| CoreError::Invalid("source inconnue".into()))?,
    };
    if !path.is_file() {
        return Err(CoreError::NotFound(format!("{} (choisissez le fichier)", path.display())));
    }
    if std::fs::metadata(&path)?.len() > 20 * 1024 * 1024 {
        return Err(CoreError::Invalid("fichier trop volumineux".into()));
    }
    Ok(shelldeck_core::importers::decode_text(std::fs::read(&path)?))
}

#[tauri::command]
fn import_preview(
    state: State<'_, AppState>,
    source: String,
    token: Option<String>,
) -> CmdResult<Vec<shelldeck_core::importers::ImportedHost>> {
    use shelldeck_core::importers as imp;
    match source.as_str() {
        "putty" => imp::read_putty(),
        "sshConfig" => Ok(imp::parse_ssh_config(&read_source(&state, &source, token)?)),
        "mobaxterm" => Ok(imp::parse_mobaxterm(&read_source(&state, &source, token)?)),
        "mremoteng" => imp::parse_mremoteng(&read_source(&state, &source, token)?),
        _ => Err(CoreError::Invalid(format!("source d'import inconnue : {source}"))),
    }
}

#[tauri::command]
fn import_apply(
    state: State<'_, AppState>,
    hosts: Vec<shelldeck_core::importers::ImportedHost>,
    root_folder: String,
) -> CmdResult<shelldeck_core::importers::ApplyReport> {
    let mut inv = state.inventory.lock().unwrap();
    shelldeck_core::importers::apply(&mut inv, &hosts, &root_folder)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KnownImport {
    added: usize,
    hashed: usize,
    invalid: usize,
}

/// Importe un `known_hosts` OpenSSH (les clés déjà connues ne sont jamais remplacées).
#[tauri::command]
fn import_known_hosts(state: State<'_, AppState>, token: Option<String>) -> CmdResult<KnownImport> {
    let text = read_source(&state, "knownHosts", token)?;
    let (map, hashed, invalid) = shelldeck_core::importers::known_hosts_map(&text);
    let added = state.known.lock().unwrap().import(map, false)?;
    Ok(KnownImport { added, hashed, invalid })
}

// ───────────────────────────── Shell local (F1) ─────────────────────────────

#[tauri::command]
fn local_profiles() -> Vec<shelldeck_core::localshell::ShellProfile> {
    shelldeck_core::localshell::detect_profiles()
}

/// Ouvre un shell local (`profile_id` d'un profil détecté) ou, avec `profile_id = "ssh-system"`,
/// le client OpenSSH du système vers `host_id`. Aucune commande n'est acceptée de l'interface.
#[tauri::command]
fn local_shell_open(
    state: State<'_, AppState>,
    profile_id: String,
    host_id: Option<Uuid>,
    cols: u32,
    rows: u32,
    record: Option<bool>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Uuid> {
    use shelldeck_core::localshell;
    let (profile, env) = if profile_id == "ssh-system" {
        let hid = host_id.ok_or_else(|| CoreError::Invalid("hôte manquant".into()))?;
        let inv = state.inventory.lock().unwrap();
        let p = localshell::system_ssh_profile(&inv, hid)?;
        let h = inv.host(hid)?;
        let env = vec![
            ("SHELLDECK_HOST".to_string(), h.address.clone()),
            ("SHELLDECK_USER".to_string(), h.username.clone().unwrap_or_default()),
            ("SHELLDECK_PORT".to_string(), h.effective_port().to_string()),
        ];
        (p, env)
    } else {
        let p = localshell::detect_profiles()
            .into_iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| CoreError::NotFound(format!("profil de shell {profile_id}")))?;
        let mut env = Vec::new();
        // Contexte d'hôte (variables non secrètes) si le shell est ouvert depuis un hôte.
        if let Some(hid) = host_id {
            if let Ok(h) = state.inventory.lock().unwrap().host(hid) {
                env.push(("SHELLDECK_HOST".to_string(), h.address.clone()));
                env.push(("SHELLDECK_USER".to_string(), h.username.clone().unwrap_or_default()));
                env.push(("SHELLDECK_PORT".to_string(), h.effective_port().to_string()));
            }
        }
        (p, env)
    };
    let id = Uuid::new_v4();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let output = SessionOutput::new(on_event);
    if record == Some(true) {
        if let Ok(r) = shelldeck_core::recording::Recorder::create(&state.data_dir.join("recordings"), &profile.name, cols, rows) {
            output.start_recording(r);
        }
    }
    state.audit.log("shell local", &profile.name, "ouverture");
    let relay = output.clone();
    let sink: EventSink = Arc::new(move |e| relay.push(e));
    state.outputs.lock().unwrap().insert(id, output);
    state.sessions.register(id, tx, Protocol::Local);
    let (sessions, outputs) = (state.sessions.clone(), state.outputs.clone());
    tauri::async_runtime::spawn(async move {
        let err_sink = sink.clone();
        if let Err(e) = localshell::run(profile, cols.clamp(10, 1000) as u16, rows.clamp(4, 500) as u16, env, None, rx, sink).await {
            err_sink(SessionEvent::data(format!("\x1b[31m✖ {e}\x1b[0m\r\n").as_bytes()));
            err_sink(SessionEvent::Closed { reason: Some(e.to_string()), exit_status: None });
        }
        sessions.remove(id);
        outputs.lock().unwrap().remove(&id);
    });
    Ok(id)
}

/// Après une première connexion SSH réussie, propose un type de machine (icône) si
/// l'hôte est encore « générique ». Utilise une connexion distincte et éphémère.
fn spawn_detection(app: tauri::AppHandle, host_id: Uuid) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let Ok((chain, _)) = prepare_chain(&state, host_id, None, None) else { return };
        let Ok(conn) = ssh::connect(chain, state.known.clone()).await else { return };
        let detected = ssh::detect::detect(&conn).await;
        conn.disconnect().await;
        let Some(kind) = detected else { return };
        let updated = {
            let mut inv = state.inventory.lock().unwrap();
            match inv.host(host_id).cloned() {
                Ok(mut h) if h.machine_type == MachineType::Unknown => {
                    h.machine_type = kind;
                    inv.upsert_host(h).is_ok()
                }
                _ => false,
            }
        };
        if updated {
            tracing::info!("type détecté pour {host_id} : {kind:?}");
            let _ = app.emit("inventory-changed", host_id);
        }
    });
}

#[tauri::command]
fn serial_list_ports() -> Vec<rawterm::SerialPortInfo> {
    rawterm::list_serial_ports()
}

#[tauri::command]
fn session_write(state: State<'_, AppState>, id: Uuid, data: String) -> CmdResult<()> {
    state.sessions.send(id, SessionInput::Data(data.into_bytes()))
}

/// Colle un mot de passe du coffre dans une session ouverte. Le secret passe directement du
/// coffre à la session, sans transiter par l'interface ni par le presse-papiers.
#[tauri::command]
fn session_paste_secret(
    state: State<'_, AppState>,
    id: Uuid,
    credential_id: Uuid,
    enter: bool,
    confirm_cleartext: Option<bool>,
) -> CmdResult<()> {
    // Telnet / TCP brut : le mot de passe circulerait en clair sur le réseau.
    if matches!(state.sessions.protocol(id), Some(Protocol::Telnet | Protocol::Raw)) && confirm_cleartext != Some(true) {
        return Err(CoreError::Invalid(
            "cleartext: cette session n'est pas chiffrée, le mot de passe circulerait en clair".into(),
        ));
    }
    let mut bytes = {
        let vault = state.vault.lock().unwrap();
        match &vault.get(credential_id)?.secret {
            shelldeck_core::vault::CredentialSecret::Password { password, .. } => password.expose().as_bytes().to_vec(),
            _ => return Err(CoreError::Invalid("cette entrée du coffre n'est pas un mot de passe".into())),
        }
    };
    if enter {
        bytes.push(b'\r');
    }
    // Le tampon est transmis (pas de copie supplémentaire) ; en cas d'échec il est effacé.
    match state.sessions.send(id, SessionInput::Data(std::mem::take(&mut bytes))) {
        Ok(()) => Ok(()),
        Err(e) => {
            bytes.zeroize();
            Err(e)
        }
    }
}

/// Liste des options SSH gérées et préréglage « équipement ancien ».
#[tauri::command]
fn ssh_options_check(text: String, very_old: Option<bool>) -> CmdResult<String> {
    ssh::options::parse(&text)?;
    Ok(if very_old == Some(true) { ssh::options::VERY_OLD_PRESET } else { ssh::options::LEGACY_PRESET }.to_string())
}

#[tauri::command]
fn session_resize(state: State<'_, AppState>, id: Uuid, cols: u32, rows: u32) -> CmdResult<()> {
    state.sessions.send(id, SessionInput::Resize { cols, rows })
}

#[tauri::command]
fn session_close(state: State<'_, AppState>, id: Uuid) {
    let _ = state.sessions.send(id, SessionInput::Close);
}


// ───────────────────────────── Relais de sortie (fenêtres détachées) ─────────────────────────────

/// Historique rejoué quand une autre fenêtre reprend la session (environ 512 Ko).
const REPLAY_BYTES: usize = 512 * 1024;

/// Sortie d'une session : redirigeable vers une autre fenêtre sans couper la session, avec un
/// historique récent rejoué à la reprise.
pub(crate) struct SessionOutput {
    inner: Mutex<OutputInner>,
}

struct OutputInner {
    channel: Channel<SessionEvent>,
    /// Enregistrement asciicast (F14), désactivé par défaut.
    recorder: Option<shelldeck_core::recording::Recorder>,
    /// Capture brute de la sortie dans un fichier choisi par l'utilisateur (F18, console série).
    capture: Option<std::fs::File>,
    history: std::collections::VecDeque<SessionEvent>,
    history_bytes: usize,
    closed: Option<SessionEvent>,
}

impl SessionOutput {
    fn new(channel: Channel<SessionEvent>) -> Arc<Self> {
        Arc::new(SessionOutput {
            inner: Mutex::new(OutputInner {
                channel,
                recorder: None,
                capture: None,
                history: Default::default(),
                history_bytes: 0,
                closed: None,
            }),
        })
    }

    fn start_recording(&self, r: shelldeck_core::recording::Recorder) {
        self.inner.lock().unwrap().recorder = Some(r);
    }

    fn push(&self, e: SessionEvent) {
        let mut g = self.inner.lock().unwrap();
        if let Some(b) = e.bytes() {
            if let Some(rec) = g.recorder.as_mut() {
                rec.output(&b);
            }
            if let Some(f) = g.capture.as_mut() {
                use std::io::Write;
                if f.write_all(&b).is_err() {
                    g.capture = None;
                }
            }
        }
        match &e {
            SessionEvent::Data { data } => {
                g.history_bytes += data.len();
                g.history.push_back(e.clone());
                while g.history_bytes > REPLAY_BYTES {
                    match g.history.pop_front() {
                        Some(SessionEvent::Data { data }) => g.history_bytes -= data.len(),
                        Some(_) => {}
                        None => break,
                    }
                }
            }
            SessionEvent::Closed { .. } => g.closed = Some(e.clone()),
            SessionEvent::Notice { .. } => g.history.push_back(e.clone()),
        }
        let _ = g.channel.send(e);
    }

    /// Bascule la sortie vers un nouveau canal et lui rejoue l'historique.
    fn attach(&self, channel: Channel<SessionEvent>) {
        let mut g = self.inner.lock().unwrap();
        for e in g.history.iter().chain(g.closed.iter()) {
            let _ = channel.send(e.clone());
        }
        g.channel = channel;
    }
}

/// Capture de la sortie d'une session dans un fichier (jeton du sélecteur natif) ; `None` arrête.
#[tauri::command]
fn session_capture(state: State<'_, AppState>, id: Uuid, token: Option<String>) -> CmdResult<()> {
    let out = state.outputs.lock().unwrap().get(&id).cloned().ok_or_else(|| CoreError::NotFound("session".into()))?;
    let file = match &token {
        Some(t) => {
            let p = state.grants.path(t, true)?;
            let f = std::fs::OpenOptions::new().create(true).append(true).open(&p)?;
            shelldeck_core::fsutil::restrict_to_owner(&p);
            state.audit.log("capture", &p.to_string_lossy(), "début de la capture d'une session");
            Some(f)
        }
        None => None,
    };
    out.inner.lock().unwrap().capture = file;
    Ok(())
}

/// Reprend une session existante dans une autre fenêtre (détachement / rattachement).
#[tauri::command]
fn session_attach(state: State<'_, AppState>, id: Uuid, on_event: Channel<SessionEvent>) -> CmdResult<()> {
    let out = state
        .outputs
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .ok_or_else(|| CoreError::NotFound("session terminée".into()))?;
    out.attach(on_event);
    Ok(())
}

/// Onglet confié à une fenêtre détachée avant sa création (clé : libellé de la fenêtre).
#[tauri::command]
fn detach_stash(state: State<'_, AppState>, label: String, tab: serde_json::Value) {
    state.detached.lock().unwrap().insert(label, tab);
}

#[tauri::command]
fn detach_take(state: State<'_, AppState>, label: String) -> Option<serde_json::Value> {
    state.detached.lock().unwrap().remove(&label)
}
// ───────────────────────────── SFTP ─────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SftpOpened {
    id: Uuid,
    home: String,
}

#[tauri::command]
async fn sftp_open(
    state: State<'_, AppState>,
    host_id: Uuid,
    password: Option<String>,
    accept: Option<AcceptKey>,
) -> CmdResult<SftpOpened> {
    files_open(state, host_id, FileProto::Sftp, password, accept).await
}

/// Mot de passe d'un hôte pour SMB, FTPS ou NFS : saisi, sinon celui du coffre.
fn file_password(state: &AppState, host: &Host, password: Option<String>) -> CmdResult<Option<String>> {
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        return Ok(Some(p));
    }
    match host.password_id {
        Some(id) => {
            let vault = state.vault.lock().unwrap();
            if !vault.is_unlocked() {
                return Err(CoreError::VaultLocked);
            }
            Ok(Some(vault.reveal_password(id)?.to_string()))
        }
        None => Ok(None),
    }
}

/// Ouvre un explorateur de fichiers sur l'hôte : SFTP (via SSH), SMB, FTPS ou NFS.
/// Les opérations passent ensuite par les commandes sftp_* (communes à tous les protocoles).
#[tauri::command]
async fn files_open(
    state: State<'_, AppState>,
    host_id: Uuid,
    proto: FileProto,
    password: Option<String>,
    accept: Option<AcceptKey>,
) -> CmdResult<SftpOpened> {
    let fs: Arc<dyn RemoteFs> = if proto == FileProto::Sftp {
        let (chain, _) = prepare_chain(&state, host_id, password, accept)?;
        let conn = ssh::connect(chain, state.known.clone()).await?;
        Arc::new(SftpConn::open(conn).await?)
    } else {
        let host = state.inventory.lock().unwrap().host(host_id)?.clone();
        if host.ssh.jump_host_id.is_some() && host.protocol == Protocol::Ssh {
            return Err(CoreError::Invalid("SMB, FTPS et NFS ne passent pas par un hôte de rebond : utilisez SFTP".into()));
        }
        let smb_user = host.files.smb_user.clone().filter(|u| !u.trim().is_empty());
        let username = match proto {
            FileProto::Smb => smb_user.or_else(|| host.username.clone()),
            _ => host.username.clone(),
        }
        .filter(|u| !u.trim().is_empty());
        let password = file_password(&state, &host, password)?;
        // Compte indiqué sans mot de passe : on le demande (sinon Windows utiliserait la session courante).
        if proto == FileProto::Smb && username.is_some() && password.is_none() {
            return Err(CoreError::AuthFailed { host: host.address.clone(), tried: vec![] });
        }
        let target = FileTarget { address: host.address.trim().to_string(), username, password, access: host.files.clone() };
        let fs = match proto {
            FileProto::Smb => remotefs::open_smb(target).await?,
            FileProto::Nfs => remotefs::open_nfs(target).await?,
            _ => remotefs::open_ftps(target, &state.known, accept.as_ref()).await?,
        };
        state.audit.log("fichiers", &host.name, &format!("ouverture {} {}", format!("{proto:?}").to_uppercase(), host.address));
        fs
    };
    let home = fs.home().await.unwrap_or_else(|_| "/".into());
    let id = Uuid::new_v4();
    state.files.insert(id, fs);
    Ok(SftpOpened { id, home })
}

#[tauri::command]
async fn sftp_list(state: State<'_, AppState>, id: Uuid, path: String) -> CmdResult<Vec<FileEntry>> {
    state.files.get(id)?.list(&path).await
}

/// Lecteurs (Windows), points de montage (Linux), partages (SMB) ou exports (NFS) du serveur.
#[tauri::command]
async fn sftp_roots(state: State<'_, AppState>, id: Uuid) -> CmdResult<Vec<String>> {
    Ok(state.files.get(id)?.roots().await)
}

#[tauri::command]
async fn sftp_mkdir(state: State<'_, AppState>, id: Uuid, path: String) -> CmdResult<()> {
    state.files.get(id)?.mkdir(&path).await
}

#[tauri::command]
async fn sftp_remove(state: State<'_, AppState>, id: Uuid, path: String, is_dir: bool) -> CmdResult<()> {
    state.files.get(id)?.remove(&path, is_dir).await
}

#[tauri::command]
async fn sftp_rename(state: State<'_, AppState>, id: Uuid, from: String, to: String) -> CmdResult<()> {
    state.files.get(id)?.rename(&from, &to).await
}

#[tauri::command]
async fn sftp_upload(
    state: State<'_, AppState>,
    id: Uuid,
    local_path: String,
    remote_dir: String,
    on_progress: Channel<Progress>,
) -> CmdResult<()> {
    let c = state.files.get(id)?;
    let cb = move |p: Progress| {
        let _ = on_progress.send(p);
    };
    c.upload(&PathBuf::from(local_path), &remote_dir, &cb).await
}

#[tauri::command]
async fn sftp_download(
    state: State<'_, AppState>,
    id: Uuid,
    remote_path: String,
    is_dir: bool,
    local_dir: String,
    on_progress: Channel<Progress>,
) -> CmdResult<()> {
    let local_dir = PathBuf::from(local_dir);
    if shelldeck_core::local_fs::is_system_location(&local_dir) {
        return Err(CoreError::Invalid(format!(
            "téléchargement refusé dans un dossier système ({}) : choisissez un dossier de travail",
            local_dir.display()
        )));
    }
    let c = state.files.get(id)?;
    let cb = move |p: Progress| {
        let _ = on_progress.send(p);
    };
    c.download(&remote_path, is_dir, &local_dir, &cb).await
}

#[tauri::command]
async fn sftp_close(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    if let Some(c) = state.files.remove(id) {
        c.close().await;
    }
    Ok(())
}

// ───────────────────────────── Fichiers locaux ─────────────────────────────

#[tauri::command]
fn local_list(path: String) -> CmdResult<Vec<FileEntry>> {
    local_fs::list(&PathBuf::from(path))
}

#[tauri::command]
fn local_roots() -> Vec<String> {
    local_fs::roots()
}

#[tauri::command]
fn local_home(app: tauri::AppHandle) -> String {
    app.path()
        .home_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".into())
}


// ───────────────────────────── Fichiers texte (modèles partagés) ─────────────────────────────

#[tauri::command]
fn text_file_read(state: State<'_, AppState>, token: String) -> CmdResult<String> {
    let p = state.grants.path(&token, false)?;
    if std::fs::metadata(&p)?.len() > 5 * 1024 * 1024 {
        return Err(CoreError::Invalid("fichier trop volumineux (5 Mo maximum)".into()));
    }
    String::from_utf8(std::fs::read(&p)?).map_err(|_| CoreError::Invalid("fichier non UTF-8".into()))
}

#[tauri::command]
fn text_file_write(state: State<'_, AppState>, token: String, content: String) -> CmdResult<()> {
    shelldeck_core::fsutil::atomic_write(&state.grants.path(&token, true)?, content.as_bytes())?;
    Ok(())
}
// ───────────────────────────── Démarrage ─────────────────────────────

/// Mode portable : si `shelldeck.portable` est présent à côté de l'exécutable, les données
/// (inventaire, coffre, clés d'hôte, journal) sont stockées dans `data\` au même endroit.
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from))
}

/// Version portable (marqueur `shelldeck.portable` à côté de l'exécutable).
pub(crate) fn is_portable() -> bool {
    exe_dir().is_some_and(|d| d.join("shelldeck.portable").exists())
}

fn data_dir(app: &tauri::App) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(dir) = exe_dir().filter(|_| is_portable()) {
        return Ok(dir.join("data"));
    }
    Ok(app.path().app_data_dir()?)
}

fn init_state(app: &tauri::App) -> Result<AppState, Box<dyn std::error::Error>> {
    let dir = data_dir(app)?;
    std::fs::create_dir_all(&dir)?;
    // Dossier réservé à l'utilisateur (coffre, inventaire, clés d'hôte, journal).
    if let Err(e) = shelldeck_core::fsutil::protect_data_dir(&dir) {
        tracing::warn!("protection du dossier de données : {e}");
    }
    tracing::info!("données applicatives : {}", dir.display());
    // Masquage par valeur (C4) partagé avec le journal des actions et l'audit.
    let masker = Arc::new(std::sync::RwLock::new(shelldeck_core::redact::SecretMasker::empty()));
    let history = Arc::new(History::new(dir.join("history.jsonl")));
    history.set_masker(masker.clone());
    let audit = shelldeck_core::audit::AuditLog::open(&dir);
    audit.set_masker(masker.clone());
    // Pont agent : empreinte d'intégrité de l'inventaire écrite à chaque sauvegarde (C5).
    let agent = agent::AgentBridge::new(app.handle().clone(), &dir);
    let mut inventory = Inventory::load(dir.join("inventory.json"))?;
    inventory.set_save_hook(agent.inventory_hook());
    Ok(AppState {
        agent,
        masker,
        lock_hooks: Mutex::new(Vec::new()),
        security: security::Security::load(&dir),
        inventory: Mutex::new(inventory),
        vault: Arc::new(Mutex::new(Vault::new(dir.join("vault.json")))),
        known: Arc::new(Mutex::new(KnownHosts::load(dir.join("known_hosts.json"))?)),
        sessions: Arc::new(SessionManager::default()),
        files: FileManager::default(),
        history,
        net: Arc::new(NetState::load(&dir)),
        jobs: Arc::new(Mutex::new(HashMap::new())),
        outputs: Arc::new(Mutex::new(HashMap::new())),
        detached: Mutex::new(HashMap::new()),
        grants: Default::default(),
        tunnels: Default::default(),
        live: Default::default(),
        rdp: Default::default(),
        monitor: shelldeck_core::monitor::Monitor::load(&dir),
        configs_dir: dir.join("configs"),
        wave_gates: Default::default(),
        arp: shelldeck_core::drift::ArpHistory::load(&dir),
        data_dir: dir.clone(),
        audit,
    })
}

/// Enveloppe le routeur des commandes : chaque commande est suivie par le chien de garde du journal
/// (commande lente ou bloquée, voir `crashlog::track`).
fn traced<F>(handler: F) -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static
where
    F: Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static,
{
    move |invoke| {
        let _t = crashlog::track(invoke.message.command());
        handler(invoke)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Journal sur disque + capture des plantages (paniques et exceptions natives).
    crashlog::init();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let state = init_state(app)?;
            // Surveillance : branchée sur l'interface et démarrée dans le runtime asynchrone.
            let monitor = state.monitor.clone();
            monitoring::wire(app.handle(), &monitor);
            tauri::async_runtime::spawn(async move { monitor.start_all() });
            app.manage(state);
            // Pont agent : coupure au verrouillage, bail, intégrité de l'inventaire.
            agent::wire(app.handle());
            // Verrouillage automatique piloté par le backend (C1).
            security::start_idle_timer(app.handle().clone());
            // Verrouillage au retrait de la clé de sécurité (F7 b).
            keywatch::start(app.handle().clone());
            Ok(())
        })
        .invoke_handler(traced(tauri::generate_handler![
            inventory_get,
            host_save,
            hosts_reorder,
            ad_query_local,
            ad_script,
            host_delete,
            folder_save,
            folder_delete,
            csv_preview,
            csv_import,
            crashlog::logs_open_dir,
            vault_status,
            vault_create,
            vault_unlock,
            vault_lock,
            security::activity_ping,
            security::security_get,
            security::security_set_idle,
            security::security_set_close_sessions,
            unlock2fa::vault_unlock_second_factor,
            unlock2fa::vault_unlock_cancel,
            unlock2fa::security_set_unlock_2fa,
            keywatch::keywatch_status,
            keywatch::security_set_key_removal_lock,
            vault_change_password,
            vault_export,
            vault_list,
            vault_add_key,
            vault_import_key_file,
            vault_generate_key,
            vault_add_password,
            vault_import_backup,
            backup_export,
            backup_inspect,
            backup_restore,
            vault_rename,
            vault_reveal_password,
            laps_read,
            vault_update_password,
            vault_delete,
            vault_folders,
            vault_folder_save,
            vault_folder_delete,
            vault_set_folder,
            known_hosts_list,
            known_hosts_remove,
            known_hosts_remove_many,
            session_open,
            serial_list_ports,
            admin::mass_run,
            admin::job_cancel,
            admin::history_list,
            admin::history_set_options,
            admin::oem_codepage_set,
            updater::update_check,
            rdp::rdp_open,
            rdp::rdp_input,
            rdp::rdp_close,
            updater::update_install,
            updater::app_version,
            admin::net_local_subnets,
            admin::net_check_range,
            admin::net_sweep,
            admin::net_port_scan,
            admin::net_export,
            admin::net_correct,
            admin::net_reclassify,
            admin::net_oui_info,
            admin::net_oui_import,
            admin::hosts_probe,
            admin::host_lookup_mac,
            admin::host_wake,
            admin::panel_ping,
            admin::panel_tail,
            live::live_start,
            live::live_stop,
            live::live_action,
            live::live_exec,
            live::live_linux_launch_script,
            admin::config_versions,
            admin::config_read,
            admin::config_diff,
            admin::config_export,
            admin::job_next_wave,
            admin::net_drift,
            admin::host_set_expected_ports,
            admin::facts_list,
            admin::facts_export,
            admin::templates_export_signed,
            admin::templates_import,
            admin::audit_list,
            admin::audit_verify,
            admin::audit_export,
            admin::recordings_list,
            admin::recording_read,
            admin::recording_delete,
            session_write,
            session_paste_secret,
            ssh_options_check,
            session_resize,
            session_close,
            session_attach,
            session_capture,
            local_profiles,
            import_preview,
            import_apply,
            import_known_hosts,
            local_shell_open,
            detach_stash,
            detach_take,
            grants::pick_path,
            tunnels::tunnel_start,
            tunnels::tunnel_list,
            tunnels::tunnel_stop,
            tunnels::open_web_ui,
            tunnels::open_rdp,
            monitoring::monitor_list,
            monitoring::monitor_save,
            monitoring::monitor_delete,
            monitoring::monitor_ack,
            monitoring::monitor_run,
            monitoring::monitor_try,
            monitoring::monitor_export,
            sftp_open,
            files_open,
            sftp_list,
            sftp_roots,
            sftp_mkdir,
            sftp_remove,
            sftp_rename,
            sftp_upload,
            sftp_download,
            sftp_close,
            local_list,
            local_roots,
            local_home,
            text_file_read,
            text_file_write,
            factors::factors_list,
            factors::factors_availability,
            factors::factors_totp_begin,
            factors::factors_totp_confirm,
            factors::factors_backup_generate,
            factors::factors_fido2_enroll,
            factors::factors_fido2_bind,
            factors::factors_hello_enroll,
            factors::factors_remove,
            factors::factors_verify,
            agent::agent_status,
            agent::agent_policy_get,
            agent::agent_policy_save,
            agent::agent_policy_cancel_pending,
            agent::agent_enable,
            agent::agent_cut,
            agent::agent_tokens,
            agent::agent_token_create,
            agent::agent_token_revoke,
            agent::agent_approvals,
            agent::agent_approve,
            agent::agent_reject,
            agent::agent_activity,
            agent::agent_alerts_clear,
            agent::agent_inventory_trust,
            agent::agent_runbooks,
            agent::agent_runbooks_import,
            agent::agent_mcp_snippet,
        ]))
        .build(tauri::generate_context!())
        .expect("échec du démarrage de ShellDeck")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                // Effacement des secrets déchiffrés et fermeture propre des sessions.
                if let Some(state) = app.try_state::<AppState>() {
                    // Coffre, masquage, tâches, sessions et explorateurs, crochets (pont agent).
                    security::lock_all(app, &state, security::LockReason::Shutdown);
                    state.tunnels.stop_all();
                    state.monitor.stop_all();
                    for c in state.files.drain() {
                        tauri::async_runtime::block_on(c.close());
                    }
                }
            }
        });
}

/// Retire le relais de sortie si l'ouverture de session échoue avant d'aboutir.
struct OutputGuard {
    outputs: Arc<Mutex<HashMap<Uuid, Arc<SessionOutput>>>>,
    id: Uuid,
    armed: bool,
}

impl OutputGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        if self.armed {
            self.outputs.lock().unwrap().remove(&self.id);
        }
    }
}
