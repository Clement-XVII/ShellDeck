//! Pont « Agent IA » côté application : cycle de vie du canal local (`agentlink::serve`),
//! commandes de l'onglet Agent, intégrité de l'inventaire (C5), branchement au verrouillage.
//!
//! - Activer le pont, enregistrer la politique, créer un jeton : mot de passe maître ressaisi et
//!   vérification A2F (facteur fort exigé pour la politique quand il en existe un). Sans facteur
//!   enrôlé, ces actions sont refusées.
//! - Approuver une commande : A2F liée à l'empreinte de la demande (défi construit à la mise en
//!   file). Refuser, révoquer un jeton, couper le pont : aucune authentification (restreindre doit
//!   toujours être immédiat).
//! - Verrouillage (quelle qu'en soit la cause) ⇒ pont coupé (crochet `security::register_lock_hook`).
//! - Aucune de ces commandes n'est joignable depuis le canal de l'agent (I5) : ce sont des
//!   commandes Tauri, servies au seul webview.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use shelldeck_core::agent::approval::ApprovalInfo;
use shelldeck_core::agent::broker::BrokerStatus;
use shelldeck_core::agent::integrity::{IntegrityState, InventoryIntegrity, UnlockCheck, MAC_KEY_PURPOSE};
use shelldeck_core::agent::policy::{self, AgentPolicy, PolicyInput, PolicyState, SaveOutcome, POLICY_KEY_PURPOSE};
use shelldeck_core::agent::runbooks::{self, RunbookSet, RUNBOOKS_FILE};
use shelldeck_core::agent::tokens::{NewToken, TokenInfo, TokenStore, TOKENS_KEY_PURPOSE};
use shelldeck_core::agent::{ActivityEntry, AgentEnv, AlertKind, Broker, CutReason, LockRequest, MassExecutor, Notice};
use shelldeck_core::factors::{Challenge, FactorResponse, Verified, CHALLENGE_TTL_SECS};
use shelldeck_core::history::History;
use shelldeck_core::inventory::{Inventory, SaveHook};
use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::redact::SecretMasker;
use shelldeck_core::vault::Vault;
use shelldeck_core::CoreError;
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::security::{self, LockReason};
use crate::{AppState, CmdResult};

/// Période du minuteur du pont (bail, déverrouillage, intégrité).
const TICK: Duration = Duration::from_secs(2);
/// Vérification périodique de l'intégrité de l'inventaire pendant que le pont est actif.
const INTEGRITY_EVERY: u32 = 5;

/// Accès du courtier à l'état de l'application.
struct TauriEnv {
    app: AppHandle,
    data_dir: PathBuf,
}

impl TauriEnv {
    fn state(&self) -> State<'_, AppState> {
        self.app.state::<AppState>()
    }
}

impl AgentEnv for TauriEnv {
    fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }
    fn configs_dir(&self) -> PathBuf {
        self.state().configs_dir.clone()
    }
    fn with_state(&self, f: &mut dyn FnMut(&Inventory, &mut Vault)) {
        let st = self.state();
        // Ordre des verrous identique à `mass_run` : inventaire puis coffre.
        let inv = st.inventory.lock().unwrap();
        let mut v = st.vault.lock().unwrap();
        f(&inv, &mut v)
    }
    fn masker(&self) -> Arc<RwLock<SecretMasker>> {
        self.state().masker.clone()
    }
    fn known_hosts(&self) -> Arc<Mutex<KnownHosts>> {
        self.state().known.clone()
    }
    fn history(&self) -> Arc<History> {
        self.state().history.clone()
    }
    fn audit(&self, caller: &str, action: &str, target: &str, detail: &str) {
        self.state().audit.log_as(caller, action, target, detail)
    }
    fn monitor_status(&self, host_id: Uuid) -> Vec<Value> {
        use shelldeck_core::monitor::CheckKind;
        let mon = self.state().monitor.clone();
        let states = mon.states();
        mon.checks()
            .into_iter()
            .filter(|c| c.host_id == Some(host_id) && c.enabled)
            .map(|c| {
                let st = states.iter().find(|s| s.id == c.id);
                let kind = match c.kind {
                    CheckKind::Icmp => "icmp",
                    CheckKind::Tcp { .. } => "tcp",
                    CheckKind::Http { .. } => "http",
                    CheckKind::TlsExpiry { .. } => "tlsExpiry",
                    CheckKind::Dns { .. } => "dns",
                    CheckKind::SshBanner { .. } => "sshBanner",
                };
                // Ni cible (adresse, URL) ni message : seulement l'état.
                json!({
                    "check": c.name,
                    "kind": kind,
                    "status": st.map(|s| s.status),
                    "since": st.and_then(|s| s.since),
                    "lastRun": st.and_then(|s| s.last_run),
                    "latencyMs": st.and_then(|s| s.last_latency_ms),
                    "uptime24h": st.and_then(|s| s.uptime_24h),
                    "inMaintenance": st.map(|s| s.in_maintenance),
                })
            })
            .collect()
    }
    fn notify(&self, n: Notice) {
        match n {
            Notice::Alert(a) => {
                if a.kind == AlertKind::InventoryTamper {
                    let _ = self.app.emit("inventory-tampered", &a);
                }
                let _ = self.app.emit("agent-alert", a);
            }
            Notice::Cut(reason) => {
                let _ = self.app.emit("agent-cut", json!({ "reason": reason }));
            }
            Notice::ApprovalsChanged => {
                let _ = self.app.emit("agent-approvals", ());
            }
            Notice::Activity(e) => {
                let _ = self.app.emit("agent-activity", e);
            }
            Notice::Lock(req) => {
                // Hors de l'appel en cours : `lock_all` appelle les crochets, dont la coupure du pont.
                let app = self.app.clone();
                let reason = match req {
                    LockRequest::TooManyFailures => LockReason::TooManyFailures,
                    LockRequest::PolicyTamper => LockReason::AgentPolicyTamper,
                };
                tauri::async_runtime::spawn(async move {
                    let state = app.state::<AppState>();
                    security::lock_all(&app, &state, reason);
                });
            }
        }
    }
}

/// Pont agent de l'application (`AppState.agent`).
pub struct AgentBridge {
    pub(crate) broker: Arc<Broker>,
    integrity: Arc<InventoryIntegrity>,
    endpoint: String,
}

impl AgentBridge {
    pub fn new(app: AppHandle, data_dir: &std::path::Path) -> Self {
        let integrity = InventoryIntegrity::new(data_dir, &data_dir.join("inventory.json"));
        let env = Arc::new(TauriEnv { app, data_dir: data_dir.to_path_buf() });
        let broker = Broker::new(env, Arc::new(MassExecutor), integrity.clone());
        AgentBridge { broker, integrity, endpoint: shelldeck_core::agentlink::default_endpoint(data_dir) }
    }

    /// Crochet d'écriture de l'inventaire (empreinte d'intégrité, C5).
    pub fn inventory_hook(&self) -> SaveHook {
        self.integrity.hook()
    }
}

/// Branche le pont : témoin CLI périmé retiré, coupure au verrouillage, minuteur (bail, intégrité,
/// vérification au déverrouillage). À appeler une fois, après `app.manage(state)`.
pub fn wire(app: &AppHandle) {
    let state = app.state::<AppState>();
    shelldeck_core::agent::remove_marker(&state.data_dir);
    let broker = state.agent.broker.clone();
    let integrity = state.agent.integrity.clone();
    security::register_lock_hook(
        &state,
        Box::new(move |_reason| {
            broker.cut(CutReason::Lock);
            integrity.lock_key();
        }),
    );
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut n: u32 = 0;
        loop {
            tokio::time::sleep(TICK).await;
            n = n.wrapping_add(1);
            let state = app.state::<AppState>();
            let unlocked = state.vault.lock().unwrap().is_unlocked();
            if unlocked && !state.agent.integrity.has_key() {
                on_vault_unlocked(&app, &state);
            } else if !unlocked && state.agent.integrity.has_key() {
                state.agent.integrity.lock_key();
            }
            if !unlocked && state.agent.broker.is_enabled() {
                // Coffre verrouillé par un chemin sans crochet : pont mort (I3).
                state.agent.broker.cut(CutReason::Lock);
            }
            state.agent.broker.check_lease();
            if n.is_multiple_of(INTEGRITY_EVERY) && state.agent.broker.is_enabled() {
                state.agent.broker.check_integrity();
            }
        }
    });
}

/// Vérification de l'intégrité de l'inventaire au déverrouillage (C5).
fn on_vault_unlocked(app: &AppHandle, state: &AppState) {
    let key = match state.vault.lock().unwrap().derive_subkey(MAC_KEY_PURPOSE) {
        Ok(k) => k,
        Err(_) => return,
    };
    match state.agent.integrity.unlock(key) {
        UnlockCheck::Created => state.audit.log_as("ui", "intégrité", "inventaire", "empreinte d'intégrité créée"),
        UnlockCheck::Remac { silent: true } | UnlockCheck::Ok | UnlockCheck::NoInventory => {}
        UnlockCheck::Remac { silent: false } => {
            state.audit.log_as("ui", "intégrité", "inventaire", "inventaire enregistré pendant que le coffre était verrouillé : empreinte recalculée");
            let _ = app.emit("inventory-remac", ());
        }
        UnlockCheck::Tampered => {
            state.agent.broker.raise(AlertKind::InventoryTamper, None, "inventory.json a été modifié hors de ShellDeck : vérifiez l'inventaire avant d'activer le pont agent");
            state.agent.broker.cut(CutReason::InventoryTamper);
        }
    }
}

// ───────────────────────────── Authentification des actions ─────────────────────────────

fn ensure_unlocked(state: &AppState) -> CmdResult<()> {
    if state.vault.lock().unwrap().is_unlocked() {
        Ok(())
    } else {
        Err(CoreError::VaultLocked)
    }
}

fn subkey(state: &AppState, purpose: &str) -> CmdResult<Zeroizing<[u8; 32]>> {
    state.vault.lock().unwrap().derive_subkey(purpose)
}

/// Mot de passe maître ressaisi + A2F liée à `payload`. Renvoie la preuve et la présence d'un
/// facteur fort enrôlé.
async fn authorize(
    app: &AppHandle,
    state: &AppState,
    master: String,
    response: FactorResponse,
    purpose: &str,
    payload: &[u8],
    strong_if_enrolled: bool,
) -> CmdResult<(Verified, bool)> {
    ensure_unlocked(state)?;
    let master = Zeroizing::new(master);
    let vault = state.vault.clone();
    let checked = crate::factors::blocking(move || vault.lock().unwrap().verify_master(&master)).await;
    if checked.is_err() {
        state.audit.log_as("ui", "agent", purpose, "mot de passe maître refusé");
        return Err(CoreError::BadPassword);
    }
    let (any, strong) = crate::factors::with_store(app, state, |s, _| Ok((s.has_any(), s.has_strong()))).await?;
    if !any {
        return Err(CoreError::Invalid(
            "double authentification requise : enrôlez d'abord un second facteur (application TOTP, clé FIDO2 ou Windows Hello) dans Réglages › Sécurité".into(),
        ));
    }
    if strong_if_enrolled && strong && matches!(response, FactorResponse::Totp { .. } | FactorResponse::Backup { .. }) {
        return Err(CoreError::Invalid("un facteur fort (clé FIDO2 ou Windows Hello) est exigé pour cette action".into()));
    }
    let ch = Challenge::new(purpose, payload, CHALLENGE_TTL_SECS);
    let v = crate::factors::verify_challenge(app, state, ch, response).await?;
    if strong_if_enrolled && strong && !v.strong {
        return Err(CoreError::Invalid("un facteur fort (clé FIDO2 ou Windows Hello) est exigé pour cette action".into()));
    }
    Ok((v, strong))
}

// ───────────────────────────── État ─────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySummary {
    /// `locked` (coffre verrouillé), `missing`, `ok`, `tampered`.
    state: &'static str,
    mode: Option<policy::AgentMode>,
    scope_count: usize,
    pending_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    #[serde(flatten)]
    broker: BrokerStatus,
    vault_unlocked: bool,
    /// Point d'écoute du canal local (même valeur que celle calculée par `shelldeck-mcp`).
    default_endpoint: String,
    policy: PolicySummary,
    integrity: IntegrityState,
}

fn policy_summary(state: &AppState) -> PolicySummary {
    match state.agent.broker.policy_state() {
        None => PolicySummary { state: "locked", mode: None, scope_count: 0, pending_at: None },
        Some(PolicyState::Missing) => PolicySummary { state: "missing", mode: None, scope_count: 0, pending_at: None },
        Some(PolicyState::Tampered(_)) => PolicySummary { state: "tampered", mode: None, scope_count: 0, pending_at: None },
        Some(PolicyState::Ok { policy, pending_at }) => PolicySummary { state: "ok", mode: Some(policy.mode), scope_count: policy.scope.len(), pending_at },
    }
}

fn status(state: &AppState) -> AgentStatus {
    // Lu dans une instruction à part : un verrou pris dans un littéral de structure reste tenu
    // jusqu'à la fin de l'instruction, et `policy_summary` reprend le verrou du coffre (blocage
    // mutuel du fil principal, 0.6.0).
    let vault_unlocked = state.vault.lock().unwrap().is_unlocked();
    AgentStatus {
        broker: state.agent.broker.status(),
        vault_unlocked,
        default_endpoint: state.agent.endpoint.clone(),
        policy: policy_summary(state),
        integrity: state.agent.integrity.state(),
    }
}

#[tauri::command]
pub fn agent_status(state: State<'_, AppState>) -> AgentStatus {
    status(&state)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    /// Politique en vigueur (`None` : aucune, ou fichier altéré).
    active: Option<AgentPolicy>,
    /// Élargissement en attente (effet à `pending.effectiveAt`).
    pending: Option<AgentPolicy>,
    state: &'static str,
}

#[tauri::command]
pub fn agent_policy_get(state: State<'_, AppState>) -> CmdResult<PolicyView> {
    ensure_unlocked(&state)?;
    let key = subkey(&state, POLICY_KEY_PURPOSE)?;
    let now = chrono::Utc::now();
    Ok(match policy::load(&state.data_dir, &key, now, state.vault.as_ref()) {
        PolicyState::Missing => PolicyView { active: None, pending: None, state: "missing" },
        PolicyState::Tampered(_) => PolicyView { active: None, pending: None, state: "tampered" },
        PolicyState::Ok { policy: p, pending_at } => {
            let pending = pending_at.and_then(|_| policy::pending(&state.data_dir, &key, state.vault.as_ref()));
            PolicyView { active: Some(p), pending, state: "ok" }
        }
    })
}

/// Enregistre la politique : mot de passe maître + A2F (facteur fort s'il en existe un). Un
/// élargissement ne prend effet qu'après le délai de latence.
#[tauri::command]
pub async fn agent_policy_save(
    app: AppHandle,
    state: State<'_, AppState>,
    policy: PolicyInput,
    master_password: String,
    factor_response: FactorResponse,
) -> CmdResult<SaveOutcome> {
    let payload = serde_json::to_vec(&policy)?;
    let auth = authorize(&app, &state, master_password, factor_response, "agent-policy", &payload, true).await;
    let (v, strong) = match auth {
        Ok(x) => x,
        Err(e) => {
            state.audit.log_as("ui", "agent : politique", "politique", "modification refusée (authentification)");
            return Err(e);
        }
    };
    let key = subkey(&state, POLICY_KEY_PURPOSE)?;
    let now = chrono::Utc::now();
    let previous = match policy::load(&state.data_dir, &key, now, state.vault.as_ref()) {
        PolicyState::Ok { policy, .. } => Some(policy),
        PolicyState::Missing => None,
        PolicyState::Tampered(_) => {
            // Fichier altéré remplacé : le pont reste coupé jusqu'à sa réactivation.
            state.agent.broker.cut(CutReason::PolicyTamper);
            None
        }
    };
    let set = runbooks::load(&state.data_dir, &policy.runbook_signers);
    // Dossiers et appartenance des identifiants : empreintes du périmètre (H2).
    let creds = policy::CredIndex::from_vault(&state.vault.lock().unwrap())?;
    let (resolved, mut warnings) = {
        let inv = state.inventory.lock().unwrap();
        policy::resolve(&policy, &inv, previous.as_ref(), &creds, &set.runbooks, now)?
    };
    if !strong {
        warnings.push("aucun facteur fort (clé FIDO2, Windows Hello) enrôlé : la politique est protégée par TOTP seul".into());
    }
    let out = policy::save(&state.data_dir, &key, resolved, previous.as_ref(), warnings, state.vault.as_ref())?;
    state.audit.log_as(
        "ui",
        "agent : politique",
        "politique",
        &format!(
            "politique enregistrée ({:?}, {} hôte(s), facteur {}){}",
            out.policy.mode,
            out.policy.scope.len(),
            v.kind.as_str(),
            if out.widened { format!(", élargissement effectif à {}", out.effective_at.to_rfc3339()) } else { String::new() }
        ),
    );
    Ok(out)
}

/// Annule un élargissement en attente (restreindre : sans authentification).
#[tauri::command]
pub fn agent_policy_cancel_pending(state: State<'_, AppState>) -> CmdResult<bool> {
    ensure_unlocked(&state)?;
    let key = subkey(&state, POLICY_KEY_PURPOSE)?;
    let done = policy::cancel_pending(&state.data_dir, &key, state.vault.as_ref())?;
    if done {
        state.audit.log_as("ui", "agent : politique", "politique", "élargissement en attente annulé");
    }
    Ok(done)
}

// ───────────────────────────── Activation, coupure ─────────────────────────────

/// Active le pont pour `lease_minutes` (plafonné par la politique) : mot de passe maître + A2F.
#[tauri::command]
pub async fn agent_enable(
    app: AppHandle,
    state: State<'_, AppState>,
    lease_minutes: u32,
    master_password: String,
    factor_response: FactorResponse,
) -> CmdResult<AgentStatus> {
    ensure_unlocked(&state)?;
    let policy = match state.agent.broker.policy_state() {
        Some(PolicyState::Ok { policy, .. }) => policy,
        Some(PolicyState::Missing) => return Err(CoreError::Invalid("enregistrez d'abord une politique pour l'agent".into())),
        Some(PolicyState::Tampered(_)) => {
            return Err(CoreError::Invalid("politique de l'agent illisible ou altérée : enregistrez-la à nouveau".into()))
        }
        None => return Err(CoreError::VaultLocked),
    };
    if !state.agent.integrity.has_key() {
        on_vault_unlocked(&app, &state);
    }
    if state.agent.integrity.check() == IntegrityState::Tampered {
        return Err(CoreError::Invalid(
            "inventory.json a été modifié hors de ShellDeck : vérifiez l'inventaire puis confirmez-le avant d'activer le pont".into(),
        ));
    }
    let lease = lease_minutes.clamp(1, policy.limits.lease_minutes);
    let (v, _) = authorize(&app, &state, master_password, factor_response, "agent-enable", format!("lease={lease}").as_bytes(), false).await?;
    start(&state, Duration::from_secs(u64::from(lease) * 60)).await?;
    state.audit.log_as("ui", "agent", "pont", &format!("activation ({lease} min, facteur {})", v.kind.as_str()));
    Ok(status(&state))
}

/// Démarre le canal local et active le courtier.
async fn start(state: &AppState, lease: Duration) -> CmdResult<()> {
    let broker = state.agent.broker.clone();
    let endpoint = state.agent.endpoint.clone();
    let (tx, rx) = tokio::sync::watch::channel(false);
    broker.enable(lease, endpoint.clone(), tx);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let handler: Arc<dyn shelldeck_core::agentlink::LinkHandler> = broker.clone();
    let b2 = broker.clone();
    tauri::async_runtime::spawn(async move {
        let r = shelldeck_core::agentlink::serve(&endpoint, handler, rx).await;
        if let Err(e) = &r {
            tracing::warn!("canal de l'agent : {e}");
        }
        let failed = r.is_err();
        let _ = done_tx.send(r);
        if failed {
            b2.cut(CutReason::ServerStopped);
        }
    });
    // Échec immédiat (point d'écoute déjà tenu par un autre processus…) : signalé à l'utilisateur.
    if let Ok(Ok(Err(e))) = tokio::time::timeout(Duration::from_millis(400), done_rx).await {
        broker.cut(CutReason::ServerStopped);
        return Err(CoreError::Other(format!("le canal local de l'agent n'a pas pu démarrer : {e}")));
    }
    Ok(())
}

/// Arrêt d'urgence (I8) : aucune authentification.
#[tauri::command]
pub fn agent_cut(state: State<'_, AppState>) {
    state.agent.broker.cut(CutReason::Manual);
}

// ───────────────────────────── Jetons ─────────────────────────────

#[tauri::command]
pub fn agent_tokens(state: State<'_, AppState>) -> CmdResult<Vec<TokenInfo>> {
    ensure_unlocked(&state)?;
    let key = subkey(&state, TOKENS_KEY_PURPOSE)?;
    Ok(TokenStore::open(&state.data_dir, &key, state.vault.clone())?.list())
}

/// Crée un jeton (affiché une seule fois) : mot de passe maître + A2F.
#[tauri::command]
pub async fn agent_token_create(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    bind_exe: Option<bool>,
    master_password: String,
    factor_response: FactorResponse,
) -> CmdResult<NewToken> {
    let (v, _) = authorize(&app, &state, master_password, factor_response, "agent-token", name.as_bytes(), false).await?;
    let key = subkey(&state, TOKENS_KEY_PURPOSE)?;
    // Magasin altéré ou revenu en arrière : remplacé par un magasin vide (opération authentifiée
    // par mot de passe maître + A2F), ce qui révoque tous les anciens jetons.
    let (mut store, reset) = TokenStore::open_or_reset(&state.data_dir, &key, state.vault.clone())?;
    if reset {
        state.audit.log_as("ui", "agent : jeton", "jetons", "fichier des jetons illisible ou altéré : remplacé, tous les anciens jetons sont révoqués");
    }
    let t = store.create(&name, bind_exe.unwrap_or(true))?;
    drop(store);
    state.audit.log_as("ui", "agent : jeton", &t.info.name, &format!("jeton créé ({}, facteur {})", t.info.fingerprint, v.kind.as_str()));
    Ok(t)
}

/// Révoque un jeton (sans authentification : restreindre est toujours immédiat).
#[tauri::command]
pub fn agent_token_revoke(state: State<'_, AppState>, id: Uuid) -> CmdResult<TokenInfo> {
    ensure_unlocked(&state)?;
    let key = subkey(&state, TOKENS_KEY_PURPOSE)?;
    // Révocation enregistrée d'abord dans la session (approbations en attente échouées, exécutions
    // en cours interrompues), puis dans le fichier, sous le verrou des jetons.
    state.agent.broker.token_revoked(id, "", "");
    let info = TokenStore::open(&state.data_dir, &key, state.vault.clone())?.revoke(id)?;
    state.agent.broker.token_revoked(info.id, &info.fingerprint, &info.name);
    state.audit.log_as("ui", "agent : jeton", &info.name, &format!("jeton révoqué ({})", info.fingerprint));
    Ok(info)
}

// ───────────────────────────── Approbations ─────────────────────────────

#[tauri::command]
pub fn agent_approvals(state: State<'_, AppState>) -> Vec<ApprovalInfo> {
    state.agent.broker.approvals().list()
}

/// Approuve une demande : A2F liée à son empreinte (facteur fort si la demande est « renforcée »
/// et qu'un facteur fort existe).
#[tauri::command]
pub async fn agent_approve(app: AppHandle, state: State<'_, AppState>, id: Uuid, factor_response: FactorResponse) -> CmdResult<ApprovalInfo> {
    ensure_unlocked(&state)?;
    let (ch, info) = state.agent.broker.approvals().challenge(id)?;
    if info.reinforced && matches!(factor_response, FactorResponse::Totp { .. } | FactorResponse::Backup { .. }) {
        let strong = crate::factors::with_store(&app, &state, |s, _| Ok(s.has_strong())).await?;
        if strong {
            return Err(CoreError::Invalid("approbation renforcée : un facteur fort (clé FIDO2 ou Windows Hello) est exigé".into()));
        }
    }
    let challenge_id = ch.id;
    let v = crate::factors::verify_challenge(&app, &state, ch, factor_response).await?;
    let info = state.agent.broker.approvals().approve(id, challenge_id, &v)?;
    state.audit.log_as("ui", "agent : approbation", &info.host, &format!("demande {} approuvée (empreinte {}, facteur {})", info.id, info.digest, v.kind.as_str()));
    Ok(info)
}

#[tauri::command]
pub fn agent_reject(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    let info = state.agent.broker.approvals().reject(id)?;
    state.audit.log_as("ui", "agent : approbation", &info.host, &format!("demande {} refusée (empreinte {})", info.id, info.digest));
    Ok(())
}

// ───────────────────────────── Activité, alertes ─────────────────────────────

#[tauri::command]
pub fn agent_activity(state: State<'_, AppState>, limit: Option<usize>) -> Vec<ActivityEntry> {
    state.agent.broker.activity(limit.unwrap_or(200).min(500))
}

#[tauri::command]
pub fn agent_alerts_clear(state: State<'_, AppState>) {
    state.agent.broker.clear_alerts();
}

// ───────────────────────────── Intégrité de l'inventaire ─────────────────────────────

/// L'utilisateur reconnaît l'inventaire actuel après une alerte d'intégrité : mot de passe maître + A2F.
#[tauri::command]
pub async fn agent_inventory_trust(app: AppHandle, state: State<'_, AppState>, master_password: String, factor_response: FactorResponse) -> CmdResult<IntegrityState> {
    let (v, _) = authorize(&app, &state, master_password, factor_response, "inventory-trust", b"inventory-trust", false).await?;
    if !state.agent.integrity.has_key() {
        on_vault_unlocked(&app, &state);
    }
    state.agent.integrity.trust_current()?;
    state.audit.log_as("ui", "intégrité", "inventaire", &format!("inventaire actuel reconnu par l'utilisateur (facteur {})", v.kind.as_str()));
    Ok(state.agent.integrity.state())
}

// ───────────────────────────── Runbooks ─────────────────────────────

fn current_signers(state: &AppState) -> Vec<String> {
    match state.agent.broker.policy_state() {
        Some(PolicyState::Ok { policy, .. }) => policy.runbook_signers,
        _ => Vec::new(),
    }
}

/// Runbooks du fichier signé (seuls ceux d'un signataire approuvé par la politique sont exposés).
#[tauri::command]
pub fn agent_runbooks(state: State<'_, AppState>) -> RunbookSet {
    runbooks::load(&state.data_dir, &current_signers(&state))
}

/// Importe un fichier de runbooks signé (jeton de fichier choisi dans une boîte de dialogue).
/// Un fichier non signé ou altéré est refusé ; un signataire non approuvé est conservé mais
/// n'expose rien tant que la politique ne l'approuve pas.
#[tauri::command]
pub fn agent_runbooks_import(state: State<'_, AppState>, token: String) -> CmdResult<RunbookSet> {
    let p = state.grants.path(&token, false)?;
    if std::fs::metadata(&p)?.len() > 1024 * 1024 {
        return Err(CoreError::Invalid("fichier trop volumineux".into()));
    }
    let text = std::fs::read_to_string(&p)?;
    let v = shelldeck_core::templates::verify(&text)?;
    let Some(fp) = v.signer_fingerprint else {
        return Err(CoreError::Invalid("fichier de runbooks non signé : import refusé".into()));
    };
    let dest = state.data_dir.join(RUNBOOKS_FILE);
    shelldeck_core::fsutil::atomic_write(&dest, text.as_bytes())?;
    shelldeck_core::fsutil::restrict_to_owner(&dest);
    state.audit.log_as("ui", "agent : runbooks", "runbooks", &format!("fichier de runbooks importé (signataire {fp})"));
    Ok(runbooks::load(&state.data_dir, &current_signers(&state)))
}

// ───────────────────────────── Configuration MCP ─────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSnippet {
    client: String,
    /// Chemin du relais `shelldeck-mcp` livré avec l'application.
    command: String,
    args: Vec<String>,
    /// Le relais existe à cet emplacement.
    found: bool,
    /// `yaml` (Hermes), `json` (Claude Code), `toml` (Codex).
    format: &'static str,
    /// Fichier de configuration du client où coller l'extrait.
    config_file: &'static str,
    text: String,
}

/// Extrait de configuration MCP pour un client. Ne contient **aucun** jeton : un chemin de fichier
/// à remplacer, où l'utilisateur colle le jeton affiché à sa création (fichier lisible par lui seul).
#[tauri::command]
pub fn agent_mcp_snippet(state: State<'_, AppState>, client: String) -> CmdResult<McpSnippet> {
    let exe_name = if cfg!(windows) { "shelldeck-mcp.exe" } else { "shelldeck-mcp" };
    let path = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(exe_name))).unwrap_or_else(|| PathBuf::from(exe_name));
    let found = path.exists();
    let command = path.to_string_lossy().into_owned();
    let token_file = if cfg!(windows) { r"C:\Users\<vous>\.shelldeck\agent.token".to_string() } else { "~/.shelldeck/agent.token".to_string() };
    let args = vec!["--data-dir".to_string(), state.data_dir.to_string_lossy().into_owned(), "--token-file".to_string(), token_file];
    let json_str = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let (format, config_file, text) = match client.as_str() {
        "hermes" => (
            "yaml",
            "~/.hermes/config.yaml",
            format!(
                "mcp_servers:\n  shelldeck:\n    command: {}\n    args: [{}]\n    tools:\n      include: [list_hosts, get_facts, get_config_backup, check_status, list_runbooks, run_runbook, run_command]\n",
                json_str(&command),
                args.iter().map(|a| json_str(a)).collect::<Vec<_>>().join(", ")
            ),
        ),
        "claude" => (
            "json",
            ".mcp.json (projet) ou ~/.claude.json",
            serde_json::to_string_pretty(&json!({ "mcpServers": { "shelldeck": { "type": "stdio", "command": command, "args": args } } }))?,
        ),
        "codex" => (
            "toml",
            "~/.codex/config.toml",
            format!(
                "[mcp_servers.shelldeck]\ncommand = {}\nargs = [{}]\n",
                json_str(&command),
                args.iter().map(|a| json_str(a)).collect::<Vec<_>>().join(", ")
            ),
        ),
        _ => return Err(CoreError::Invalid("client inconnu (hermes, claude, codex)".into())),
    };
    Ok(McpSnippet { client, command, args, found, format, config_file, text })
}

#[cfg(test)]
mod tests {
    #[test]
    fn snippets_never_embed_a_token() {
        // Les extraits sont construits à partir du chemin et des arguments seulement ; vérifié
        // sur le gabarit : aucune variable d'environnement de jeton, aucun préfixe de jeton.
        let src = include_str!("agent.rs");
        let start = src.find("pub fn agent_mcp_snippet").unwrap();
        let body = &src[start..src[start..].find("#[cfg(test)]").map(|i| start + i).unwrap()];
        assert!(!body.contains("SHELLDECK_AGENT_TOKEN") && !body.contains("sdagent_"));
    }
}
