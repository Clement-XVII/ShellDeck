//! Verrouillage centralisé (C1, C2) et masquage par valeur (C4) côté application.
//!
//! - [`lock_all`] est le **seul** chemin de verrouillage : coffre effacé, dictionnaire de
//!   masquage vidé, toutes les tâches longues annulées (les `Target.auth` copiés par
//!   `prepare_targets` sont détruits avec elles), sessions interactives fermées si demandé,
//!   crochets abonnés appelés (pont agent…), audit, événement `security-locked` vers l'interface.
//! - Le minuteur d'inactivité tourne côté Rust : l'interface ne fait que signaler l'activité
//!   ([`activity_ping`]). Un webview figé ou contourné n'empêche donc pas le verrouillage.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use shelldeck_core::mass::MassEvent;
use shelldeck_core::redact::SecretMasker;
use shelldeck_core::CoreError;
use tauri::{Emitter, Manager, State};
use uuid::Uuid;

use crate::{AppState, CmdResult};

/// Origine d'un verrouillage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockReason {
    /// Délai d'inactivité écoulé (minuteur côté Rust).
    Idle,
    /// Demande explicite de l'utilisateur.
    Manual,
    /// Clé FIDO2 retirée.
    KeyRemoved,
    /// Politique de l'agent altérée.
    AgentPolicyTamper,
    /// Trop d'échecs d'authentification.
    TooManyFailures,
    /// Fermeture de l'application.
    Shutdown,
}

impl LockReason {
    fn label(self) -> &'static str {
        match self {
            LockReason::Idle => "inactivité",
            LockReason::Manual => "manuel",
            LockReason::KeyRemoved => "clé de sécurité retirée",
            LockReason::AgentPolicyTamper => "politique de l'agent altérée",
            LockReason::TooManyFailures => "trop d'échecs d'authentification",
            LockReason::Shutdown => "fermeture de l'application",
        }
    }
}

/// Crochet appelé à chaque verrouillage (après l'effacement du coffre et l'annulation des tâches).
/// Il ne doit ni bloquer longtemps ni enregistrer un autre crochet (verrou tenu pendant l'appel).
pub type LockHook = Box<dyn Fn(LockReason) + Send + Sync>;

/// Abonne un crochet au verrouillage (ex. coupure du pont agent).
pub fn register_lock_hook(state: &AppState, hook: LockHook) {
    state.lock_hooks.lock().unwrap().push(hook);
}

// ───────────────────────────── Réglages ─────────────────────────────

/// Réglages de sécurité persistés côté backend (`security.json` du dossier de données).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SecuritySettings {
    /// Verrouillage après ce nombre de minutes d'inactivité (0 = jamais).
    pub idle_minutes: u32,
    /// Au verrouillage, fermer les sessions interactives et explorateurs de fichiers ouverts
    /// (toujours fait pour un retrait de clé FIDO).
    pub close_sessions_on_lock: bool,
    /// Verrouiller dès que la clé FIDO2 surveillée est retirée (F7 b, voir `keywatch`).
    pub lock_on_key_removal: bool,
    /// Identités USB (VID, PID, numéro de série : non secrètes) des clés FIDO2 enrôlées, copiées
    /// depuis le magasin des facteurs (scellé, illisible coffre verrouillé) pour que la
    /// surveillance et le contrôle au déverrouillage fonctionnent sans le coffre.
    pub watched_keys: Vec<shelldeck_core::factors::KeyPresence>,
    /// Exiger un second facteur au déverrouillage du coffre (voir `unlock2fa`).
    #[serde(rename = "require2faUnlock")]
    pub require_2fa_unlock: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        SecuritySettings {
            idle_minutes: 15,
            close_sessions_on_lock: false,
            lock_on_key_removal: false,
            watched_keys: Vec::new(),
            require_2fa_unlock: false,
        }
    }
}

/// Délai d'inactivité maximal accepté (8 h, comme l'interface).
const MAX_IDLE_MINUTES: u32 = 480;
/// Période de contrôle du minuteur d'inactivité.
const IDLE_TICK: Duration = Duration::from_secs(10);

pub struct Security {
    path: PathBuf,
    settings: Mutex<SecuritySettings>,
    last_activity: Mutex<Instant>,
    /// Verrouillage d'inactivité déjà déclenché depuis la dernière activité.
    idle_fired: AtomicBool,
    /// Coffre ouvert en attente du second facteur (A2F au déverrouillage).
    pub(crate) pending: crate::unlock2fa::PendingSlot,
    /// État de la surveillance de la clé FIDO2 (verrouillage au retrait).
    pub(crate) keywatch: crate::keywatch::Runtime,
}

/// Vrai si le délai d'inactivité est écoulé (0 = verrouillage automatique désactivé).
fn idle_expired(minutes: u32, elapsed: Duration) -> bool {
    minutes > 0 && elapsed >= Duration::from_secs(u64::from(minutes) * 60)
}

impl Security {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("security.json");
        let settings = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<SecuritySettings>(&b).ok())
            .unwrap_or_default();
        Security {
            path,
            settings: Mutex::new(settings),
            last_activity: Mutex::new(Instant::now()),
            idle_fired: AtomicBool::new(false),
            pending: Default::default(),
            keywatch: Default::default(),
        }
    }

    pub fn settings(&self) -> SecuritySettings {
        self.settings.lock().unwrap().clone()
    }

    pub(crate) fn update(&self, f: impl FnOnce(&mut SecuritySettings)) -> CmdResult<SecuritySettings> {
        let mut s = self.settings.lock().unwrap();
        let mut next = s.clone();
        f(&mut next);
        if next != *s {
            shelldeck_core::fsutil::atomic_write(&self.path, &serde_json::to_vec_pretty(&next)?)?;
            shelldeck_core::fsutil::restrict_to_owner(&self.path);
            *s = next;
        }
        Ok(s.clone())
    }

    /// Activité de l'utilisateur : repousse l'échéance.
    pub fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
        self.idle_fired.store(false, Ordering::SeqCst);
    }

    /// Vrai une seule fois par période d'inactivité, quand le délai est écoulé.
    fn take_idle_due(&self) -> bool {
        let minutes = self.settings.lock().unwrap().idle_minutes;
        let elapsed = self.last_activity.lock().unwrap().elapsed();
        idle_expired(minutes, elapsed) && !self.idle_fired.swap(true, Ordering::SeqCst)
    }
}

// ───────────────────────────── Masquage (C4) ─────────────────────────────

/// Reconstruit le dictionnaire de masquage depuis le coffre (vide s'il est verrouillé). À appeler
/// après le déverrouillage et toute modification des secrets, **sans** tenir le verrou du coffre.
pub fn refresh_masker(state: &AppState) {
    let values = state.vault.lock().unwrap().secret_values();
    let m = SecretMasker::from_values(values);
    *state.masker.write().unwrap_or_else(|p| p.into_inner()) = m;
}

/// Exécute une modification du coffre puis reconstruit le dictionnaire de masquage.
pub fn vault_change<T>(state: &AppState, f: impl FnOnce(&mut shelldeck_core::vault::Vault) -> CmdResult<T>) -> CmdResult<T> {
    let r = f(&mut state.vault.lock().unwrap());
    refresh_masker(state);
    r
}

/// Masquage complet (valeurs du coffre, blocs de clé privée, motifs courants) d'un texte qui peut
/// reprendre une sortie de commande (messages d'erreur, journal).
pub fn mask(masker: &RwLock<SecretMasker>, s: &str) -> String {
    masker.read().unwrap_or_else(|p| p.into_inner()).mask(s)
}

/// Masque un évènement d'action de masse avant son envoi à l'interface. La sortie affichée n'est
/// masquée que par valeur exacte (secrets du coffre, blocs de clé privée) pour rester lisible ;
/// les messages d'erreur le sont complètement.
pub fn mask_event(masker: &RwLock<SecretMasker>, e: MassEvent) -> MassEvent {
    let m = masker.read().unwrap_or_else(|p| p.into_inner());
    match e {
        MassEvent::Output { host_id, text, stderr } => MassEvent::Output { host_id, text: m.mask_exact(&text), stderr },
        MassEvent::Warning { host_id, text } => MassEvent::Warning { host_id, text: m.mask(&text) },
        MassEvent::Finished { host_id, ok, exit_code, error, duration_ms } => {
            MassEvent::Finished { host_id, ok, exit_code, error: error.map(|x| m.mask(&x)), duration_ms }
        }
        other => other,
    }
}

// ───────────────────────────── Verrouillage (C1, C2) ─────────────────────────────

type Jobs = Mutex<HashMap<Uuid, tauri::async_runtime::JoinHandle<()>>>;
type Gates = Mutex<HashMap<Uuid, Arc<tokio::sync::Notify>>>;

/// Annule toutes les tâches longues et oublie les portes de vagues. L'abandon détruit le futur de
/// la tâche, donc ses sous-tâches (`JoinSet`) et les cibles préparées qu'elles détiennent
/// (identifiants `Zeroizing`, `Arc<PrivateKey>`). Renvoie le nombre de tâches annulées.
pub(crate) fn cancel_jobs(jobs: &Jobs, gates: &Gates) -> usize {
    let drained: Vec<_> = jobs.lock().unwrap().drain().collect();
    for (_, h) in &drained {
        h.abort();
    }
    gates.lock().unwrap().clear();
    drained.len()
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LockedEvent {
    reason: LockReason,
    cancelled_jobs: usize,
    sessions_closed: bool,
}

/// Verrouillage complet. Voir l'en-tête du module.
pub fn lock_all(app: &tauri::AppHandle, state: &AppState, reason: LockReason) {
    // Un déverrouillage en attente du second facteur est abandonné **avant** de verrouiller le
    // coffre : une vérification qui aboutit en même temps ne peut plus l'installer (l'époque est
    // changée sous le verrou de l'emplacement, voir `unlock2fa::PendingSlot::install_if_current`).
    state.security.pending.clear();
    let was_unlocked = {
        let mut v = state.vault.lock().unwrap();
        let u = v.is_unlocked();
        v.lock();
        u
    };
    *state.masker.write().unwrap_or_else(|p| p.into_inner()) = SecretMasker::empty();
    let cancelled = cancel_jobs(&state.jobs, &state.wave_gates);
    let close = matches!(reason, LockReason::KeyRemoved | LockReason::Shutdown) || state.security.settings().close_sessions_on_lock;
    if close {
        state.sessions.close_all();
        // À la fermeture, les explorateurs sont fermés de façon synchrone par le gestionnaire de sortie.
        let files = if reason == LockReason::Shutdown { Vec::new() } else { state.files.drain() };
        for c in files {
            tauri::async_runtime::spawn(async move { c.close().await });
        }
    }
    for hook in state.lock_hooks.lock().unwrap().iter() {
        hook(reason);
    }
    // Un verrouillage d'inactivité sans effet (coffre déjà verrouillé, rien en cours) n'est pas journalisé.
    if was_unlocked || cancelled > 0 || reason != LockReason::Idle {
        state.audit.log(
            "verrouillage",
            reason.label(),
            &format!("coffre {}, {cancelled} tâche(s) annulée(s){}", if was_unlocked { "verrouillé" } else { "déjà verrouillé" }, if close { ", sessions fermées" } else { "" }),
        );
    }
    tracing::info!("verrouillage ({}) : {cancelled} tâche(s) annulée(s)", reason.label());
    let _ = app.emit("security-locked", LockedEvent { reason, cancelled_jobs: cancelled, sessions_closed: close });
}

/// Minuteur d'inactivité côté Rust : verrouille à l'échéance même si l'interface ne répond plus.
pub fn start_idle_timer(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(IDLE_TICK).await;
            let state = app.state::<AppState>();
            if state.security.take_idle_due() {
                lock_all(&app, &state, LockReason::Idle);
            }
        }
    });
}

// ───────────────────────────── Commandes ─────────────────────────────

/// Activité de l'utilisateur (appelée par l'interface, débit limité côté interface).
#[tauri::command]
pub fn activity_ping(state: State<'_, AppState>) {
    state.security.touch();
}

#[tauri::command]
pub fn security_get(state: State<'_, AppState>) -> SecuritySettings {
    state.security.settings()
}

/// Délai de verrouillage automatique (minutes, 0 = jamais, 480 maximum).
#[tauri::command]
pub fn security_set_idle(state: State<'_, AppState>, minutes: u32) -> CmdResult<SecuritySettings> {
    if minutes > MAX_IDLE_MINUTES {
        return Err(CoreError::Invalid(format!("délai de verrouillage trop long ({minutes} min, maximum {MAX_IDLE_MINUTES})")));
    }
    let s = state.security.update(|s| s.idle_minutes = minutes)?;
    state.security.touch();
    Ok(s)
}

/// Fermeture des sessions interactives au verrouillage.
#[tauri::command]
pub fn security_set_close_sessions(state: State<'_, AppState>, enabled: bool) -> CmdResult<SecuritySettings> {
    let before = state.security.settings().close_sessions_on_lock;
    let s = state.security.update(|s| s.close_sessions_on_lock = enabled)?;
    if before != enabled {
        state.audit.log("sécurité", "verrouillage", if enabled { "fermeture des sessions au verrouillage activée" } else { "fermeture des sessions au verrouillage désactivée" });
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Secret copié dans une tâche : signale sa destruction.
    struct Copied(Arc<AtomicUsize>, #[allow(dead_code)] zeroize::Zeroizing<String>);
    impl Drop for Copied {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn cancel_aborts_jobs_drops_copied_secrets_and_clears_gates() {
        let jobs: Jobs = Mutex::new(HashMap::new());
        let gates: Gates = Mutex::new(HashMap::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let id = Uuid::new_v4();
            let (d, s) = (dropped.clone(), started.clone());
            // Comme `mass::run` : une tâche parente et des sous-tâches (JoinSet) qui détiennent les secrets.
            let h = tauri::async_runtime::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for _ in 0..2 {
                    let secret = Copied(d.clone(), zeroize::Zeroizing::new("mot-de-passe".into()));
                    let s = s.clone();
                    set.spawn(async move {
                        let _keep = secret;
                        s.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    });
                }
                while set.join_next().await.is_some() {}
            });
            jobs.lock().unwrap().insert(id, h);
            gates.lock().unwrap().insert(id, Arc::new(tokio::sync::Notify::new()));
        }
        let wait = |cond: &dyn Fn() -> bool| {
            let t = Instant::now();
            while !cond() && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait(&|| started.load(Ordering::SeqCst) == 6);
        assert_eq!(started.load(Ordering::SeqCst), 6, "sous-tâches démarrées");
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        assert_eq!(cancel_jobs(&jobs, &gates), 3);
        assert!(jobs.lock().unwrap().is_empty() && gates.lock().unwrap().is_empty());
        wait(&|| dropped.load(Ordering::SeqCst) == 6);
        assert_eq!(dropped.load(Ordering::SeqCst), 6, "secrets copiés détruits à l'annulation");
    }

    #[test]
    fn idle_deadline() {
        assert!(!idle_expired(0, Duration::from_secs(1_000_000)), "0 = jamais");
        assert!(!idle_expired(15, Duration::from_secs(14 * 60 + 59)));
        assert!(idle_expired(15, Duration::from_secs(15 * 60)));
    }

    #[test]
    fn settings_persist_and_idle_fires_once_per_idle_period() {
        let dir = std::env::temp_dir().join(format!("shelldeck-security-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Security::load(&dir);
        assert_eq!(s.settings(), SecuritySettings::default());
        s.update(|x| {
            x.idle_minutes = 1;
            x.close_sessions_on_lock = true;
        })
        .unwrap();
        let again = Security::load(&dir);
        assert_eq!(again.settings(), SecuritySettings { idle_minutes: 1, close_sessions_on_lock: true, ..Default::default() });
        assert!(!again.take_idle_due(), "activité récente");
        *again.last_activity.lock().unwrap() = Instant::now() - Duration::from_secs(61);
        assert!(again.take_idle_due());
        assert!(!again.take_idle_due(), "une seule fois par période d'inactivité");
        again.touch();
        assert!(!again.take_idle_due());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mass_events_are_masked() {
        let m = RwLock::new(SecretMasker::from_values(vec![zeroize::Zeroizing::new("H0st-Passw0rd".into())]));
        let id = Uuid::new_v4();
        match mask_event(&m, MassEvent::Output { host_id: id, text: "echo H0st-Passw0rd\n".into(), stderr: false }) {
            MassEvent::Output { text, .. } => assert_eq!(text, "echo ***\n"),
            _ => unreachable!(),
        }
        match mask_event(&m, MassEvent::Finished { host_id: id, ok: false, exit_code: None, error: Some("refus H0st-Passw0rd".into()), duration_ms: 0 }) {
            MassEvent::Finished { error, .. } => assert_eq!(error.as_deref(), Some("refus ***")),
            _ => unreachable!(),
        }
    }
}
