//! Actions de masse : même action exécutée en parallèle (avec plafond) sur plusieurs hôtes.
//! Chaque hôte produit son propre résultat ; l'échec de l'un ne bloque jamais les autres.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::history::{History, HistoryEntry};
use crate::known_hosts::KnownHosts;
use crate::sftp::{self, SftpConn};
use crate::ssh::exec::Interpreter;
use crate::remote::Remote;
use crate::ssh::{self, Target};
use crate::winrm::WinrmTarget;

/// Étape de playbook.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookStep {
    pub name: String,
    pub interpreter: Interpreter,
    pub script: String,
    pub timeout_secs: u64,
    /// Exécuter seulement si l'étape précédente a réussi.
    #[serde(default)]
    pub only_if_previous_ok: bool,
    /// Arrêter le playbook si cette étape échoue (ancien réglage, utilisé quand `on_failure` est absent).
    #[serde(default = "yes")]
    pub stop_on_error: bool,
    /// Identifiant stable de l'étape (cible des sauts, insensible au réordonnancement).
    #[serde(default)]
    pub id: Option<String>,
    /// Suite si l'étape réussit (défaut : étape suivante).
    #[serde(default)]
    pub on_success: Option<StepOutcome>,
    /// Suite si l'étape échoue (défaut : selon `stop_on_error`).
    #[serde(default)]
    pub on_failure: Option<StepOutcome>,
}

fn yes() -> bool {
    true
}

/// Suite donnée à une étape de playbook : `"next"`, `"stop"` ou `{ "goto": <id ou index 0-based> }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StepOutcome {
    Next,
    Stop,
    Goto(StepRef),
}

/// Cible d'un saut : identifiant d'étape (de préférence) ou index (à partir de 0).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum StepRef {
    Index(usize),
    Id(String),
}

impl PlaybookStep {
    fn failure_outcome(&self) -> StepOutcome {
        self.on_failure.clone().unwrap_or(if self.stop_on_error { StepOutcome::Stop } else { StepOutcome::Next })
    }
}

/// Nombre maximal d'étapes parcourues par hôte (protection contre les boucles de sauts).
pub const PLAYBOOK_MAX_STEPS: usize = 50;

/// Résultat d'une étape du point de vue du parcours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Ok,
    Failed,
    Skipped,
}

fn resolve_step(steps: &[PlaybookStep], r: &StepRef) -> Option<usize> {
    match r {
        StepRef::Index(i) => (*i < steps.len()).then_some(*i),
        StepRef::Id(id) => steps.iter().position(|s| s.id.as_deref() == Some(id.as_str())),
    }
}

/// Vérifie que toutes les cibles de saut existent.
pub fn validate_playbook(steps: &[PlaybookStep]) -> std::result::Result<(), String> {
    for (i, st) in steps.iter().enumerate() {
        for o in [&st.on_success, &st.on_failure].into_iter().flatten() {
            if let StepOutcome::Goto(r) = o {
                if resolve_step(steps, r).is_none() {
                    return Err(format!("étape {} « {} » : étape cible du saut introuvable", i + 1, st.name));
                }
            }
        }
    }
    Ok(())
}

/// Texte d'une suite (« étape suivante », « arrêter », « aller à l'étape 3 « Nom » »).
fn describe_outcome(steps: &[PlaybookStep], o: &StepOutcome) -> String {
    match o {
        StepOutcome::Next => "étape suivante".into(),
        StepOutcome::Stop => "arrêter".into(),
        StepOutcome::Goto(r) => match resolve_step(steps, r) {
            Some(j) => format!("aller à l'étape {} « {} »", j + 1, steps[j].name),
            None => "saut invalide".into(),
        },
    }
}

/// Parcours d'un playbook pour un hôte, indépendant de l'exécution (testable sans hôte).
/// L'appelant exécute `current()`, puis rapporte le résultat avec `advance()`.
pub struct PlaybookWalker<'a> {
    steps: &'a [PlaybookStep],
    /// Simulation : les sauts et l'arrêt sur succès sont décrits, pas suivis.
    simulate: bool,
    pos: Option<usize>,
    prev_ok: bool,
    /// Le dernier échec avait une suite choisie explicitement (« continuer » ou saut).
    failure_handled: bool,
    /// Échec non rattrapé par un saut (arrêt ou « continuer ») : l'hôte est en échec.
    pub failed: bool,
    /// Le playbook s'est arrêté sur un échec.
    pub stopped_on_failure: bool,
    pub path: Vec<(usize, StepStatus)>,
}

impl<'a> PlaybookWalker<'a> {
    pub fn new(steps: &'a [PlaybookStep], simulate: bool) -> Self {
        Self {
            steps,
            simulate,
            pos: (!steps.is_empty()).then_some(0),
            prev_ok: true,
            failure_handled: false,
            failed: false,
            stopped_on_failure: false,
            path: Vec::new(),
        }
    }
    /// Étape à exécuter, `None` quand le playbook est terminé pour cet hôte.
    pub fn current(&self) -> Option<usize> {
        self.pos
    }
    /// L'étape courante doit être ignorée (« seulement si l'étape précédente a réussi »).
    /// Un échec dont la suite a été choisie explicitement (« continuer » ou saut) ne bloque pas :
    /// l'étape atteinte s'exécute, comme l'indique l'interface.
    pub fn blocked_by_previous(&self) -> bool {
        self.pos.is_some_and(|i| self.steps[i].only_if_previous_ok && !self.prev_ok && !self.failure_handled)
    }
    /// Enregistre le résultat de l'étape courante et passe à la suivante.
    /// `Err` : saut invalide ou boucle (le playbook s'arrête en échec).
    pub fn advance(&mut self, status: StepStatus) -> std::result::Result<(), String> {
        let Some(i) = self.pos else { return Ok(()) };
        let st = &self.steps[i];
        self.path.push((i, status));
        let mut outcome = match status {
            StepStatus::Skipped => StepOutcome::Next,
            StepStatus::Ok => {
                self.prev_ok = true;
                self.failure_handled = false;
                st.on_success.clone().unwrap_or(StepOutcome::Next)
            }
            StepStatus::Failed => {
                self.prev_ok = false;
                self.failure_handled = st.on_failure.is_some();
                st.failure_outcome()
            }
        };
        if self.simulate && !(status == StepStatus::Failed && outcome == StepOutcome::Stop) {
            outcome = StepOutcome::Next;
        }
        if status == StepStatus::Failed {
            match outcome {
                StepOutcome::Stop => {
                    self.failed = true;
                    self.stopped_on_failure = true;
                }
                StepOutcome::Next => self.failed = true,
                StepOutcome::Goto(_) => {}
            }
        }
        self.pos = None;
        let next = match &outcome {
            StepOutcome::Next => (i + 1 < self.steps.len()).then_some(i + 1),
            StepOutcome::Stop => None,
            StepOutcome::Goto(r) => match resolve_step(self.steps, r) {
                Some(j) => Some(j),
                None => {
                    self.failed = true;
                    return Err(format!("étape {} « {} » : étape cible du saut introuvable", i + 1, st.name));
                }
            },
        };
        if next.is_some() && self.path.len() >= PLAYBOOK_MAX_STEPS.max(self.steps.len()) {
            self.failed = true;
            return Err(format!(
                "boucle probable : {} étapes parcourues sur cet hôte (maximum {}), playbook interrompu",
                self.path.len(),
                PLAYBOOK_MAX_STEPS.max(self.steps.len())
            ));
        }
        self.pos = next;
        Ok(())
    }
    /// Parcours lisible : « 1 ✓ → 3 ✗ → 4 ✓ » (– : étape ignorée).
    pub fn path_text(&self) -> String {
        self.path
            .iter()
            .map(|(i, s)| format!("{} {}", i + 1, match s { StepStatus::Ok => "✓", StepStatus::Failed => "✗", StepStatus::Skipped => "–" }))
            .collect::<Vec<_>>()
            .join(" → ")
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KeyOp {
    Deploy,
    Audit,
    Revoke,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MassAction {
    #[serde(rename_all = "camelCase")]
    Command {
        interpreter: Interpreter,
        script: String,
        timeout_secs: u64,
        /// Simulation PowerShell (`$WhatIfPreference = $true`).
        #[serde(default)]
        what_if: bool,
    },
    /// Suite d'étapes avec conditions (F13).
    #[serde(rename_all = "camelCase")]
    Playbook { steps: Vec<PlaybookStep>, #[serde(default)] what_if: bool },
    #[serde(rename_all = "camelCase")]
    Upload { local_path: String, remote_dir: String },
    #[serde(rename_all = "camelCase")]
    WindowsUpdate { install: bool, reboot: bool },
    /// Wake-on-LAN : réveille l'hôte, attend qu'il réponde, puis exécute éventuellement une action.
    #[serde(rename_all = "camelCase")]
    Wake { wait_secs: u64, then: Option<Box<MassAction>> },
    /// Script CLI d'équipement réseau (attente de l'invite entre chaque ligne).
    #[serde(rename_all = "camelCase")]
    Cli { lines: Vec<String>, stop_on_error: bool, timeout_secs: u64 },
    /// Sauvegarde de la configuration (commande du profil, ex. « show running-config »).
    ConfigBackup,
    /// Collecte des informations système (F9).
    Collect,
    /// Clés SSH : déploiement, audit ou révocation (F7). `public_key` est rempli à partir du coffre.
    #[serde(rename_all = "camelCase")]
    Keys {
        op: KeyOp,
        #[serde(default)]
        key_id: Option<Uuid>,
        #[serde(default)]
        public_key: String,
        scope: crate::keydeploy::KeyScope,
        #[serde(default)]
        verify: bool,
    },
}

impl MassAction {
    pub fn kind(&self) -> &'static str {
        match self {
            MassAction::Command { .. } => "command",
            MassAction::Playbook { .. } => "playbook",
            MassAction::Upload { .. } => "upload",
            MassAction::WindowsUpdate { .. } => "windowsUpdate",
            MassAction::Wake { .. } => "wake",
            MassAction::Cli { .. } => "cli",
            MassAction::ConfigBackup => "configBackup",
            MassAction::Collect => "collect",
            MassAction::Keys { .. } => "keys",
        }
    }
    fn describe(&self) -> String {
        match self {
            MassAction::Command { interpreter, script, what_if, .. } => format!("[{interpreter:?}]{} {script}", if *what_if { " [simulation]" } else { "" }),
            MassAction::Playbook { steps, .. } => format!("Playbook : {}", steps.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(" → ")),
            MassAction::Upload { local_path, remote_dir } => format!("envoi {local_path} → {remote_dir}"),
            MassAction::WindowsUpdate { install, reboot } => format!(
                "Windows Update : {}{}",
                if *install { "installation" } else { "recherche" },
                if *reboot { " + redémarrage auto" } else { "" }
            ),
            MassAction::Cli { lines, .. } => format!("[CLI] {}", lines.join(" ; ")),
            MassAction::ConfigBackup => "Sauvegarde de configuration".into(),
            MassAction::Collect => "Collecte d'inventaire".into(),
            MassAction::Keys { op, .. } => format!("Clés SSH : {}", match op { KeyOp::Deploy => "déploiement", KeyOp::Audit => "audit", KeyOp::Revoke => "révocation" }),
            MassAction::Wake { then, .. } => match then {
                Some(a) => format!("Réveil (Wake-on-LAN) puis {}", a.describe()),
                None => "Réveil (Wake-on-LAN)".into(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MassEvent {
    #[serde(rename_all = "camelCase")]
    Started { host_id: Uuid },
    #[serde(rename_all = "camelCase")]
    Output { host_id: Uuid, text: String, stderr: bool },
    #[serde(rename_all = "camelCase")]
    Progress { host_id: Uuid, file: String, bytes_done: u64, bytes_total: u64 },
    #[serde(rename_all = "camelCase")]
    Status { host_id: Uuid, status: serde_json::Value },
    /// Avertissement non bloquant (algorithmes anciens utilisés…).
    #[serde(rename_all = "camelCase")]
    Warning { host_id: Uuid, text: String },
    #[serde(rename_all = "camelCase")]
    Finished {
        host_id: Uuid,
        ok: bool,
        exit_code: Option<u32>,
        error: Option<String>,
        duration_ms: u64,
    },
    #[serde(rename_all = "camelCase")]
    Done { ok: usize, failed: usize },
    /// Vagues (F8).
    #[serde(rename_all = "camelCase")]
    WaveStarted { wave: usize, total: usize, hosts: usize },
    #[serde(rename_all = "camelCase")]
    WaveDone { wave: usize, total: usize, ok: usize, failed: usize },
    #[serde(rename_all = "camelCase")]
    WaveWaiting { wave: usize, total: usize, reason: String },
}

pub type MassSink = Arc<dyn Fn(MassEvent) + Send + Sync>;

pub struct PreparedTarget {
    pub host_id: Uuid,
    pub host_name: String,
    /// Informations de réveil (adresse MAC, adresse, port) si l'hôte en a.
    pub wake: Option<WakeTarget>,
    /// Réglages CLI (type d'équipement, connexion console, enable).
    pub cli: Option<CliTarget>,
    /// Hôte WinRM (la chaîne SSH est alors vide).
    pub winrm: Option<Arc<WinrmTarget>>,
    /// Chaîne de connexion, ou erreur de préparation (coffre, utilisateur manquant…).
    pub chain: Result<Vec<Target>>,
}

/// Réglages CLI d'un hôte pour les scripts et sauvegardes de configuration.
pub struct CliTarget {
    pub machine_type: crate::model::MachineType,
    pub login: Option<crate::cli::CliLogin>,
    pub enable: Option<zeroize::Zeroizing<String>>,
}

/// Cible de réveil Wake-on-LAN.
#[derive(Debug, Clone)]
pub struct WakeTarget {
    pub mac: String,
    pub address: String,
    pub port: u16,
}

pub struct MassContext {
    pub known: Arc<Mutex<KnownHosts>>,
    pub history: Arc<History>,
    pub limit: usize,
    /// Arrêt du job après ce nombre d'échecs d'authentification consécutifs (0 = jamais),
    /// pour ne pas verrouiller des comptes sur tout le parc.
    pub max_auth_failures: usize,
    /// Dossier des sauvegardes de configuration (F5).
    pub configs_dir: Option<PathBuf>,
    /// Clé privée à tester après un déploiement (F7), et empreintes connues du coffre (audit).
    pub verify_key: Option<Arc<russh::keys::PrivateKey>>,
    pub vault_fingerprints: Vec<(String, String)>,
    /// Dossier de données (collecte d'inventaire, F9).
    pub facts_dir: Option<PathBuf>,
    /// Déploiement par vagues (F8).
    pub waves: Option<WavePlan>,
    /// Reprise manuelle entre deux vagues.
    pub wave_gate: Option<Arc<tokio::sync::Notify>>,
}

/// Plan de déploiement par vagues.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WavePlan {
    /// Pourcentages cumulés (ex. [5, 25, 100]).
    pub percents: Vec<u8>,
    /// Pause entre deux vagues (secondes).
    pub pause_secs: u32,
    /// Enchaîner sans attendre « Vague suivante ».
    pub auto_continue: bool,
    /// Arrêt si une vague dépasse ce taux d'échec (%, 100 = jamais).
    pub max_failure_percent: u8,
    /// Plage horaire « HH:MM-HH:MM » (vide = immédiat).
    pub window: String,
}

impl Default for WavePlan {
    fn default() -> Self {
        WavePlan { percents: vec![], pause_secs: 0, auto_continue: true, max_failure_percent: 100, window: String::new() }
    }
}

/// Plafond de sortie transmise à l'interface par hôte (au-delà : « sortie tronquée »).
const EVENT_OUTPUT_CAP: usize = 1024 * 1024;

/// Compteur partagé des échecs d'authentification consécutifs du job.
struct AuthGuard {
    consecutive: AtomicUsize,
    stopped: AtomicBool,
    max: usize,
    /// Tant qu'aucun hôte ne s'est authentifié, les connexions passent une par une : un mauvais
    /// mot de passe est détecté avant que le parallélisme n'envoie N tentatives d'un coup
    /// (verrouillage des comptes Active Directory).
    opened: AtomicBool,
    gate: Semaphore,
}

/// Le job a été stoppé par la protection contre le verrouillage des comptes.
fn auth_stopped(max: usize) -> CoreError {
    CoreError::Invalid(format!(
        "non exécuté : job arrêté après {max} échec(s) d'authentification (protection contre le verrouillage des comptes)"
    ))
}

/// Découpe en vagues (pourcentages cumulés, ex. [5, 25, 100]) ; au moins un hôte par vague.
pub fn split_waves(n: usize, percents: &[u8]) -> Vec<usize> {
    if percents.is_empty() || n == 0 {
        return vec![n];
    }
    let mut sizes = Vec::new();
    let mut done = 0usize;
    for (i, p) in percents.iter().enumerate() {
        let last = i + 1 == percents.len();
        let upto = if last && *p >= 100 { n } else { ((n * (*p).min(100) as usize).div_ceil(100)).max(done + 1).min(n) };
        if upto > done {
            sizes.push(upto - done);
            done = upto;
        }
        if done >= n {
            break;
        }
    }
    if done < n {
        sizes.push(n - done);
    }
    sizes
}

/// Vrai si l'heure locale courante est dans la plage « HH:MM-HH:MM » (vide = toujours).
fn in_window(w: &str) -> bool {
    let Some((a, b)) = w.trim().split_once('-') else { return true };
    let hm = |s: &str| -> Option<u32> {
        let (h, m) = s.trim().split_once(':')?;
        Some(h.parse::<u32>().ok()? * 60 + m.parse::<u32>().ok()?)
    };
    let (Some(a), Some(b)) = (hm(a), hm(b)) else { return true };
    use chrono::Timelike;
    let now = chrono::Local::now();
    let m = now.hour() * 60 + now.minute();
    if a <= b {
        m >= a && m < b
    } else {
        m >= a || m < b
    }
}

pub async fn run(job_id: Uuid, targets: Vec<PreparedTarget>, action: MassAction, ctx: MassContext, sink: MassSink) {
    let sem = Arc::new(Semaphore::new(ctx.limit.clamp(1, 64)));
    let extra = Arc::new(RunExtra {
        configs_dir: ctx.configs_dir.clone(),
        verify_key: ctx.verify_key.clone(),
        vault_fingerprints: ctx.vault_fingerprints.clone(),
        facts_dir: ctx.facts_dir.clone(),
        facts_lock: Mutex::new(()),
    });
    let guard = Arc::new(AuthGuard {
        consecutive: AtomicUsize::new(0),
        stopped: AtomicBool::new(false),
        max: ctx.max_auth_failures,
        opened: AtomicBool::new(false),
        gate: Semaphore::new(1),
    });
    let plan = ctx.waves.clone().unwrap_or_default();
    let sizes = split_waves(targets.len(), &plan.percents);
    let total_waves = sizes.len();
    let mut queue = targets.into_iter();
    let (mut ok, mut failed) = (0usize, 0usize);
    let mut halted: Option<String> = None;

    for (wi, size) in sizes.into_iter().enumerate() {
        let wave: Vec<PreparedTarget> = queue.by_ref().take(size).collect();
        if let Some(reason) = &halted {
            // Vagues suivantes non exécutées : chaque hôte est signalé, sans connexion.
            for t in wave {
                sink(MassEvent::Finished { host_id: t.host_id, ok: false, exit_code: None, error: Some(format!("non exécuté : {reason}")), duration_ms: 0 });
                failed += 1;
            }
            continue;
        }
        // Fenêtre de maintenance : attente du début de la plage horaire.
        if !plan.window.trim().is_empty() && !in_window(&plan.window) {
            sink(MassEvent::WaveWaiting { wave: wi + 1, total: total_waves, reason: format!("attente de la plage horaire {}", plan.window) });
            while !in_window(&plan.window) {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
        if total_waves > 1 {
            sink(MassEvent::WaveStarted { wave: wi + 1, total: total_waves, hosts: wave.len() });
        }
        let mut set = JoinSet::new();
        for t in wave {
            let (sem, sink, action, known, history, guard) =
                (sem.clone(), sink.clone(), action.clone(), ctx.known.clone(), ctx.history.clone(), guard.clone());
            let extra = extra.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                sink(MassEvent::Started { host_id: t.host_id });
                let start = Instant::now();
                let mut output = String::new();
                let res = if guard.stopped.load(Ordering::SeqCst) {
                    Err(auth_stopped(guard.max))
                } else {
                    run_one(t.host_id, t.chain, t.wake, t.cli, t.winrm, &action, known, &sink, &mut output, &guard, &extra).await
                };
                let (ok, exit_code, error) = match res {
                    Ok(Some(0)) => (true, Some(0), None),
                    Ok(Some(c)) => (false, Some(c), None),
                    // Canal fermé sans statut de sortie (coupure réseau, processus tué…) : rien ne
                    // prouve que la commande a abouti.
                    Ok(None) => (false, None, Some("aucun code de retour reçu (connexion interrompue ?)".into())),
                    Err(e) => (false, None, Some(e.to_string())),
                };
                let duration_ms = start.elapsed().as_millis() as u64;
                let _ = history.append(HistoryEntry {
                    id: Uuid::new_v4(),
                    job_id,
                    time: chrono::Utc::now(),
                    host_id: t.host_id,
                    host_name: t.host_name,
                    kind: action.kind().into(),
                    command: action.describe(),
                    ok,
                    exit_code,
                    duration_ms,
                    output,
                    error: error.clone(),
                });
                sink(MassEvent::Finished { host_id: t.host_id, ok, exit_code, error, duration_ms });
                ok
            });
        }
        let (mut wok, mut wfail) = (0usize, 0usize);
        while let Some(r) = set.join_next().await {
            if matches!(r, Ok(true)) {
                wok += 1
            } else {
                wfail += 1
            }
        }
        ok += wok;
        failed += wfail;
        if total_waves > 1 {
            sink(MassEvent::WaveDone { wave: wi + 1, total: total_waves, ok: wok, failed: wfail });
        }
        let last = wi + 1 == total_waves;
        let rate = if wok + wfail > 0 { wfail as f64 * 100.0 / (wok + wfail) as f64 } else { 0.0 };
        if !last && plan.max_failure_percent < 100 && rate > plan.max_failure_percent as f64 {
            halted = Some(format!("arrêt automatique après la vague {} ({rate:.0} % d'échecs > {} %)", wi + 1, plan.max_failure_percent));
            sink(MassEvent::WaveWaiting { wave: wi + 2, total: total_waves, reason: halted.clone().unwrap_or_default() });
            continue;
        }
        if guard.stopped.load(Ordering::SeqCst) && !last {
            halted = Some(format!("{} échecs d'authentification consécutifs", guard.max));
            continue;
        }
        if !last {
            if let Some(gate) = &ctx.wave_gate {
                if !plan.auto_continue {
                    sink(MassEvent::WaveWaiting { wave: wi + 2, total: total_waves, reason: "en pause : cliquez sur « Vague suivante »".into() });
                    gate.notified().await;
                }
            }
            if plan.pause_secs > 0 {
                sink(MassEvent::WaveWaiting { wave: wi + 2, total: total_waves, reason: format!("pause de {} s avant la vague suivante", plan.pause_secs) });
                tokio::time::sleep(Duration::from_secs(plan.pause_secs as u64)).await;
            }
        }
    }
    sink(MassEvent::Done { ok, failed });
}

/// Contexte commun aux hôtes d'un job.
struct RunExtra {
    configs_dir: Option<PathBuf>,
    verify_key: Option<Arc<russh::keys::PrivateKey>>,
    vault_fingerprints: Vec<(String, String)>,
    facts_dir: Option<PathBuf>,
    facts_lock: Mutex<()>,
}

/// Simulation PowerShell : `$WhatIfPreference = $true` (les cmdlets qui le gèrent n'agissent pas).
fn with_what_if(interp: Interpreter, script: &str, what_if: bool) -> String {
    if what_if && interp != Interpreter::Raw {
        format!("$WhatIfPreference = $true\n{script}")
    } else {
        script.to_string()
    }
}

/// Session interactive (pty + shell) pour les scripts CLI.
async fn open_cli_stream(conn: &ssh::Connection) -> Result<russh::ChannelStream<russh::client::Msg>> {
    let ch = conn.handle.channel_open_session().await?;
    ch.request_pty(false, "vt100", 200, 50, 0, 0, &[]).await?;
    ch.request_shell(false).await?;
    Ok(ch.into_stream())
}

#[allow(clippy::too_many_arguments)]
async fn run_one(
    host_id: Uuid,
    chain: Result<Vec<Target>>,
    wake: Option<WakeTarget>,
    cli: Option<CliTarget>,
    winrm: Option<Arc<WinrmTarget>>,
    action: &MassAction,
    known: Arc<Mutex<KnownHosts>>,
    sink: &MassSink,
    output: &mut String,
    guard: &AuthGuard,
    extra: &RunExtra,
) -> Result<Option<u32>> {
    let configs_dir = extra.configs_dir.as_deref();
    // Réveil Wake-on-LAN d'abord, puis l'action éventuelle.
    let action = match action {
        MassAction::Wake { wait_secs, then } => {
            let w = wake.ok_or_else(|| CoreError::Invalid("adresse MAC inconnue pour cet hôte (fiche de l'hôte, ou scan réseau)".into()))?;
            let wait = Duration::from_secs((*wait_secs).clamp(30, 1800));
            let took = crate::wol::wake_and_wait(&w.mac, &w.address, w.port, wait).await?;
            let line = format!("Paquet magique envoyé à {} : hôte joignable après {} s
", w.mac, took.as_secs());
            output.push_str(&line);
            sink(MassEvent::Output { host_id, text: line, stderr: false });
            match then.as_deref() {
                None => return Ok(Some(0)),
                Some(MassAction::Wake { .. }) => return Err(CoreError::Invalid("réveil imbriqué".into())),
                Some(inner) => inner,
            }
        }
        a => a,
    };
    if let Some(w) = winrm {
        return run_one_winrm(host_id, &w, action, sink, output, guard, extra).await;
    }
    let routed;
    let action = match (action, cli.as_ref()) {
        (MassAction::Command { interpreter: Interpreter::Raw, script, timeout_secs, what_if: false }, Some(c)) if is_network(c.machine_type) => {
            routed = MassAction::Cli {
                lines: script.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).map(String::from).collect(),
                stop_on_error: false,
                timeout_secs: (*timeout_secs).clamp(5, 600),
            };
            &routed
        }
        (a, _) => a,
    };
    let chain = chain?;
    // Vérification après déploiement de clé (F7) : reconnexion par clé seule (hôtes directs).
    let verify_target = match (action, &extra.verify_key, chain.as_slice()) {
        (MassAction::Keys { op: KeyOp::Deploy, verify: true, .. }, Some(k), [t]) => Some(Target {
            host_id: t.host_id,
            known_hosts_key: t.known_hosts_key.clone(),
            address: t.address.clone(),
            port: t.port,
            keepalive_secs: None,
            auth: ssh::AuthMaterial { username: t.auth.username.clone(), key: Some(k.clone()), password: None },
            accept: None,
            trust_unknown: false,
            preferred: t.preferred.clone(),
            policy: t.policy,
        }),
        _ => None,
    };
    let known_for_verify = known.clone();
    // Authentifications en série tant qu'aucune n'a réussi (voir AuthGuard).
    let permit = if guard.opened.load(Ordering::SeqCst) { None } else { guard.gate.acquire().await.ok() };
    if guard.stopped.load(Ordering::SeqCst) {
        return Err(auth_stopped(guard.max));
    }
    let attempt = ssh::connect(chain, known).await;
    let conn = match attempt {
        Ok(c) => {
            guard.consecutive.store(0, Ordering::SeqCst);
            if !guard.opened.swap(true, Ordering::SeqCst) {
                guard.gate.add_permits(4096);
            }
            drop(permit);
            c
        }
        Err(e) => {
            drop(permit);
            if matches!(e, CoreError::AuthFailed { .. }) && guard.max > 0 {
                let n = guard.consecutive.fetch_add(1, Ordering::SeqCst) + 1;
                if n >= guard.max {
                    guard.stopped.store(true, Ordering::SeqCst);
                }
            }
            return Err(e);
        }
    };
    // Connexion console (méthode « none » + identification dans la CLI) : acceptée pour les
    // scripts CLI quand des identifiants console sont configurés pour l'hôte.
    let console_ok = matches!(action, MassAction::Cli { .. } | MassAction::ConfigBackup) && cli.as_ref().is_some_and(|c| c.login.is_some());
    if let Err(e) = conn.check_mass_allowed().or_else(|e| if console_ok { Ok(()) } else { Err(e) }) {
        conn.disconnect().await;
        return Err(e);
    }
    if let Some(l) = &conn.legacy_used {
        sink(MassEvent::Warning { host_id, text: format!("algorithmes SSH anciens utilisés : {l}") });
    }
    let result = match action {
        a if !matches!(a, MassAction::Upload { .. } | MassAction::Keys { .. } | MassAction::Cli { .. } | MassAction::ConfigBackup) => {
            run_common(Remote::Ssh(&conn), host_id, a, sink, output, extra).await.unwrap_or_else(|| Err(CoreError::Invalid("action inconnue".into())))
        }
        MassAction::Upload { local_path, remote_dir } => {
            let c = SftpConn::open(conn).await?;
            let cb = |p: sftp::Progress| {
                sink(MassEvent::Progress {
                    host_id,
                    file: p.file,
                    bytes_done: p.bytes_done,
                    bytes_total: p.bytes_total,
                })
            };
            let r = sftp::upload(&c.sftp, &PathBuf::from(local_path), remote_dir, &cb).await;
            c.close().await;
            output.push_str(&format!("{local_path} → {remote_dir}"));
            return r.map(|_| Some(0));
        }
        MassAction::Wake { .. } => Err(CoreError::Invalid("réveil imbriqué".into())),
        MassAction::Keys { op, public_key, scope, .. } => {
            let mut say = |t: String| {
                output.push_str(&t);
                output.push('\n');
                sink(MassEvent::Output { host_id, text: t + "\n", stderr: false });
            };
            match op {
                KeyOp::Deploy => {
                    say(crate::keydeploy::deploy(&conn, public_key, *scope).await?);
                    if let Some(t) = verify_target {
                        match ssh::connect(vec![t], known_for_verify).await {
                            Ok(c) => {
                                c.disconnect().await;
                                say("vérification : connexion par clé réussie".into());
                            }
                            Err(e) => {
                                conn.disconnect().await;
                                return Err(CoreError::Other(format!("clé déployée mais la connexion par clé échoue : {e}")));
                            }
                        }
                    }
                    Ok(Some(0))
                }
                KeyOp::Revoke => {
                    say(crate::keydeploy::revoke(&conn, public_key).await?);
                    Ok(Some(0))
                }
                KeyOp::Audit => {
                    let (keys, pw) = crate::keydeploy::audit(&conn).await?;
                    let mut unknown = 0;
                    for (fp, comment) in &keys {
                        let known = extra.vault_fingerprints.iter().find(|(f, _)| f == fp).map(|(_, n)| n.clone());
                        if known.is_none() {
                            unknown += 1;
                        }
                        say(format!("{fp}  {}  {}", known.map(|n| format!("[coffre : {n}]")).unwrap_or_else(|| "[INCONNUE du coffre]".into()), comment));
                    }
                    say(format!(
                        "{} clé(s) autorisée(s), dont {unknown} inconnue(s) du coffre ; authentification par mot de passe : {}",
                        keys.len(),
                        match pw { Some(true) => "ACTIVE", Some(false) => "désactivée", None => "?" }
                    ));
                    Ok(Some(if unknown > 0 { 1 } else { 0 }))
                }
            }
        }
        MassAction::Cli { lines, stop_on_error, timeout_secs } => {
            let c = cli.as_ref();
            let profile = crate::cli::profile_for(c.map(|c| c.machine_type).unwrap_or_default());
            let stream = open_cli_stream(&conn).await?;
            let r = crate::cli::run(
                stream,
                &profile,
                c.and_then(|c| c.login.as_ref()),
                c.and_then(|c| c.enable.as_deref().map(|s| s.as_str())),
                lines,
                Duration::from_secs((*timeout_secs).clamp(5, 600)),
                *stop_on_error,
                |t| {
                    output.push_str(t);
                    crate::history::truncate_output(output);
                    sink(MassEvent::Output { host_id, text: t.to_string(), stderr: false });
                },
            )
            .await;
            match r {
                Ok(o) if o.errors.is_empty() => Ok(Some(0)),
                Ok(o) => {
                    let msg = format!("\nCommandes en erreur : {}\n", o.errors.join(", "));
                    output.push_str(&msg);
                    sink(MassEvent::Output { host_id, text: msg, stderr: true });
                    Ok(Some(1))
                }
                Err(e) => Err(e),
            }
        }
        MassAction::ConfigBackup => {
            let c = cli.as_ref();
            let mt = c.map(|c| c.machine_type).unwrap_or_default();
            let profile = crate::cli::profile_for(mt);
            let cmd = profile.show_config.ok_or_else(|| CoreError::Invalid(format!("sauvegarde de configuration non gérée pour le type {mt:?} (définissez le type « Cisco »)")))?;
            let dir = configs_dir.ok_or_else(|| CoreError::Invalid("dossier des configurations indisponible".into()))?;
            let stream = open_cli_stream(&conn).await?;
            let o = crate::cli::run(stream, &profile, c.and_then(|c| c.login.as_ref()), c.and_then(|c| c.enable.as_deref().map(|s| s.as_str())), &[cmd.to_string()], Duration::from_secs(120), true, |_| {}).await?;
            // Retire l'en-tête « ### commande » ajouté par le moteur CLI.
            let text = o.output.split_once('\n').map(|(_, b)| b).unwrap_or("").to_string();
            let r = crate::configs::save(dir, host_id, &text)?;
            let msg = if r.changed {
                format!("Configuration sauvegardée (version {}) : +{} / -{} ligne(s)\n", r.version.id, r.added, r.removed)
            } else {
                "Configuration inchangée depuis la dernière sauvegarde\n".into()
            };
            output.push_str(&msg);
            sink(MassEvent::Output { host_id, text: msg, stderr: false });
            Ok(Some(0))
        }
        _ => Err(CoreError::Invalid("action inconnue".into())),
    };
    conn.disconnect().await;
    result
}

/// Actions communes à SSH et WinRM (scripts, playbook, collecte, Windows Update).
/// `None` : action propre à un transport.
async fn run_common(
    remote: Remote<'_>,
    host_id: Uuid,
    action: &MassAction,
    sink: &MassSink,
    output: &mut String,
    extra: &RunExtra,
) -> Option<Result<Option<u32>>> {
    if !matches!(action, MassAction::Command { .. } | MassAction::Playbook { .. } | MassAction::Collect | MassAction::WindowsUpdate { .. }) {
        return None;
    }
    Some(run_common_inner(remote, host_id, action, sink, output, extra).await)
}

/// Exécute une étape de playbook (sortie transmise au fil de l'eau).
async fn run_playbook_step(
    remote: Remote<'_>,
    host_id: Uuid,
    st: &PlaybookStep,
    what_if: bool,
    sink: &MassSink,
    output: &mut String,
) -> Result<Option<u32>> {
    let script = with_what_if(st.interpreter, &st.script, what_if);
    let mut dec = [crate::textdec::StreamDecoder::default(), crate::textdec::StreamDecoder::default()];
    let r = remote
        .run_script(st.interpreter, &script, Duration::from_secs(st.timeout_secs.clamp(5, 24 * 3600)), |b, stderr| {
            let text = dec[stderr as usize].push(b);
            if text.is_empty() {
                return;
            }
            output.push_str(&text);
            crate::history::truncate_output(output);
            sink(MassEvent::Output { host_id, text, stderr });
        })
        .await;
    for (i, d) in dec.iter_mut().enumerate() {
        let rest = d.finish();
        if !rest.is_empty() {
            output.push_str(&rest);
            sink(MassEvent::Output { host_id, text: rest, stderr: i == 1 });
        }
    }
    r
}

async fn run_common_inner(
    remote: Remote<'_>,
    host_id: Uuid,
    action: &MassAction,
    sink: &MassSink,
    output: &mut String,
    extra: &RunExtra,
) -> Result<Option<u32>> {
    let mut emitted = 0usize;
    match action {
        MassAction::Command { interpreter, script, timeout_secs, what_if } => {
            if *what_if && *interpreter == Interpreter::Raw {
                return Err(CoreError::Invalid("simulation impossible pour une commande brute : rien ne serait simulé".into()));
            }
            let timeout = Duration::from_secs((*timeout_secs).clamp(5, 24 * 3600));
            let script = with_what_if(*interpreter, script, *what_if);
            let mut dec = [crate::textdec::StreamDecoder::default(), crate::textdec::StreamDecoder::default()];
            let r = remote.run_script(*interpreter, &script, timeout, |b, stderr| {
                let text = dec[stderr as usize].push(b);
                if text.is_empty() {
                    return;
                }
                output.push_str(&text);
                crate::history::truncate_output(output);
                // Sortie transmise à l'interface plafonnée par hôte.
                if emitted < EVENT_OUTPUT_CAP {
                    emitted += text.len();
                    sink(MassEvent::Output { host_id, text, stderr });
                    if emitted >= EVENT_OUTPUT_CAP {
                        sink(MassEvent::Output { host_id, text: "\n[… sortie tronquée (1 Mo) …]\n".into(), stderr: true });
                    }
                }
            })
            .await;
            for (i, d) in dec.iter_mut().enumerate() {
                let rest = d.finish();
                if !rest.is_empty() {
                    output.push_str(&rest);
                    sink(MassEvent::Output { host_id, text: rest, stderr: i == 1 });
                }
            }
            r
        }
        MassAction::Playbook { steps, what_if } => {
            validate_playbook(steps).map_err(CoreError::Invalid)?;
            let say = |output: &mut String, t: String| {
                output.push_str(&t);
                sink(MassEvent::Output { host_id, text: t, stderr: false });
            };
            let mut walker = PlaybookWalker::new(steps, *what_if);
            let mut stop_error: Option<CoreError> = None;
            let mut walk_error: Option<String> = None;
            while let Some(i) = walker.current() {
                let st = &steps[i];
                say(output, format!("\n=== Étape {} : {} ===\n", i + 1, st.name));
                if *what_if && (st.on_success.is_some() || st.on_failure.is_some()) {
                    say(
                        output,
                        format!(
                            "(simulation : si succès → {} ; si échec → {} — sauts décrits, non suivis)\n",
                            describe_outcome(steps, st.on_success.as_ref().unwrap_or(&StepOutcome::Next)),
                            describe_outcome(steps, &st.failure_outcome())
                        ),
                    );
                }
                let status = if *what_if && st.interpreter == Interpreter::Raw {
                    say(output, "(non exécutée : une commande brute ne gère pas la simulation)\n".into());
                    StepStatus::Skipped
                } else if walker.blocked_by_previous() {
                    say(output, "(ignorée : l'étape précédente a échoué)\n".into());
                    StepStatus::Skipped
                } else {
                    let r = run_playbook_step(remote, host_id, st, *what_if, sink, output).await;
                    if matches!(r, Ok(Some(0))) {
                        StepStatus::Ok
                    } else {
                        if let Err(e) = &r {
                            let t = format!("(échec : {e})\n");
                            output.push_str(&t);
                            sink(MassEvent::Output { host_id, text: t, stderr: true });
                        }
                        stop_error = r.err().map(|e| CoreError::Other(format!("étape « {} » : {e}", st.name)));
                        StepStatus::Failed
                    }
                };
                if let Err(e) = walker.advance(status) {
                    walk_error = Some(e);
                    break;
                }
                // Saut ou arrêt explicite : signalé dans la sortie.
                match walker.current() {
                    Some(j) if j != i + 1 => say(output, format!("↪ saut vers l'étape {} « {} »\n", j + 1, steps[j].name)),
                    None if i + 1 < steps.len() && !walker.stopped_on_failure && status != StepStatus::Skipped => {
                        say(output, "■ fin du playbook pour cet hôte (arrêt demandé)\n".into())
                    }
                    _ => {}
                }
            }
            let path = walker.path_text();
            say(output, format!("\n=== Parcours : {path} ===\n"));
            if let Some(e) = walk_error {
                return Err(CoreError::Other(format!("{e} (parcours : {path})")));
            }
            match (walker.failed, walker.stopped_on_failure, stop_error) {
                (false, ..) => Ok(Some(0)),
                (true, true, Some(e)) => Err(e),
                _ => Ok(Some(1)),
            }
        }
        MassAction::Collect => {
            let f = crate::facts::collect(remote).await?;
            let line = format!(
                "{} — {} · {} cœur(s) · {} Go · disponible depuis {} h\n",
                f.hostname,
                f.os,
                f.cores.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                f.memory_gb.map(|m| m.to_string()).unwrap_or_else(|| "?".into()),
                f.uptime_hours.map(|u| u.to_string()).unwrap_or_else(|| "?".into())
            );
            output.push_str(&line);
            sink(MassEvent::Output { host_id, text: line, stderr: false });
            if let Some(dir) = &extra.facts_dir {
                crate::facts::save_one(dir, host_id, f, &extra.facts_lock)?;
            }
            Ok(Some(0))
        }
        MassAction::WindowsUpdate { install, reboot } => {
            let mut log = |line: String| {
                output.push_str(&line);
                output.push('\n');
                sink(MassEvent::Output { host_id, text: line + "\n", stderr: false });
            };
            let mut statuses = Vec::new();
            let r = crate::wu::run(
                remote,
                *install,
                *reboot,
                |s| {
                    statuses.push(s.clone());
                    sink(MassEvent::Status { host_id, status: s })
                },
                &mut log,
            )
            .await;
            if let Ok(fin) = &r {
                log(summarize_wu(fin));
            }
            r.map(|fin| Some(if crate::wu::install_failed(&fin) { 1 } else { 0 }))
        }
        _ => Err(CoreError::Invalid("action inconnue".into())),
    }
}

/// Hôte WinRM : vérification des identifiants (protection contre le verrouillage), puis action.
async fn run_one_winrm(
    host_id: Uuid,
    w: &WinrmTarget,
    action: &MassAction,
    sink: &MassSink,
    output: &mut String,
    guard: &AuthGuard,
    extra: &RunExtra,
) -> Result<Option<u32>> {
    let count_auth = |e: &CoreError| {
        if matches!(e, CoreError::AuthFailed { .. }) && guard.max > 0 {
            let n = guard.consecutive.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= guard.max {
                guard.stopped.store(true, Ordering::SeqCst);
            }
        }
    };
    if !guard.opened.load(Ordering::SeqCst) {
        let permit = guard.gate.acquire().await.ok();
        if guard.stopped.load(Ordering::SeqCst) {
            return Err(auth_stopped(guard.max));
        }
        if !guard.opened.load(Ordering::SeqCst) {
            if let Err(e) = crate::winrm::probe(w).await {
                count_auth(&e);
                return Err(e);
            }
            guard.consecutive.store(0, Ordering::SeqCst);
            if !guard.opened.swap(true, Ordering::SeqCst) {
                guard.gate.add_permits(4096);
            }
        }
        drop(permit);
    }
    let r = match action {
        MassAction::Upload { local_path, remote_dir } => {
            output.push_str(&format!("{local_path} → {remote_dir}"));
            crate::winrm::upload(w, local_path, remote_dir).await.map(|_| Some(0))
        }
        a => match run_common(Remote::Winrm(w), host_id, a, sink, output, extra).await {
            Some(r) => r,
            None => Err(CoreError::Invalid(format!("« {} » n'est pas disponible en WinRM (SSH uniquement)", a.describe()))),
        },
    };
    match &r {
        Err(e) => count_auth(e),
        Ok(_) => guard.consecutive.store(0, Ordering::SeqCst),
    }
    r
}

fn summarize_wu(v: &serde_json::Value) -> String {
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let mut s = format!("{} mise(s) à jour trouvée(s), {} installée(s)", n("found"), n("installed"));
    if v.get("rebootRequired").and_then(|x| x.as_bool()).unwrap_or(false) {
        s.push_str(" — REDÉMARRAGE NÉCESSAIRE");
    }
    if let Some(list) = v.get("updates").and_then(|x| x.as_array()) {
        for u in list {
            s.push_str(&format!("\n  • {}", u.get("title").and_then(|t| t.as_str()).unwrap_or("?")));
        }
    }
    if let Some(list) = v.get("failed").and_then(|x| x.as_array()).filter(|l| !l.is_empty()) {
        s.push_str(&format!("\nÉCHEC de {} mise(s) à jour :", list.len()));
        for u in list {
            s.push_str(&format!(
                "\n  ✖ {} ({})",
                u.get("title").and_then(|t| t.as_str()).unwrap_or("?"),
                u.get("hresult").and_then(|t| t.as_str()).unwrap_or("?")
            ));
        }
    }
    s
}

/// Équipement réseau (switch, routeur, pare-feu) : console CLI plutôt que shell.
pub fn is_network(mt: crate::model::MachineType) -> bool {
    use crate::model::MachineType as M;
    matches!(mt, M::Cisco | M::Stormshield | M::Network)
}

pub fn not_ssh(name: &str) -> CoreError {
    CoreError::Invalid(format!("{name} n'est pas un hôte SSH ni WinRM"))
}

/// Mot de passe d'une entrée du coffre (si c'en est un et que le coffre est ouvert).
pub fn vault_password(vault: &crate::vault::Vault, id: Option<Uuid>) -> Option<zeroize::Zeroizing<String>> {
    match &vault.get(id?).ok()?.secret {
        crate::vault::CredentialSecret::Password { password, .. } => Some(zeroize::Zeroizing::new(password.expose().to_string())),
        _ => None,
    }
}

/// Réglages CLI d'un hôte (connexion console, enable) pour les scripts et sauvegardes.
pub fn cli_target(h: &crate::model::Host, vault: &crate::vault::Vault) -> CliTarget {
    let login = if h.ssh.cli_login {
        match (h.username.clone().filter(|u| !u.is_empty()), vault_password(vault, h.password_id)) {
            (Some(user), Some(password)) => Some(crate::cli::CliLogin { user, password }),
            _ => None,
        }
    } else {
        None
    };
    CliTarget { machine_type: h.machine_type, login, enable: vault_password(vault, h.ssh.enable_password_id) }
}

/// Prépare les cibles d'une action de masse (chaîne SSH, réveil, réglages CLI).
pub fn prepare_targets(
    inv: &crate::inventory::Inventory,
    vault: &crate::vault::Vault,
    host_ids: &[Uuid],
    action: &MassAction,
    trust_unknown: bool,
) -> Vec<PreparedTarget> {
    host_ids
        .iter()
        .map(|id| {
            let host = inv.host(*id);
            let host_name = host.as_ref().map(|h| h.name.clone()).unwrap_or_else(|_| id.to_string());
            let mut winrm = None;
            // Équipements réseau et scripts CLI : keyboard-interactive accepté en masse (méthode
            // habituelle des switchs, ex. Cisco SG). Les authentifications partent en série tant
            // qu'aucune n'a réussi : un mauvais mot de passe n'est tenté que N fois au total.
            let kbd = matches!(action, MassAction::Cli { .. } | MassAction::ConfigBackup)
                || host.as_ref().is_ok_and(|h| is_network(h.machine_type))
                || matches!(action, MassAction::Command { interpreter: Interpreter::Raw, .. } if host.as_ref().is_ok_and(|h| is_network(h.machine_type)));
            let chain = match host {
                Ok(h) if h.protocol == crate::model::Protocol::Winrm => WinrmTarget::from_host(h, vault).map(|w| {
                    winrm = Some(Arc::new(w));
                    vec![]
                }),
                Ok(h) if h.protocol != crate::model::Protocol::Ssh => Err(not_ssh(&h.name)),
                _ => ssh::build_chain(inv, vault, *id, None, None).map(|mut c| {
                    for t in c.iter_mut() {
                        t.trust_unknown = trust_unknown;
                        t.policy.for_mass = true;
                    }
                    if kbd {
                        if let Some(last) = c.last_mut() {
                            last.policy.mass_keyboard_interactive = true;
                        }
                    }
                    c
                }),
            };
            let wake = inv.host(*id).ok().and_then(|h| {
                h.mac.clone().filter(|m| !m.trim().is_empty()).map(|mac| WakeTarget { mac, address: h.address.clone(), port: h.effective_port() })
            });
            // Réveil seul : pas besoin de SSH (ni de coffre) pour cet hôte.
            let chain = match (action, chain) {
                (MassAction::Wake { then: None, .. }, Err(_)) => Ok(vec![]),
                (_, c) => c,
            };
            let cli = inv.host(*id).ok().map(|h| cli_target(h, vault));
            PreparedTarget { host_id: *id, host_name, wake, cli, winrm, chain }
        })
        .collect()
}

/// Sélection d'hôtes par expression (CLI) : éléments séparés par des virgules —
/// `all`, `folder:Nom` (sous-dossiers inclus), `tag:x`, ou nom / adresse exacts.
pub fn select_hosts(inv: &crate::inventory::Inventory, spec: &str) -> Result<Vec<Uuid>> {
    let data = &inv.data;
    let mut out: Vec<Uuid> = Vec::new();
    let push = |id: Uuid, hits: &mut Vec<Uuid>| hits.push(id);
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let mut hits: Vec<Uuid> = Vec::new();
        if item.eq_ignore_ascii_case("all") {
            for h in &data.hosts {
                push(h.id, &mut hits);
            }
        } else if let Some(name) = item.strip_prefix("folder:") {
            let roots: Vec<Uuid> = data.folders.iter().filter(|f| f.name.eq_ignore_ascii_case(name.trim())).map(|f| f.id).collect();
            if roots.is_empty() {
                return Err(CoreError::NotFound(format!("dossier « {name} »")));
            }
            let mut all = roots.clone();
            loop {
                let more: Vec<Uuid> = data
                    .folders
                    .iter()
                    .filter(|f| f.parent_id.is_some_and(|p| all.contains(&p)) && !all.contains(&f.id))
                    .map(|f| f.id)
                    .collect();
                if more.is_empty() {
                    break;
                }
                all.extend(more);
            }
            for h in data.hosts.iter().filter(|h| h.folder_id.is_some_and(|f| all.contains(&f))) {
                push(h.id, &mut hits);
            }
        } else if let Some(tag) = item.strip_prefix("tag:") {
            for h in data.hosts.iter().filter(|h| h.tags.iter().any(|t| t.eq_ignore_ascii_case(tag.trim()))) {
                push(h.id, &mut hits);
            }
        } else {
            for h in data.hosts.iter().filter(|h| h.name.eq_ignore_ascii_case(item) || h.address.eq_ignore_ascii_case(item)) {
                push(h.id, &mut hits);
            }
        }
        if hits.is_empty() && !item.eq_ignore_ascii_case("all") && !item.starts_with("folder:") {
            return Err(CoreError::NotFound(format!("aucun hôte ne correspond à « {item} »")));
        }
        for id in hits {
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod select_tests {
    use super::*;
    use crate::model::{Folder, Host};

    #[test]
    fn selection_expressions() {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = crate::inventory::Inventory::load(dir.path().join("inv.json")).unwrap();
        let bat = Folder { id: Uuid::new_v4(), name: "Bat A".into(), parent_id: None };
        let sub = Folder { id: Uuid::new_v4(), name: "Etage 1".into(), parent_id: Some(bat.id) };
        inv.data.folders = vec![bat.clone(), sub.clone()];
        let mk = |name: &str, folder: Option<Uuid>, tag: &str| {
            let mut h: Host = serde_json::from_value(serde_json::json!({"id": Uuid::new_v4(), "name": name, "address": format!("{name}.lan"), "protocol": "ssh"})).unwrap();
            h.folder_id = folder;
            if !tag.is_empty() {
                h.tags = vec![tag.into()];
            }
            h
        };
        inv.data.hosts = vec![mk("pc1", Some(bat.id), ""), mk("pc2", Some(sub.id), "compta"), mk("srv", None, "compta")];
        assert_eq!(select_hosts(&inv, "all").unwrap().len(), 3);
        assert_eq!(select_hosts(&inv, "folder:bat a").unwrap().len(), 2, "sous-dossiers inclus");
        assert_eq!(select_hosts(&inv, "tag:compta, pc1").unwrap().len(), 3);
        assert_eq!(select_hosts(&inv, "srv.lan,srv").unwrap().len(), 1, "sans doublon");
        assert!(select_hosts(&inv, "inconnu").is_err());
        assert!(select_hosts(&inv, "folder:nope").is_err());
    }
}

#[cfg(test)]
mod wave_tests {
    use super::*;

    #[test]
    fn waves_are_split_with_at_least_one_host() {
        assert_eq!(split_waves(100, &[5, 25, 100]), vec![5, 20, 75]);
        assert_eq!(split_waves(3, &[5, 25, 100]), vec![1, 1, 1]);
        assert_eq!(split_waves(1, &[5, 25, 100]), vec![1]);
        assert_eq!(split_waves(10, &[]), vec![10]);
        assert_eq!(split_waves(10, &[50]), vec![5, 5]);
    }
}

#[cfg(test)]
mod playbook_tests {
    use super::*;

    fn steps(v: serde_json::Value) -> Vec<PlaybookStep> {
        serde_json::from_value(v).unwrap()
    }
    fn step(id: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut s = serde_json::json!({"name": id.to_uppercase(), "id": id, "interpreter": "pwsh", "script": "x", "timeoutSecs": 10});
        s.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        s
    }
    /// Parcours complet ; `ok(i)` donne le résultat de l'exécution de l'étape i.
    fn walk(steps: &[PlaybookStep], simulate: bool, mut ok: impl FnMut(usize) -> bool) -> (String, bool, bool, Option<String>) {
        let mut w = PlaybookWalker::new(steps, simulate);
        let mut err = None;
        while let Some(i) = w.current() {
            let status = if w.blocked_by_previous() { StepStatus::Skipped } else if ok(i) { StepStatus::Ok } else { StepStatus::Failed };
            if let Err(e) = w.advance(status) {
                err = Some(e);
                break;
            }
        }
        (w.path_text(), w.failed, w.stopped_on_failure, err)
    }

    #[test]
    fn legacy_json_loads_and_behaves_as_before() {
        let s = steps(serde_json::json!([
            {"name": "a", "interpreter": "pwsh", "script": "x", "timeoutSecs": 10},
            {"name": "b", "interpreter": "pwsh", "script": "x", "timeoutSecs": 10, "onlyIfPreviousOk": true, "stopOnError": false},
            {"name": "c", "interpreter": "pwsh", "script": "x", "timeoutSecs": 10, "onlyIfPreviousOk": true},
            {"name": "d", "interpreter": "pwsh", "script": "x", "timeoutSecs": 10}
        ]));
        assert!(s.iter().all(|x| x.id.is_none() && x.on_success.is_none() && x.on_failure.is_none()));
        assert!(s[0].stop_on_error, "arrêt sur échec par défaut");
        assert_eq!(walk(&s, false, |_| true), ("1 ✓ → 2 ✓ → 3 ✓ → 4 ✓".into(), false, false, None));
        // b échoue sans arrêt : c est ignorée (précédente en échec), d s'exécute ; hôte en échec.
        assert_eq!(walk(&s, false, |i| i != 1), ("1 ✓ → 2 ✗ → 3 – → 4 ✓".into(), true, false, None));
        // a échoue : arrêt (comportement historique).
        assert_eq!(walk(&s, false, |i| i != 0), ("1 ✗".into(), true, true, None));
    }

    #[test]
    fn outcome_json_shapes() {
        let s = steps(serde_json::json!([
            step("a", serde_json::json!({"onSuccess": "stop", "onFailure": {"goto": "c"}})),
            step("b", serde_json::json!({"onSuccess": "next", "onFailure": "next"})),
            step("c", serde_json::json!({"onSuccess": {"goto": 0}, "onFailure": null}))
        ]));
        assert_eq!(s[0].on_success, Some(StepOutcome::Stop));
        assert_eq!(s[0].on_failure, Some(StepOutcome::Goto(StepRef::Id("c".into()))));
        assert_eq!(s[1].on_failure, Some(StepOutcome::Next));
        assert_eq!(s[2].on_success, Some(StepOutcome::Goto(StepRef::Index(0))));
        assert_eq!(s[2].on_failure, None);
        assert!(validate_playbook(&s).is_ok());
        let bad = steps(serde_json::json!([step("a", serde_json::json!({"onFailure": {"goto": "zz"}}))]));
        assert!(validate_playbook(&bad).is_err());
    }

    #[test]
    fn success_goto_skips_steps() {
        let s = steps(serde_json::json!([
            step("a", serde_json::json!({"onSuccess": {"goto": "c"}})),
            step("b", serde_json::json!({})),
            step("c", serde_json::json!({}))
        ]));
        assert_eq!(walk(&s, false, |_| true), ("1 ✓ → 3 ✓".into(), false, false, None));
    }

    #[test]
    fn failure_goto_fallback_then_stop() {
        // a vérifie ; si échec → remédiation c ; b (succès normal) termine le playbook.
        let s = steps(serde_json::json!([
            step("a", serde_json::json!({"onFailure": {"goto": "c"}})),
            step("b", serde_json::json!({"onSuccess": "stop"})),
            step("c", serde_json::json!({}))
        ]));
        assert_eq!(walk(&s, false, |_| true), ("1 ✓ → 2 ✓".into(), false, false, None), "arrêt sur succès = succès");
        assert_eq!(walk(&s, false, |i| i != 0), ("1 ✗ → 3 ✓".into(), false, false, None), "échec rattrapé par le saut");
        // La remédiation échoue aussi : arrêt (défaut), hôte en échec.
        assert_eq!(walk(&s, false, |i| i == 1), ("1 ✗ → 3 ✗".into(), true, true, None));
    }

    #[test]
    fn failure_next_continues_but_flags_host() {
        let s = steps(serde_json::json!([step("a", serde_json::json!({"onFailure": "next"})), step("b", serde_json::json!({}))]));
        assert_eq!(walk(&s, false, |i| i != 0), ("1 ✗ → 2 ✓".into(), true, false, None));
        // « Si échec → continuer » explicite : l'étape suivante s'exécute malgré l'ancien
        // « seulement si l'étape précédente a réussi » (sinon tout le reste était ignoré).
        let s2 = steps(serde_json::json!([
            step("a", serde_json::json!({"onFailure": "next"})),
            step("b", serde_json::json!({"onlyIfPreviousOk": true})),
            step("c", serde_json::json!({"onlyIfPreviousOk": true}))
        ]));
        let mut w = PlaybookWalker::new(&s2, false);
        w.advance(StepStatus::Failed).unwrap();
        assert!(!w.blocked_by_previous(), "l'étape b doit s'exécuter");
        w.advance(StepStatus::Ok).unwrap();
        assert!(!w.blocked_by_previous());
        // Ancien format (stopOnError: false, sans onFailure) : comportement d'origine conservé.
        let s3 = steps(serde_json::json!([
            step("a", serde_json::json!({"stopOnError": false})),
            step("b", serde_json::json!({"onlyIfPreviousOk": true}))
        ]));
        let mut w = PlaybookWalker::new(&s3, false);
        w.advance(StepStatus::Failed).unwrap();
        assert!(w.blocked_by_previous());
        // on_failure prime sur l'ancien stop_on_error.
        let s = steps(serde_json::json!([step("a", serde_json::json!({"stopOnError": false, "onFailure": "stop"})), step("b", serde_json::json!({}))]));
        assert_eq!(walk(&s, false, |_| false), ("1 ✗".into(), true, true, None));
    }

    #[test]
    fn loop_guard_stops_infinite_retries() {
        // Réessaie a indéfiniment tant qu'elle échoue.
        let s = steps(serde_json::json!([step("a", serde_json::json!({"onFailure": {"goto": "a"}}))]));
        let (path, failed, _, err) = walk(&s, false, |_| false);
        assert!(failed);
        assert!(err.unwrap().contains("boucle"));
        assert_eq!(path.matches('✗').count(), PLAYBOOK_MAX_STEPS);
        // Boucle bornée qui finit par réussir : pas d'erreur.
        let mut n = 0;
        let (path, failed, _, err) = walk(&s, false, |_| {
            n += 1;
            n >= 3
        });
        assert_eq!((path.as_str(), failed, err), ("1 ✗ → 1 ✗ → 1 ✓", false, None));
    }

    #[test]
    fn simulation_describes_but_does_not_follow_jumps() {
        let s = steps(serde_json::json!([
            step("a", serde_json::json!({"onSuccess": {"goto": "c"}, "onFailure": {"goto": "a"}})),
            step("b", serde_json::json!({"onSuccess": "stop"})),
            step("c", serde_json::json!({}))
        ]));
        assert_eq!(walk(&s, true, |_| true), ("1 ✓ → 2 ✓ → 3 ✓".into(), false, false, None));
        assert_eq!(walk(&s, true, |i| i != 0).0, "1 ✗ → 2 ✓ → 3 ✓");
        assert_eq!(describe_outcome(&s, s[0].on_success.as_ref().unwrap()), "aller à l'étape 3 « C »");
    }
}
