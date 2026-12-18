//! Pont « Agent IA » : courtier entre un agent (Hermes, Claude Code, Codex… via `shelldeck-mcp`
//! et le canal local [`crate::agentlink`]) et l'inventaire, sans que l'agent ne voie jamais un
//! secret du coffre (F1, F2, F3, F9, F10, F11).
//!
//! Invariants tenus ici (voir le cahier, §4) :
//! - I1 : les secrets restent côté Rust ; toute sortie renvoyée est nettoyée (ANSI), masquée par
//!   valeur exacte ([`crate::redact::SecretMasker::mask`]), tronquée et encadrée comme donnée non
//!   fiable ; les erreurs ne citent ni adresse, ni utilisateur, ni nom d'identifiant.
//! - I2 : production = refus, en échec fermé, sur toute la chaîne de rebonds, que le drapeau vienne
//!   de l'inventaire ou de la liste épinglée de la politique ; un hôte de production se comporte
//!   comme un hôte inconnu (jamais listé, jamais lu).
//! - I3 : pont désactivé par défaut, bail limité, coffre verrouillé ⇒ refus (et coupure par le
//!   crochet de verrouillage côté application).
//! - I4 / I5 : le canal n'expose que les outils de l'agent ; aucune approbation, aucune politique,
//!   aucun jeton ne peut être créé ou modifié par lui (voir [`approval`] : l'approbation exige un
//!   [`crate::factors::Verified`] obtenu par l'interface locale).
//! - I6 : `trust_unknown` toujours faux pour l'agent (clé inconnue refusée, clé changée bloquée).
//! - I7 : chaque appel est audité ([`crate::audit::AuditLog::log_as`], appelant `agent:<nom>`).
//! - I8 : [`broker::Broker::cut`] ne demande aucune authentification.

pub mod approval;
pub mod broker;
pub mod integrity;
pub mod policy;
pub mod rules;
pub mod runbooks;
pub mod tokens;

#[cfg(test)]
mod tests;

use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use broker::{AgentEnv, Broker, BrokerStatus, Executor, MassExecutor};
pub use policy::{AgentMode, AgentPolicy, PolicyInput};

/// Fichier témoin (non secret) écrit tant que le pont est actif : la CLI refuse alors
/// `unlock-setup` et les actions de masse (C6). Purement indicatif : un processus du même compte
/// peut le supprimer ; il évite surtout une erreur de manipulation.
pub const BRIDGE_MARKER: &str = "agent-bridge.enabled";

/// Vrai si le témoin « pont agent actif » est présent dans le dossier de données.
pub fn bridge_marker_present(dir: &Path) -> bool {
    dir.join(BRIDGE_MARKER).exists()
}

pub(crate) fn write_marker(dir: &Path) {
    let p = dir.join(BRIDGE_MARKER);
    let body = format!("Pont agent ShellDeck actif depuis {}\n", chrono::Utc::now().to_rfc3339());
    if crate::fsutil::atomic_write(&p, body.as_bytes()).is_ok() {
        crate::fsutil::restrict_to_owner(&p);
    }
}

/// Retire le témoin (coupure, démarrage de l'application après un arrêt brutal).
pub fn remove_marker(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(BRIDGE_MARKER));
}

/// SHA-256 en hexadécimal minuscule.
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Comparaison à temps constant (longueurs publiques).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Motif de coupure du pont.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CutReason {
    /// Bouton d'arrêt d'urgence ou désactivation par l'utilisateur.
    Manual,
    /// Verrouillage du coffre ou de l'application.
    Lock,
    /// Fin du bail.
    LeaseExpired,
    /// Accès à un hôte-piège.
    Decoy,
    /// Trop d'échecs d'authentification ou de tentatives refusées.
    TooManyFailures,
    /// Politique altérée ou illisible.
    PolicyTamper,
    /// Inventaire modifié hors de ShellDeck (C5).
    InventoryTamper,
    /// Le canal local n'a pas pu démarrer ou s'est arrêté.
    ServerStopped,
}

impl CutReason {
    pub fn label(self) -> &'static str {
        match self {
            CutReason::Manual => "arrêt manuel",
            CutReason::Lock => "verrouillage",
            CutReason::LeaseExpired => "fin du bail",
            CutReason::Decoy => "accès à un hôte-piège",
            CutReason::TooManyFailures => "trop d'échecs",
            CutReason::PolicyTamper => "politique altérée",
            CutReason::InventoryTamper => "inventaire modifié hors de ShellDeck",
            CutReason::ServerStopped => "canal local arrêté",
        }
    }
}

/// Catégorie d'alerte affichée dans l'onglet Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AlertKind {
    ProdAttempt,
    OutOfScope,
    Decoy,
    TooManyFailures,
    BindingMismatch,
    PolicyTamper,
    InventoryTamper,
    BackdoorPattern,
    RateLimited,
    /// Hôte du périmètre ou dossier d'identifiants modifié depuis l'enregistrement de la politique.
    ScopeChanged,
    /// Jeton révoqué pendant un appel (approbation en attente ou exécution en cours).
    TokenRevoked,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: Uuid,
    pub time: chrono::DateTime<chrono::Utc>,
    pub kind: AlertKind,
    /// Nom de l'agent (jeton) si connu.
    pub agent: Option<String>,
    pub message: String,
}

/// Demande de verrouillage complet adressée à l'application (le cœur ne verrouille pas lui-même).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockRequest {
    TooManyFailures,
    PolicyTamper,
}

/// Entrée du flux d'activité (mémoire seulement, pour l'interface).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub id: Uuid,
    pub time: chrono::DateTime<chrono::Utc>,
    pub agent: Option<String>,
    pub token_fingerprint: String,
    pub tool: String,
    pub host: Option<String>,
    /// Commande (masquée, tronquée à 2000 caractères) ; jamais la sortie.
    pub command: Option<String>,
    pub command_sha256: Option<String>,
    /// `allowed`, `approved`, `refused`, `rejected`, `expired`, `failed`, `abandoned`.
    pub decision: String,
    pub reason: Option<String>,
    pub approver_factor: Option<String>,
    pub output_sha256: Option<String>,
    pub duration_ms: u64,
    pub exit_code: Option<u32>,
}

/// Évènement transmis à l'application (interface, verrouillage).
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Notice {
    Alert(Alert),
    Cut(CutReason),
    ApprovalsChanged,
    Activity(ActivityEntry),
    Lock(LockRequest),
}

/// Rend visibles les caractères de contrôle et les caractères Unicode ambigus (bidirectionnels,
/// largeur nulle) d'une commande à approuver : `␊`, `<U+202E>`… Le texte affiché n'est jamais
/// tronqué.
pub fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("␊\n"),
            '\t' => out.push('␉'),
            '\r' => out.push('␍'),
            c if (c as u32) < 0x20 => out.push(char::from_u32(0x2400 + c as u32).unwrap_or('�')),
            '\u{7f}' => out.push('␡'),
            '\u{80}'..='\u{9f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{00ad}' => out.push_str(&format!("<U+{:04X}>", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Nettoie un texte court destiné à l'affichage ou au journal (sans caractère de contrôle).
pub(crate) fn short(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Comme [`short`], en gardant les sauts de ligne (commandes multilignes).
pub(crate) fn short_keep_lines(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}
