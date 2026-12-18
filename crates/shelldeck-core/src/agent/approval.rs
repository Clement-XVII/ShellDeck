//! File d'approbation des commandes de l'agent (F9).
//!
//! Chaque demande porte une empreinte : SHA-256 du JSON canonique
//! `{hostId, command, interpreter, timeoutSecs, nonce, created}`. Le défi A2F
//! ([`crate::factors::Challenge`]) est construit **une fois**, à la mise en file, à partir de ce
//! JSON : la preuve (code TOTP, signature FIDO2 / Windows Hello) est liée à ce que l'écran affiche.
//!
//! L'approbation n'est possible qu'avec un [`crate::factors::Verified`] obtenu pour ce défi par
//! l'interface locale (commande Tauri) : le canal de l'agent n'a aucun point d'approbation (I5).
//! Une demande est à usage unique (retirée de la file à la décision), expire (≈ 60 s par défaut),
//! et son défi ne peut pas être rejoué (identifiant de défi vérifié, magasin des facteurs anti-rejeu).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Serialize;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::factors::{Challenge, FactorKind, Verified};
use crate::ssh::exec::Interpreter;

/// Usage des défis d'approbation.
pub const APPROVAL_PURPOSE: &str = "agent-approve";
/// Demandes en attente au plus (au-delà : refus immédiat).
pub const MAX_PENDING: usize = 16;

/// Demande affichée dans l'interface.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalInfo {
    pub id: Uuid,
    pub agent: String,
    pub token_fingerprint: String,
    pub host: String,
    pub host_id: Uuid,
    /// `run_command` ou `run_runbook`.
    pub tool: String,
    pub runbook: Option<String>,
    /// Commande complète, telle qu'elle sera exécutée.
    pub command: String,
    /// Même texte avec caractères de contrôle et Unicode ambigus rendus visibles.
    pub command_visible: String,
    pub interpreter: Interpreter,
    pub timeout_secs: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    /// Empreinte (hex) affichée : SHA-256 du JSON canonique.
    pub digest: String,
    /// Approbation renforcée (motifs de porte dérobée détectés) : facteur fort exigé s'il existe.
    pub reinforced: bool,
    pub findings: Vec<String>,
}

/// Contenu d'une demande, fourni par le courtier.
pub struct ApprovalRequest {
    pub agent: String,
    pub token_fingerprint: String,
    pub host: String,
    pub host_id: Uuid,
    pub tool: String,
    pub runbook: Option<String>,
    pub command: String,
    pub interpreter: Interpreter,
    pub timeout_secs: u64,
    pub findings: Vec<String>,
}

/// Décision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved { factor: FactorKind },
    Rejected,
    Expired,
    /// Pont coupé (arrêt d'urgence, verrouillage).
    Cut,
    /// Jeton de l'agent révoqué pendant l'attente.
    Revoked,
}

struct Pending {
    info: ApprovalInfo,
    challenge: Challenge,
    tx: Option<oneshot::Sender<ApprovalOutcome>>,
}

/// JSON canonique d'une demande (ordre des champs fixe).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Canonical<'a> {
    host_id: Uuid,
    command: &'a str,
    interpreter: Interpreter,
    timeout_secs: u64,
    nonce: String,
    created: String,
}

/// File des demandes en attente.
#[derive(Default)]
pub struct Approvals {
    inner: Arc<Mutex<HashMap<Uuid, Pending>>>,
}

/// Attente d'une décision ; retirer la demande de la file si l'appel est abandonné.
pub struct Ticket {
    pub id: Uuid,
    pub info: ApprovalInfo,
    rx: oneshot::Receiver<ApprovalOutcome>,
    inner: Arc<Mutex<HashMap<Uuid, Pending>>>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.id);
    }
}

impl Ticket {
    /// Attend la décision, au plus jusqu'à l'échéance de la demande.
    pub async fn wait(mut self) -> ApprovalOutcome {
        let left = (self.info.expires - Utc::now()).to_std().unwrap_or(Duration::ZERO);
        match tokio::time::timeout(left, &mut self.rx).await {
            Ok(Ok(o)) => o,
            Ok(Err(_)) => ApprovalOutcome::Cut,
            Err(_) => ApprovalOutcome::Expired,
        }
    }
}

impl Approvals {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Pending>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Met une demande en file, valable `ttl`.
    pub fn submit(&self, req: ApprovalRequest, ttl: Duration) -> Result<Ticket> {
        let mut map = self.lock();
        purge(&mut map);
        if map.len() >= MAX_PENDING {
            return Err(CoreError::Invalid("trop de demandes d'approbation en attente".into()));
        }
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let created = Utc::now();
        let canonical = serde_json::to_vec(&Canonical {
            host_id: req.host_id,
            command: &req.command,
            interpreter: req.interpreter,
            timeout_secs: req.timeout_secs,
            nonce: nonce.iter().map(|b| format!("{b:02x}")).collect(),
            created: created.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        })?;
        let challenge = Challenge::new(APPROVAL_PURPOSE, &canonical, ttl.as_secs());
        let digest: String = challenge.digest.iter().map(|b| format!("{b:02x}")).collect();
        debug_assert_eq!(digest, super::sha256_hex(&canonical));
        let id = Uuid::new_v4();
        let info = ApprovalInfo {
            id,
            agent: req.agent,
            token_fingerprint: req.token_fingerprint,
            host: req.host,
            host_id: req.host_id,
            tool: req.tool,
            runbook: req.runbook,
            command_visible: super::visible(&req.command),
            command: req.command,
            interpreter: req.interpreter,
            timeout_secs: req.timeout_secs,
            created,
            expires: challenge.expires,
            digest,
            reinforced: !req.findings.is_empty(),
            findings: req.findings,
        };
        let (tx, rx) = oneshot::channel();
        map.insert(id, Pending { info: info.clone(), challenge, tx: Some(tx) });
        Ok(Ticket { id, info, rx, inner: self.inner.clone() })
    }

    /// Demandes en attente (les expirées sont retirées).
    pub fn list(&self) -> Vec<ApprovalInfo> {
        let mut map = self.lock();
        purge(&mut map);
        let mut v: Vec<ApprovalInfo> = map.values().map(|p| p.info.clone()).collect();
        v.sort_by_key(|i| i.created);
        v
    }

    pub fn len(&self) -> usize {
        let mut map = self.lock();
        purge(&mut map);
        map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Défi à présenter au facteur pour approuver la demande `id`.
    pub fn challenge(&self, id: Uuid) -> Result<(Challenge, ApprovalInfo)> {
        let mut map = self.lock();
        purge(&mut map);
        let p = map.get(&id).ok_or_else(gone)?;
        Ok((p.challenge.clone(), p.info.clone()))
    }

    /// Approuve la demande `id` avec la preuve `verified` obtenue pour le défi `challenge_id`.
    /// Usage unique : la demande quitte la file.
    pub fn approve(&self, id: Uuid, challenge_id: Uuid, verified: &Verified) -> Result<ApprovalInfo> {
        let mut map = self.lock();
        purge(&mut map);
        let p = map.get(&id).ok_or_else(gone)?;
        if p.challenge.id != challenge_id || p.challenge.purpose != APPROVAL_PURPOSE {
            return Err(CoreError::Invalid("preuve obtenue pour une autre demande".into()));
        }
        if p.challenge.expires <= Utc::now() {
            return Err(gone());
        }
        let mut p = map.remove(&id).ok_or_else(gone)?;
        if let Some(tx) = p.tx.take() {
            let _ = tx.send(ApprovalOutcome::Approved { factor: verified.kind });
        }
        Ok(p.info)
    }

    pub fn reject(&self, id: Uuid) -> Result<ApprovalInfo> {
        let mut p = self.lock().remove(&id).ok_or_else(gone)?;
        if let Some(tx) = p.tx.take() {
            let _ = tx.send(ApprovalOutcome::Rejected);
        }
        Ok(p.info)
    }

    /// Échec des demandes présentées par le jeton d'empreinte `fingerprint` (révocation).
    /// Renvoie leur nombre.
    pub fn fail_for_token(&self, fingerprint: &str) -> usize {
        if fingerprint.is_empty() {
            return 0;
        }
        let mut map = self.lock();
        let ids: Vec<Uuid> = map.iter().filter(|(_, p)| p.info.token_fingerprint == fingerprint).map(|(id, _)| *id).collect();
        for id in &ids {
            if let Some(mut p) = map.remove(id) {
                if let Some(tx) = p.tx.take() {
                    let _ = tx.send(ApprovalOutcome::Revoked);
                }
            }
        }
        ids.len()
    }

    /// Échec de toutes les demandes (coupure du pont). Renvoie leur nombre.
    pub fn fail_all(&self) -> usize {
        let drained: Vec<Pending> = self.lock().drain().map(|(_, p)| p).collect();
        let n = drained.len();
        for mut p in drained {
            if let Some(tx) = p.tx.take() {
                let _ = tx.send(ApprovalOutcome::Cut);
            }
        }
        n
    }
}

fn gone() -> CoreError {
    CoreError::NotFound("demande d'approbation (expirée, déjà traitée ou annulée)".into())
}

fn purge(map: &mut HashMap<Uuid, Pending>) {
    let now = Utc::now();
    map.retain(|_, p| {
        let keep = p.challenge.expires > now;
        if !keep {
            if let Some(tx) = p.tx.take() {
                let _ = tx.send(ApprovalOutcome::Expired);
            }
        }
        keep
    });
}
