//! Journal d'audit à chaînage de hachages (F14) : chaque entrée contient le SHA-256 de la
//! précédente ; toute suppression, insertion ou modification casse la chaîne et est détectée par
//! [`AuditLog::verify`]. L'export peut être signé avec une clé du coffre (format SSHSIG).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: u64,
    pub time: chrono::DateTime<chrono::Utc>,
    /// Compte Windows / Unix qui utilise l'application.
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub prev: String,
    pub hash: String,
}

fn digest(e: &AuditEntry) -> String {
    let body = format!("{}|{}|{}|{}|{}|{}|{}", e.seq, e.time.to_rfc3339(), e.actor, e.action, e.target, e.detail, e.prev);
    Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub struct AuditLog {
    path: PathBuf,
    state: Mutex<(u64, String)>,
    actor: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub entries: u64,
    pub ok: bool,
    /// Première entrée incohérente (numéro de séquence).
    pub broken_at: Option<u64>,
    pub last_hash: String,
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl AuditLog {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("audit.jsonl");
        let last = Self::read(&path).last().map(|e| (e.seq, e.hash.clone())).unwrap_or((0, GENESIS.to_string()));
        let actor = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "?".into());
        AuditLog { path, state: Mutex::new(last), actor }
    }

    /// Dernière entrée (lecture de la fin du fichier seulement).
    fn last_entry(path: &Path) -> Option<AuditEntry> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        let from = len.saturating_sub(16 * 1024);
        f.seek(SeekFrom::Start(from)).ok()?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf);
        text.lines().rev().find_map(|l| serde_json::from_str(l).ok())
    }

    fn read(path: &Path) -> Vec<AuditEntry> {
        let Ok(f) = std::fs::File::open(path) else { return vec![] };
        std::io::BufReader::new(f).lines().map_while(|l| l.ok()).filter_map(|l| serde_json::from_str(&l).ok()).collect()
    }

    /// Ajoute une entrée (les erreurs d'écriture sont journalisées, jamais bloquantes).
    pub fn log(&self, action: &str, target: &str, detail: &str) {
        let mut st = self.state.lock().unwrap();
        // Un autre processus (CLI, autre fenêtre) a pu écrire depuis : on repart de la dernière entrée du fichier.
        if let Some(last) = Self::last_entry(&self.path) {
            *st = (last.seq, last.hash);
        }
        let mut e = AuditEntry {
            seq: st.0 + 1,
            time: chrono::Utc::now(),
            actor: self.actor.clone(),
            action: action.chars().take(80).collect(),
            target: target.chars().take(200).collect(),
            detail: crate::history::redact(&detail.chars().take(2000).collect::<String>()),
            prev: st.1.clone(),
            hash: String::new(),
        };
        e.hash = digest(&e);
        let line = match serde_json::to_string(&e) {
            Ok(l) => l,
            Err(_) => return,
        };
        let new = !self.path.exists();
        match std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            Ok(mut f) => {
                if new {
                    crate::fsutil::restrict_to_owner(&self.path);
                }
                if writeln!(f, "{line}").is_ok() {
                    *st = (e.seq, e.hash);
                }
            }
            Err(err) => tracing::warn!("journal d'audit : {err}"),
        }
    }

    pub fn list(&self, limit: usize) -> Vec<AuditEntry> {
        let mut v = Self::read(&self.path);
        v.reverse();
        v.truncate(limit);
        v
    }

    /// Vérifie toute la chaîne.
    pub fn verify(&self) -> Verification {
        let entries = Self::read(&self.path);
        let mut prev = GENESIS.to_string();
        for (i, e) in entries.iter().enumerate() {
            if e.seq != i as u64 + 1 || e.prev != prev || digest(e) != e.hash {
                return Verification { entries: entries.len() as u64, ok: false, broken_at: Some(i as u64 + 1), last_hash: prev };
            }
            prev = e.hash.clone();
        }
        Verification { entries: entries.len() as u64, ok: true, broken_at: None, last_hash: prev }
    }

    /// Export (JSON) ; signé avec `key` si fournie (espace de noms « shelldeck-audit »).
    pub fn export(&self, key: Option<&russh::keys::PrivateKey>) -> Result<String> {
        let v = self.verify();
        let entries = Self::read(&self.path);
        let payload = serde_json::to_string(&entries)?;
        let (signer, signature) = match key {
            Some(k) => {
                let sig = k.sign("shelldeck-audit", russh::keys::HashAlg::Sha512, payload.as_bytes()).map_err(|e| CoreError::Other(e.to_string()))?;
                (
                    k.public_key().to_openssh().map_err(|e| CoreError::Other(e.to_string()))?,
                    sig.to_pem(ssh_key::LineEnding::LF).map_err(|e| CoreError::Other(e.to_string()))?,
                )
            }
            None => (String::new(), String::new()),
        };
        Ok(serde_json::to_string_pretty(&serde_json::json!({
            "format": "shelldeck-audit",
            "chainOk": v.ok,
            "lastHash": v.last_hash,
            "exported": chrono::Utc::now(),
            "payload": payload,
            "signer": signer,
            "signature": signature,
        }))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_modification_and_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let a = AuditLog::open(dir.path());
        a.log("session", "srv-01", "ouverture");
        a.log("masse", "3 hôtes", "Restart-Service Spooler -Password 'x1'");
        a.log("coffre", "root", "ajout");
        assert!(a.verify().ok);
        assert!(!a.list(10)[1].detail.contains("x1"), "secrets masqués");
        // Reprise après redémarrage : la chaîne continue.
        let b = AuditLog::open(dir.path());
        b.log("session", "srv-02", "ouverture");
        assert_eq!(b.verify().entries, 4);
        assert!(b.verify().ok);
        // Modification d'une entrée.
        let p = dir.path().join("audit.jsonl");
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace("srv-01", "srv-99")).unwrap();
        assert_eq!(b.verify().broken_at, Some(1));
        // Suppression d'une ligne.
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(!b.verify().ok);
        let exported = b.export(None).unwrap();
        assert!(exported.contains("\"chainOk\": false"));
    }
}
