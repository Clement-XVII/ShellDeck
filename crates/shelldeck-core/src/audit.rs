//! Journal d'audit à chaînage de hachages (F14) : chaque entrée contient le SHA-256 de la
//! précédente ; toute suppression, insertion ou modification casse la chaîne et est détectée par
//! [`AuditLog::verify`]. L'export peut être signé avec une clé du coffre (format SSHSIG).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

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
    /// Appelant structuré (C7) : `agent:<nom>`, `ui`, `cli`. Absent des entrées antérieures :
    /// l'empreinte d'une entrée sans appelant est calculée exactement comme avant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub prev: String,
    pub hash: String,
}

fn digest(e: &AuditEntry) -> String {
    let mut body = format!("{}|{}|{}|{}|{}|{}|{}", e.seq, e.time.to_rfc3339(), e.actor, e.action, e.target, e.detail, e.prev);
    // Champ ajouté (C7) : couvert par l'empreinte quand il est présent ; les anciennes entrées
    // (sans appelant) gardent leur empreinte d'origine, la chaîne existante reste vérifiable.
    if let Some(c) = &e.caller {
        body.push_str("|caller=");
        body.push_str(c);
    }
    Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub struct AuditLog {
    path: PathBuf,
    state: Mutex<(u64, String)>,
    actor: String,
    /// Masquage par valeur exacte des secrets du coffre (C4) appliqué à `detail`.
    masker: OnceLock<Arc<RwLock<crate::redact::SecretMasker>>>,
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
        AuditLog { path, state: Mutex::new(last), actor, masker: OnceLock::new() }
    }

    /// Branche le dictionnaire des secrets du coffre (partagé, reconstruit par l'application).
    pub fn set_masker(&self, masker: Arc<RwLock<crate::redact::SecretMasker>>) {
        let _ = self.masker.set(masker);
    }

    /// Masquage d'un texte destiné au journal : valeurs du coffre si connues, puis motifs courants.
    fn mask(&self, s: &str) -> String {
        match self.masker.get() {
            Some(m) => m.read().unwrap_or_else(|p| p.into_inner()).mask(s),
            None => crate::history::redact(s),
        }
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
        self.append(None, action, target, detail)
    }

    /// Comme [`AuditLog::log`], avec un appelant structuré (C7) : `agent:<nom>`, `ui`, `cli`.
    pub fn log_as(&self, caller: &str, action: &str, target: &str, detail: &str) {
        let caller: String = caller.chars().filter(|c| !c.is_control()).take(120).collect();
        self.append(Some(caller), action, target, detail)
    }

    fn append(&self, caller: Option<String>, action: &str, target: &str, detail: &str) {
        let mut st = self.state.lock().unwrap();
        // Un autre processus (CLI, autre fenêtre) a pu écrire depuis : on repart de la dernière entrée du fichier.
        if let Some(last) = Self::last_entry(&self.path) {
            *st = (last.seq, last.hash);
        }
        let mut e = AuditEntry {
            seq: st.0 + 1,
            time: chrono::Utc::now(),
            actor: self.actor.clone(),
            caller,
            action: action.chars().take(80).collect(),
            target: target.chars().take(200).collect(),
            detail: self.mask(&detail.chars().take(2000).collect::<String>()),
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

    #[test]
    fn caller_field_is_chained_and_old_entries_still_verify() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        // Entrée au format antérieur (sans champ `caller`), telle qu'écrite par une ancienne version.
        let mut old = AuditEntry {
            seq: 1,
            time: chrono::Utc::now(),
            actor: "u".into(),
            caller: None,
            action: "session".into(),
            target: "srv".into(),
            detail: "ouverture".into(),
            prev: GENESIS.into(),
            hash: String::new(),
        };
        old.hash = digest(&old);
        let line = serde_json::to_string(&old).unwrap();
        assert!(!line.contains("caller"), "ancien format inchangé");
        let legacy = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            old.seq,
            old.time.to_rfc3339(),
            old.actor,
            old.action,
            old.target,
            old.detail,
            old.prev
        );
        let legacy: String = Sha256::digest(legacy.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(old.hash, legacy, "empreinte historique inchangée");
        std::fs::write(&p, format!("{line}\n")).unwrap();
        let a = AuditLog::open(dir.path());
        assert!(a.verify().ok);
        a.log_as("agent:hermes", "agent", "srv-02", "outil=run_command");
        a.log("session", "srv-03", "ouverture");
        let v = a.verify();
        assert!(v.ok && v.entries == 3, "{v:?}");
        assert_eq!(a.list(3)[1].caller.as_deref(), Some("agent:hermes"));
        // L'appelant est couvert par l'empreinte : le modifier ou le retirer casse la chaîne.
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace("agent:hermes", "ui")).unwrap();
        assert_eq!(a.verify().broken_at, Some(2));
        std::fs::write(&p, text.replace(",\"caller\":\"agent:hermes\"", "")).unwrap();
        assert_eq!(a.verify().broken_at, Some(2));
    }

    #[test]
    fn detail_masks_vault_values() {
        let dir = tempfile::tempdir().unwrap();
        let a = AuditLog::open(dir.path());
        a.set_masker(Arc::new(RwLock::new(crate::redact::SecretMasker::from_values(vec![zeroize::Zeroizing::new("C0ff3e-Pass".into())]))));
        a.log("masse", "1 hôte", "commande : echo C0ff3e-Pass");
        let d = &a.list(1)[0].detail;
        assert!(!d.contains("C0ff3e-Pass") && d.contains("***"), "{d}");
        assert!(a.verify().ok);
    }
}
