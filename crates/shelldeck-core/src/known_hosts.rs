//! Base des clés d'hôte connues (équivalent `known_hosts`), propre à l'application.
//! Une clé différente de celle enregistrée bloque la connexion (protection MITM).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::fsutil::atomic_write;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHost {
    pub algorithm: String,
    pub fingerprint: String,
    /// Clé publique complète au format OpenSSH (`ssh-ed25519 AAAA…`).
    pub key: String,
    pub added: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostEntry {
    pub host: String,
    #[serde(flatten)]
    pub entry: KnownHost,
}

pub enum Check {
    Match,
    Unknown,
    Changed(KnownHost),
}

pub struct KnownHosts {
    path: PathBuf,
    entries: BTreeMap<String, KnownHost>,
}

impl KnownHosts {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let entries = if path.exists() {
            serde_json::from_slice(&std::fs::read(&path)?)?
        } else {
            BTreeMap::new()
        };
        Ok(Self { path, entries })
    }

    fn save(&self) -> Result<()> {
        atomic_write(&self.path, &serde_json::to_vec_pretty(&self.entries)?)?;
        Ok(())
    }

    /// `key` : clé publique au format OpenSSH, sans commentaire.
    pub fn check(&self, host: &str, key: &str) -> Check {
        match self.entries.get(host) {
            None => Check::Unknown,
            Some(k) if k.key == key => Check::Match,
            Some(k) => Check::Changed(k.clone()),
        }
    }

    pub fn add(&mut self, host: &str, algorithm: &str, fingerprint: &str, key: &str) -> Result<()> {
        self.entries.insert(
            host.to_string(),
            KnownHost {
                algorithm: algorithm.into(),
                fingerprint: fingerprint.into(),
                key: key.into(),
                added: chrono::Utc::now(),
            },
        );
        self.save()
    }

    pub fn remove(&mut self, host: &str) -> Result<()> {
        self.entries.remove(host);
        self.save()
    }

    /// Supprime plusieurs entrées avec une seule écriture. Renvoie le nombre d'entrées retirées.
    pub fn remove_many(&mut self, hosts: &[String]) -> Result<usize> {
        let n = hosts.iter().filter(|h| self.entries.remove(h.as_str()).is_some()).count();
        self.save()?;
        Ok(n)
    }

    /// Copie brute (sauvegarde complète).
    pub fn entries(&self) -> BTreeMap<String, KnownHost> {
        self.entries.clone()
    }

    /// Restauration : `replace` remplace toute la base ; sinon seules les machines absentes
    /// sont ajoutées (une clé déjà connue n'est jamais écrasée). Renvoie le nombre d'ajouts.
    pub fn import(&mut self, entries: BTreeMap<String, KnownHost>, replace: bool) -> Result<usize> {
        let before = if replace { 0 } else { self.entries.len() };
        if replace {
            self.entries = entries;
        } else {
            for (h, e) in entries {
                self.entries.entry(h).or_insert(e);
            }
        }
        self.save()?;
        Ok(self.entries.len() - before)
    }

    pub fn list(&self) -> Vec<KnownHostEntry> {
        self.entries
            .iter()
            .map(|(h, e)| KnownHostEntry {
                host: h.clone(),
                entry: e.clone(),
            })
            .collect()
    }
}
