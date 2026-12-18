//! Intégrité de `inventory.json` (C5) : HMAC-SHA256 (sous-clé `shelldeck-inventory-mac-v1` du
//! coffre) du contenu exact écrit par ShellDeck, enregistré dans `<données>/inventory.mac` à chaque
//! sauvegarde légitime (crochet [`crate::inventory::Inventory::set_save_hook`]), vérifié au
//! déverrouillage, périodiquement et avant chaque appel de l'agent.
//!
//! Cas particuliers :
//! - premier lancement (aucune empreinte) : empreinte créée au déverrouillage, sans alerte ;
//!   **seulement** si rien ne montre que l'intégrité a déjà été initialisée : témoin scellé
//!   `inventory.mac.init` (scellé par la même sous-clé, écrit avec chaque empreinte) ou fichiers de
//!   l'agent (politique, jetons). Sinon, une empreinte supprimée = inventaire altéré (alerte,
//!   pont coupé jusqu'à la confirmation explicite) ;
//! - sauvegarde pendant que le coffre est verrouillé (clé indisponible) : le fichier d'empreinte
//!   note « re-calcul en attente » avec le SHA-256 du contenu écrit ; au déverrouillage, si
//!   l'inventaire correspond, l'empreinte est recalculée. **Limite** : ce marqueur n'est pas
//!   authentifié ; un processus du même compte qui modifie l'inventaire et écrit lui-même ce
//!   marqueur pendant que le coffre est verrouillé n'est pas détecté. Le recalcul est donc signalé
//!   (alerte « inventaire modifié pendant le verrouillage ») sauf s'il correspond à une écriture de
//!   ce même processus ;
//! - une alerte est collante : seule une confirmation explicite de l'utilisateur
//!   ([`InventoryIntegrity::trust_current`], mot de passe maître + A2F côté application) la lève.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::fsutil::{atomic_write, restrict_to_owner};
use crate::inventory::SaveHook;

pub const MAC_FILE: &str = "inventory.mac";
/// Témoin scellé « intégrité initialisée » (voir le module).
pub const INIT_FILE: &str = "inventory.mac.init";
const INIT_FORMAT: &str = "shelldeck-inventory-mac-init";
pub const MAC_KEY_PURPOSE: &str = "shelldeck-inventory-mac-v1";
const FORMAT: &str = "shelldeck-inventory-mac";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct MacFile {
    format: String,
    version: u32,
    mac: Option<String>,
    #[serde(default)]
    pending_remac: bool,
    #[serde(default)]
    pending_sha256: Option<String>,
}

/// État de l'intégrité.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum IntegrityState {
    /// Pas encore vérifié (coffre jamais déverrouillé depuis le démarrage).
    Unknown,
    Ok,
    /// Sauvegardé pendant que le coffre était verrouillé : recalcul au prochain déverrouillage.
    Unverified,
    /// Fichier modifié hors de ShellDeck.
    Tampered,
}

/// Résultat de la vérification au déverrouillage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UnlockCheck {
    /// Aucune empreinte : créée (premier lancement).
    Created,
    Ok,
    /// Recalculée après une sauvegarde faite coffre verrouillé ; `silent` : écriture de ce processus.
    Remac { silent: bool },
    Tampered,
    /// Pas d'inventaire sur le disque.
    NoInventory,
}

struct Inner {
    key: Option<Zeroizing<[u8; 32]>>,
    /// Empreintes des deux dernières écritures légitimes de ce processus.
    accepted: Vec<String>,
    state: IntegrityState,
    /// SHA-256 du dernier contenu écrit par ce processus pendant que le coffre était verrouillé.
    local_pending: Option<String>,
}

pub struct InventoryIntegrity {
    dir: PathBuf,
    inv_path: PathBuf,
    inner: Mutex<Inner>,
}

fn mac_hex(key: &[u8; 32], bytes: &[u8]) -> String {
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("clé HMAC de 32 octets");
    m.update(b"shelldeck-inventory|");
    m.update(bytes);
    m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

impl InventoryIntegrity {
    pub fn new(dir: &Path, inv_path: &Path) -> Arc<Self> {
        Arc::new(InventoryIntegrity {
            dir: dir.to_path_buf(),
            inv_path: inv_path.to_path_buf(),
            inner: Mutex::new(Inner { key: None, accepted: Vec::new(), state: IntegrityState::Unknown, local_pending: None }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn read_mac(&self) -> Option<MacFile> {
        let b = std::fs::read(self.dir.join(MAC_FILE)).ok()?;
        // Fichier illisible : traité comme une empreinte qui ne correspond à rien (alerte).
        Some(serde_json::from_slice::<MacFile>(&b).ok().filter(|f| f.format == FORMAT && f.version == 1).unwrap_or(MacFile {
            format: FORMAT.into(),
            version: 1,
            mac: Some("illisible".into()),
            ..Default::default()
        }))
    }

    fn write_mac(&self, f: &MacFile) {
        let p = self.dir.join(MAC_FILE);
        match serde_json::to_vec_pretty(f) {
            Ok(b) => {
                if let Err(e) = atomic_write(&p, &b) {
                    tracing::warn!("empreinte d'intégrité de l'inventaire : {e}");
                } else {
                    restrict_to_owner(&p);
                }
            }
            Err(e) => tracing::warn!("empreinte d'intégrité de l'inventaire : {e}"),
        }
    }

    /// Écrit le témoin scellé « intégrité initialisée ».
    fn write_init(&self, key: &[u8; 32]) {
        let p = self.dir.join(INIT_FILE);
        if p.exists() {
            return;
        }
        match crate::vault::seal_with_key(INIT_FORMAT, 1, b"{\"initialized\":true}", key) {
            Ok(b) => {
                if atomic_write(&p, &b).is_ok() {
                    restrict_to_owner(&p);
                }
            }
            Err(e) => tracing::warn!("témoin d'intégrité de l'inventaire : {e}"),
        }
    }

    /// L'intégrité a déjà été initialisée : témoin scellé présent (même illisible : échec fermé),
    /// ou politique / jetons de l'agent présents.
    fn initialized(&self) -> bool {
        [INIT_FILE, super::policy::POLICY_FILE, super::tokens::TOKENS_FILE].iter().any(|f| self.dir.join(f).exists())
    }

    fn mac_file(mac: Option<String>) -> MacFile {
        MacFile { format: FORMAT.into(), version: 1, mac, pending_remac: false, pending_sha256: None }
    }

    /// Crochet à brancher sur l'inventaire (appelé avec le contenu juste avant l'écriture).
    pub fn hook(self: &Arc<Self>) -> SaveHook {
        let me = self.clone();
        Arc::new(move |bytes: &[u8]| me.on_save(bytes))
    }

    fn on_save(&self, bytes: &[u8]) {
        let mut g = self.lock();
        match g.key.as_ref() {
            Some(k) => {
                let k = Zeroizing::new(**k);
                let mac = mac_hex(&k, bytes);
                g.accepted.push(mac.clone());
                let excess = g.accepted.len().saturating_sub(2);
                g.accepted.drain(..excess);
                if g.state != IntegrityState::Tampered {
                    g.state = IntegrityState::Ok;
                }
                self.write_mac(&Self::mac_file(Some(mac)));
                self.write_init(&k);
            }
            None => {
                let sha = super::sha256_hex(bytes);
                g.local_pending = Some(sha.clone());
                if g.state != IntegrityState::Tampered {
                    g.state = IntegrityState::Unverified;
                }
                let mut f = self.read_mac().unwrap_or_else(|| Self::mac_file(None));
                f.pending_remac = true;
                f.pending_sha256 = Some(sha);
                self.write_mac(&f);
            }
        }
    }

    /// Déverrouillage : mémorise la clé et vérifie le fichier.
    pub fn unlock(&self, key: Zeroizing<[u8; 32]>) -> UnlockCheck {
        let mut g = self.lock();
        let bytes = match std::fs::read(&self.inv_path) {
            Ok(b) => b,
            Err(_) => {
                g.key = Some(key);
                if g.state != IntegrityState::Tampered {
                    g.state = IntegrityState::Ok;
                }
                return UnlockCheck::NoInventory;
            }
        };
        let mac = mac_hex(&key, &bytes);
        g.key = Some(key);
        let stored = self.read_mac();
        let result = match stored {
            // Empreinte supprimée alors que l'intégrité était initialisée : altération (sinon un
            // inventaire modifié serait accepté en supprimant simplement inventory.mac).
            None if self.initialized() => UnlockCheck::Tampered,
            None => UnlockCheck::Created,
            Some(f) if f.pending_remac => {
                let sha = super::sha256_hex(&bytes);
                if g.local_pending.as_deref() == Some(sha.as_str()) {
                    UnlockCheck::Remac { silent: true }
                } else if f.pending_sha256.as_deref() == Some(sha.as_str()) || f.mac.as_deref().is_some_and(|m| super::ct_eq(m.as_bytes(), mac.as_bytes())) {
                    UnlockCheck::Remac { silent: false }
                } else {
                    UnlockCheck::Tampered
                }
            }
            Some(f) if f.mac.as_deref().is_some_and(|m| super::ct_eq(m.as_bytes(), mac.as_bytes())) => UnlockCheck::Ok,
            Some(_) => UnlockCheck::Tampered,
        };
        match result {
            UnlockCheck::Tampered => g.state = IntegrityState::Tampered,
            _ => {
                g.local_pending = None;
                g.accepted = vec![mac.clone()];
                if g.state != IntegrityState::Tampered {
                    g.state = IntegrityState::Ok;
                }
                if result != UnlockCheck::Ok {
                    self.write_mac(&Self::mac_file(Some(mac)));
                }
                if let Some(k) = g.key.as_ref() {
                    self.write_init(k);
                }
            }
        }
        result
    }

    /// Verrouillage : la clé est effacée.
    pub fn lock_key(&self) {
        self.lock().key = None;
    }

    /// Vérifie le fichier sur le disque. Sans clé (coffre verrouillé) : état courant inchangé.
    pub fn check(&self) -> IntegrityState {
        let mut g = self.lock();
        if g.state == IntegrityState::Tampered {
            return g.state;
        }
        let Some(k) = g.key.as_ref() else { return g.state };
        let Ok(bytes) = std::fs::read(&self.inv_path) else {
            // Inventaire supprimé alors qu'il a été vérifié : altération.
            if !g.accepted.is_empty() {
                g.state = IntegrityState::Tampered;
            }
            return g.state;
        };
        let mac = mac_hex(k, &bytes);
        let file_ok = self.read_mac().and_then(|f| f.mac).is_some_and(|m| super::ct_eq(m.as_bytes(), mac.as_bytes()));
        let ok = file_ok || g.accepted.iter().any(|a| super::ct_eq(a.as_bytes(), mac.as_bytes()));
        g.state = if ok { IntegrityState::Ok } else { IntegrityState::Tampered };
        g.state
    }

    /// Clé mémorisée (vérification au déverrouillage déjà faite).
    pub fn has_key(&self) -> bool {
        self.lock().key.is_some()
    }

    pub fn state(&self) -> IntegrityState {
        self.lock().state
    }

    /// L'utilisateur a examiné l'inventaire actuel et le reconnaît : nouvelle empreinte, alerte levée.
    pub fn trust_current(&self) -> Result<()> {
        let mut g = self.lock();
        let k = g.key.as_ref().ok_or(CoreError::VaultLocked)?;
        let bytes = std::fs::read(&self.inv_path)?;
        let mac = mac_hex(k, &bytes);
        g.accepted = vec![mac.clone()];
        g.state = IntegrityState::Ok;
        g.local_pending = None;
        self.write_mac(&Self::mac_file(Some(mac)));
        if let Some(k) = g.key.as_ref() {
            self.write_init(k);
        }
        Ok(())
    }
}
