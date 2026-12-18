//! Double authentification (A2F) : TOTP (RFC 6238), codes de secours, clés FIDO2, Windows Hello.
//!
//! * Stockage : `<données>/factors.json`, scellé par [`crate::vault::seal_with_key`] avec la
//!   sous-clé du coffre [`KEY_PURPOSE`] (coffre déverrouillé requis). Fichier altéré, version
//!   inconnue ou mauvaise clé : erreur (échec fermé), jamais une liste vide.
//! * Une preuve est toujours liée à un [`Challenge`] : empreinte du contenu affiché + nonce +
//!   échéance ; un défi expiré ou déjà utilisé est refusé.
//! * TOTP et codes de secours : 5 échecs consécutifs ⇒ verrou de 5 minutes, persistant.
//! * FIDO2 et Hello : la preuve est obtenue côté Rust (dialogue système) puis vérifiée avec la
//!   clé publique enregistrée à l'enrôlement ; ce sont les facteurs « forts ».
//!
//! Limites : TOTP est symétrique (le secret est stocké localement, scellé) ; il protège d'un agent
//! détourné ou d'une session volée, pas d'un poste entièrement compromis. Windows Hello peut
//! toujours retomber sur le PIN Hello.

mod backup;
mod cbor;
mod fido2;
#[cfg(windows)]
mod fido2_win;
#[cfg(target_os = "linux")]
mod fido2_linux;
mod hello;
pub mod platform;
mod presence;
pub mod totp;
pub mod webauthn;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::anchor::{self, Anchors};
use crate::error::{CoreError, Result};
use crate::vault::{open_with_key, seal_with_key, Secret};
use platform::{GetAssertionRequest, MakeCredentialRequest, PlatformAuth};
pub use presence::{descriptor_is_fido, fido_devices, try_fido_devices, KeyPresence, FIDO_USAGE_PAGE};
use webauthn::{PublicKey, RP_ID};

/// Nom du fichier dans le dossier de données.
pub const FACTORS_FILE: &str = "factors.json";
/// Usage de la sous-clé du coffre qui scelle le fichier.
pub const KEY_PURPOSE: &str = "shelldeck-factors-v1";
const FORMAT: &str = "shelldeck-factors";
const VERSION: u32 = 1;
/// Échecs consécutifs (TOTP, codes de secours) avant verrouillage.
pub const MAX_FAILURES: u32 = 5;
/// Durée du verrou après trop d'échecs.
pub const LOCKOUT_SECS: i64 = 5 * 60;
/// Durée de validité conseillée d'un défi (approbations).
pub const CHALLENGE_TTL_SECS: u64 = 60;
/// Durée de validité d'un enrôlement TOTP non confirmé.
const PENDING_TOTP_SECS: i64 = 10 * 60;
const MAX_FACTORS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FactorKind {
    Totp,
    Fido2,
    Hello,
    Backup,
}

impl FactorKind {
    /// Facteur « fort » : preuve asymétrique liée à un matériel (FIDO2, Hello).
    pub fn is_strong(self) -> bool {
        matches!(self, FactorKind::Fido2 | FactorKind::Hello)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            FactorKind::Totp => "totp",
            FactorKind::Fido2 => "fido2",
            FactorKind::Hello => "hello",
            FactorKind::Backup => "backup",
        }
    }
}

/// Description d'un facteur enrôlé (sans aucun secret).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FactorInfo {
    pub id: Uuid,
    pub kind: FactorKind,
    pub label: String,
    pub created: DateTime<Utc>,
    pub strong: bool,
    /// Clé FIDO2 : périphérique USB associé (verrouillage au retrait), si connu.
    pub device: Option<KeyPresence>,
    /// Codes de secours : nombre de codes encore utilisables.
    pub remaining: Option<usize>,
    /// Clé FIDO2 : PIN de la clé (vérification de l'utilisateur) exigé à chaque usage.
    pub user_verification: Option<bool>,
}

/// Demande à approuver : l'empreinte lie la preuve au contenu affiché.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: Uuid,
    pub purpose: String,
    pub digest: [u8; 32],
    pub nonce: [u8; 16],
    pub expires: DateTime<Utc>,
}

impl Challenge {
    /// Défi neuf : `digest` = SHA-256 de `payload`, nonce aléatoire, échéance dans `ttl_secs`
    /// (borné à 1 h).
    pub fn new(purpose: &str, payload: &[u8], ttl_secs: u64) -> Self {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Challenge {
            id: Uuid::new_v4(),
            purpose: purpose.to_string(),
            digest: webauthn::sha256(payload),
            nonce,
            expires: Utc::now() + Duration::seconds(ttl_secs.min(3600) as i64),
        }
    }

    /// Octets signés par les facteurs forts : tout le défi (usage, identifiant, empreinte,
    /// nonce, échéance) condensé en SHA-256.
    pub fn signing_bytes(&self) -> [u8; 32] {
        let mut m = b"shelldeck-challenge-v1\0".to_vec();
        m.extend_from_slice(self.purpose.as_bytes());
        m.push(0);
        m.extend_from_slice(self.id.as_bytes());
        m.extend_from_slice(&self.digest);
        m.extend_from_slice(&self.nonce);
        m.extend_from_slice(&self.expires.timestamp().to_be_bytes());
        webauthn::sha256(&m)
    }
}

/// Réponse fournie pour un défi. Fido2 / Hello : la preuve est obtenue côté Rust (dialogue
/// système), pas fournie par l'interface.
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FactorResponse {
    Totp {
        code: String,
    },
    Backup {
        code: String,
    },
    #[serde(rename_all = "camelCase")]
    Fido2 {
        factor_id: Uuid,
    },
    #[serde(rename_all = "camelCase")]
    Hello {
        factor_id: Uuid,
    },
}

impl std::fmt::Debug for FactorResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FactorResponse::Totp { .. } => f.write_str("Totp(***)"),
            FactorResponse::Backup { .. } => f.write_str("Backup(***)"),
            FactorResponse::Fido2 { factor_id } => write!(f, "Fido2({factor_id})"),
            FactorResponse::Hello { factor_id } => write!(f, "Hello({factor_id})"),
        }
    }
}

impl Drop for FactorResponse {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let FactorResponse::Totp { code } | FactorResponse::Backup { code } = self {
            code.zeroize();
        }
    }
}

/// Facteur vérifié.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verified {
    pub factor_id: Uuid,
    pub kind: FactorKind,
    pub strong: bool,
}

/// Enrôlement TOTP en attente de confirmation : affiché une seule fois.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnrollment {
    pub id: Uuid,
    pub secret_base32: String,
    pub otpauth_uri: String,
    /// Matrice du QR code (`true` = module sombre), rendue en `<rect>` SVG par l'interface.
    pub qr: Vec<Vec<bool>>,
}

impl std::fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TotpEnrollment({}, ***)", self.id)
    }
}

impl Drop for TotpEnrollment {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_base32.zeroize();
        self.otpauth_uri.zeroize();
    }
}

// ---------------------------------------------------------------------------------------------
// Fichier scellé

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FactorsData {
    factors: Vec<StoredFactor>,
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
    used_challenges: Vec<UsedChallenge>,
    pending_totp: Vec<PendingTotp>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct UsedChallenge {
    id: Uuid,
    expires: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PendingTotp {
    id: Uuid,
    label: String,
    secret: Secret,
    expires: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct StoredFactor {
    id: Uuid,
    label: String,
    created: DateTime<Utc>,
    data: FactorData,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum FactorData {
    #[serde(rename_all = "camelCase")]
    Totp { secret: Secret, last_step: Option<u64> },
    #[serde(rename_all = "camelCase")]
    Backup { codes: Vec<BackupCode> },
    #[serde(rename_all = "camelCase")]
    Fido2 {
        rp_id: String,
        credential_id: String,
        public_key: PublicKey,
        sign_count: u32,
        device: Option<KeyPresence>,
        /// PIN de la clé exigé (drapeau UV contrôlé à chaque vérification). Absent dans les
        /// fichiers antérieurs : faux (ces clés ont été enrôlées au toucher seul).
        #[serde(default)]
        require_uv: bool,
    },
    #[serde(rename_all = "camelCase")]
    Hello { key_name: String, public_key: String },
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct BackupCode {
    hash: String,
    used: Option<DateTime<Utc>>,
}

impl StoredFactor {
    fn kind(&self) -> FactorKind {
        match self.data {
            FactorData::Totp { .. } => FactorKind::Totp,
            FactorData::Backup { .. } => FactorKind::Backup,
            FactorData::Fido2 { .. } => FactorKind::Fido2,
            FactorData::Hello { .. } => FactorKind::Hello,
        }
    }
    fn info(&self) -> FactorInfo {
        let kind = self.kind();
        FactorInfo {
            id: self.id,
            kind,
            label: self.label.clone(),
            created: self.created,
            strong: kind.is_strong(),
            device: match &self.data {
                FactorData::Fido2 { device, .. } => device.clone(),
                _ => None,
            },
            remaining: match &self.data {
                FactorData::Backup { codes } => Some(codes.iter().filter(|c| c.used.is_none()).count()),
                _ => None,
            },
            user_verification: match &self.data {
                FactorData::Fido2 { require_uv, .. } => Some(*require_uv),
                _ => None,
            },
        }
    }
}

fn clean_label(label: &str, default: &str) -> Result<String> {
    let l: String = label.trim().chars().filter(|c| !c.is_control()).collect();
    if l.chars().count() > 60 {
        return Err(CoreError::Invalid("nom de facteur trop long (60 caractères au plus)".into()));
    }
    Ok(if l.is_empty() { default.to_string() } else { l })
}

/// Facteurs A2F enrôlés (fichier scellé) et vérification des preuves.
pub struct FactorStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    /// Ancre anti-retour arrière (coffre) : une copie ancienne du fichier est refusée.
    anchors: Arc<dyn Anchors>,
    data: FactorsData,
    auth: Arc<dyn PlatformAuth>,
    #[cfg(test)]
    now_offset: Duration,
}

impl FactorStore {
    /// Ouvre `<dir>/factors.json` : absent = aucun facteur ; altéré, illisible, scellé par une
    /// autre clé ou revenu à une version antérieure (ancre du coffre, voir [`crate::anchor`]) =
    /// erreur.
    pub fn open(dir: &Path, key: &[u8; 32], anchors: Arc<dyn Anchors>) -> Result<Self> {
        Self::open_with(dir, key, platform::system(0), anchors)
    }

    /// Comme [`FactorStore::open`], avec des authentificateurs donnés (fenêtre parente des
    /// dialogues, ou authentificateur logiciel de test).
    pub fn open_with(dir: &Path, key: &[u8; 32], auth: Arc<dyn PlatformAuth>, anchors: Arc<dyn Anchors>) -> Result<Self> {
        let path = dir.join(FACTORS_FILE);
        let data = match anchor::read_checked(anchors.as_ref(), anchor::FACTORS, &path)? {
            Some(bytes) => {
                let plain = open_with_key(FORMAT, VERSION, &bytes, key)?;
                serde_json::from_slice(&plain).map_err(|_| CoreError::Invalid("fichier des facteurs A2F illisible".into()))?
            }
            None => FactorsData::default(),
        };
        Ok(FactorStore {
            path,
            key: Zeroizing::new(*key),
            anchors,
            data,
            auth,
            #[cfg(test)]
            now_offset: Duration::zero(),
        })
    }

    /// Change la fenêtre parente des dialogues système (HWND sous Windows).
    pub fn set_parent_window(&mut self, hwnd: isize) {
        self.auth = platform::system(hwnd);
    }

    fn now(&self) -> DateTime<Utc> {
        #[cfg(test)]
        return Utc::now() + self.now_offset;
        #[cfg(not(test))]
        Utc::now()
    }

    pub fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let sealed = seal_with_key(FORMAT, VERSION, &plain, &self.key)?;
        anchor::write(self.anchors.as_ref(), anchor::FACTORS, &self.path, &sealed)
    }

    pub fn list(&self) -> Vec<FactorInfo> {
        let mut v: Vec<FactorInfo> = self.data.factors.iter().map(StoredFactor::info).collect();
        v.sort_by_key(|f| f.created);
        v
    }

    pub fn get(&self, id: Uuid) -> Option<FactorInfo> {
        self.data.factors.iter().find(|f| f.id == id).map(StoredFactor::info)
    }

    /// Au moins un facteur enrôlé (les codes de secours seuls ne comptent pas).
    pub fn has_any(&self) -> bool {
        self.data.factors.iter().any(|f| f.kind() != FactorKind::Backup)
    }

    pub fn has_strong(&self) -> bool {
        self.data.factors.iter().any(|f| f.kind().is_strong())
    }

    /// Fin du verrou après trop d'échecs, s'il est actif.
    pub fn locked_until(&self) -> Option<DateTime<Utc>> {
        self.data.locked_until.filter(|t| *t > self.now())
    }

    /// Périphériques USB des clés FIDO2 enrôlées (pour la surveillance du retrait).
    pub fn enrolled_devices(&self) -> Vec<KeyPresence> {
        self.data
            .factors
            .iter()
            .filter_map(|f| match &f.data {
                FactorData::Fido2 { device, .. } => device.clone(),
                _ => None,
            })
            .collect()
    }

    fn check_room(&self) -> Result<()> {
        if self.data.factors.len() >= MAX_FACTORS {
            return Err(CoreError::Invalid("trop de facteurs enrôlés".into()));
        }
        Ok(())
    }

    // ----- TOTP --------------------------------------------------------------------------------

    /// Prépare un enrôlement TOTP : secret généré ici, montré une seule fois, à confirmer par un
    /// premier code ([`FactorStore::totp_confirm`]) dans les 10 minutes.
    pub fn totp_begin(&mut self, label: &str) -> Result<TotpEnrollment> {
        self.check_room()?;
        let label = clean_label(label, "Application TOTP")?;
        let now = self.now();
        self.data.pending_totp.retain(|p| p.expires > now);
        let secret = totp::generate_secret();
        let b32 = totp::base32_encode(&secret);
        let uri = totp::otpauth_uri("ShellDeck", &label, &b32);
        let qr = totp::qr_matrix(&uri)?;
        let id = Uuid::new_v4();
        self.data.pending_totp.push(PendingTotp {
            id,
            label,
            secret: Secret::new(b32.clone()),
            expires: now + Duration::seconds(PENDING_TOTP_SECS),
        });
        self.save()?;
        Ok(TotpEnrollment { id, secret_base32: b32, otpauth_uri: uri, qr })
    }

    /// Confirme un enrôlement TOTP par un code de l'application.
    pub fn totp_confirm(&mut self, id: Uuid, code: &str) -> Result<FactorInfo> {
        self.check_room()?;
        let now = self.now();
        let pending = self
            .data
            .pending_totp
            .iter()
            .find(|p| p.id == id && p.expires > now)
            .cloned()
            .ok_or_else(|| CoreError::NotFound("enrôlement TOTP expiré : recommencez".into()))?;
        let secret = totp::base32_decode(pending.secret.expose()).ok_or_else(|| CoreError::Other("secret TOTP illisible".into()))?;
        let step = totp::verify(&secret, code, now.timestamp().max(0) as u64, None)
            .ok_or_else(|| CoreError::Invalid("code incorrect (vérifiez l'heure du téléphone)".into()))?;
        self.data.pending_totp.retain(|p| p.id != id);
        let f = StoredFactor {
            id,
            label: pending.label.clone(),
            created: now,
            data: FactorData::Totp { secret: pending.secret.clone(), last_step: Some(step) },
        };
        let info = f.info();
        self.data.factors.push(f);
        self.save()?;
        Ok(info)
    }

    // ----- Codes de secours --------------------------------------------------------------------

    /// Génère 10 codes de secours (remplace les précédents). Montrés une seule fois.
    pub fn backup_generate(&mut self) -> Result<Vec<String>> {
        let codes = backup::generate();
        let hashed = codes
            .iter()
            .map(|c| Ok(BackupCode { hash: backup::hash(c)?, used: None }))
            .collect::<Result<Vec<_>>>()?;
        let existing = self.data.factors.iter().position(|f| f.kind() == FactorKind::Backup);
        if existing.is_none() {
            self.check_room()?;
        }
        let f = StoredFactor {
            id: Uuid::new_v4(),
            label: "Codes de secours".into(),
            created: self.now(),
            data: FactorData::Backup { codes: hashed },
        };
        match existing {
            Some(i) => self.data.factors[i] = f,
            None => self.data.factors.push(f),
        }
        self.save()?;
        Ok(codes.iter().map(|c| c.as_str().to_string()).collect())
    }

    // ----- FIDO2 -------------------------------------------------------------------------------

    /// Enrôle une clé FIDO2 (bloquant : dialogue système, toucher de la clé). Le périphérique
    /// USB est associé quand il est identifiable (transport qui le sait, ou une seule clé
    /// branchée) ; sinon voir [`FactorStore::fido2_bind_device`].
    ///
    /// `require_uv` : le PIN de la clé (vérification de l'utilisateur) est exigé à l'enrôlement
    /// et à chaque vérification (indisponible sous Linux, voir [`fido2_uv_supported`]).
    pub fn fido2_enroll(&mut self, label: &str, require_uv: bool) -> Result<FactorInfo> {
        self.check_room()?;
        let label = clean_label(label, "Clé FIDO2")?;
        let exclude = self
            .data
            .factors
            .iter()
            .filter_map(|f| match &f.data {
                FactorData::Fido2 { credential_id, .. } => B64.decode(credential_id).ok(),
                _ => None,
            })
            .collect();
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let mut user_id = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut user_id);
        let req = MakeCredentialRequest {
            rp_id: RP_ID.into(),
            client_data_json: webauthn::client_data_json("webauthn.create", &challenge),
            user_id,
            user_name: format!("ShellDeck — {label}"),
            exclude,
            user_verification: require_uv,
        };
        let reg = self.auth.fido2_make_credential(&req)?;
        webauthn::check_registration(&reg, RP_ID)?;
        if require_uv && reg.flags & webauthn::FLAG_UV == 0 {
            return Err(CoreError::Invalid("la clé n'a pas vérifié son PIN : enrôlement refusé".into()));
        }
        let device = reg.device.clone().or_else(|| {
            let present = self.auth.fido_devices();
            (present.len() == 1).then(|| present[0].clone())
        });
        let f = StoredFactor {
            id: Uuid::new_v4(),
            label,
            created: self.now(),
            data: FactorData::Fido2 {
                rp_id: RP_ID.into(),
                credential_id: B64.encode(&reg.credential_id),
                public_key: reg.public_key,
                sign_count: reg.sign_count,
                device,
                require_uv,
            },
        };
        let info = f.info();
        self.data.factors.push(f);
        self.save()?;
        Ok(info)
    }

    /// Associe (ou retire) le périphérique USB d'une clé FIDO2 enrôlée, choisi par l'utilisateur
    /// parmi les clés présentes quand plusieurs étaient branchées à l'enrôlement.
    pub fn fido2_bind_device(&mut self, id: Uuid, dev: Option<KeyPresence>) -> Result<FactorInfo> {
        let f = self.data.factors.iter_mut().find(|f| f.id == id).ok_or_else(|| CoreError::NotFound("facteur".into()))?;
        let FactorData::Fido2 { device, .. } = &mut f.data else {
            return Err(CoreError::Invalid("ce facteur n'est pas une clé FIDO2".into()));
        };
        *device = dev;
        let info = f.info();
        self.save()?;
        Ok(info)
    }

    // ----- Windows Hello -----------------------------------------------------------------------

    /// Enrôle Windows Hello (bloquant : dialogue Hello). Windows seulement.
    pub fn hello_enroll(&mut self, label: &str) -> Result<FactorInfo> {
        self.check_room()?;
        let label = clean_label(label, "Windows Hello")?;
        let id = Uuid::new_v4();
        let key_name = format!("ShellDeck-A2F-{id}");
        let spki = self.auth.hello_create(&key_name)?;
        if !webauthn::spki_supported(&spki) {
            self.auth.hello_delete(&key_name);
            return Err(CoreError::Other("Windows Hello : type de clé non pris en charge".into()));
        }
        let f = StoredFactor {
            id,
            label,
            created: self.now(),
            data: FactorData::Hello { key_name, public_key: B64.encode(&spki) },
        };
        let info = f.info();
        self.data.factors.push(f);
        self.save()?;
        Ok(info)
    }

    // ----- Vérification ------------------------------------------------------------------------

    fn register_failure(&mut self) {
        self.data.failures += 1;
        if self.data.failures >= MAX_FAILURES {
            self.data.failures = 0;
            self.data.locked_until = Some(self.now() + Duration::seconds(LOCKOUT_SECS));
        }
    }

    fn check_lockout(&self) -> Result<()> {
        if let Some(t) = self.locked_until() {
            return Err(CoreError::Other(format!(
                "Trop d'échecs : codes refusés jusqu'à {} (UTC)",
                t.format("%H:%M:%S")
            )));
        }
        Ok(())
    }

    fn succeed(&mut self, ch: &Challenge, f: &StoredFactor) -> Result<Verified> {
        self.data.failures = 0;
        self.data.used_challenges.push(UsedChallenge { id: ch.id, expires: ch.expires });
        self.save()?;
        let kind = f.kind();
        Ok(Verified { factor_id: f.id, kind, strong: kind.is_strong() })
    }

    /// Vérifie une réponse à un défi. TOTP : anti-rejeu (dernier pas accepté), fenêtre ±1 pas ;
    /// TOTP et codes de secours : 5 échecs ⇒ verrou de 5 minutes (persistant). Défi expiré ou
    /// déjà utilisé : refus. FIDO2 / Hello : bloquant (dialogue système).
    pub fn verify(&mut self, resp: &FactorResponse, ch: &Challenge) -> Result<Verified> {
        let now = self.now();
        if ch.expires <= now {
            return Err(CoreError::Invalid("demande expirée : recommencez".into()));
        }
        self.data.used_challenges.retain(|u| u.expires > now);
        if self.data.used_challenges.iter().any(|u| u.id == ch.id) {
            return Err(CoreError::Invalid("demande déjà approuvée (rejeu refusé)".into()));
        }
        match resp {
            FactorResponse::Totp { code } => {
                self.check_lockout()?;
                if !self.data.factors.iter().any(|f| f.kind() == FactorKind::Totp) {
                    return Err(CoreError::NotFound("aucune application TOTP enrôlée".into()));
                }
                let t = now.timestamp().max(0) as u64;
                let mut hit = None;
                for (i, f) in self.data.factors.iter().enumerate() {
                    if let FactorData::Totp { secret, last_step } = &f.data {
                        let Some(raw) = totp::base32_decode(secret.expose()) else { continue };
                        if let Some(step) = totp::verify(&raw, code, t, *last_step) {
                            hit = Some((i, step));
                            break;
                        }
                    }
                }
                let Some((i, step)) = hit else {
                    self.register_failure();
                    self.save()?;
                    return Err(CoreError::Invalid("code TOTP incorrect ou déjà utilisé".into()));
                };
                if let FactorData::Totp { last_step, .. } = &mut self.data.factors[i].data {
                    *last_step = Some(step);
                }
                let f = self.data.factors[i].clone();
                self.succeed(ch, &f)
            }
            FactorResponse::Backup { code } => {
                self.check_lockout()?;
                let Some(i) = self.data.factors.iter().position(|f| f.kind() == FactorKind::Backup) else {
                    return Err(CoreError::NotFound("aucun code de secours généré".into()));
                };
                let mut used = None;
                if let FactorData::Backup { codes } = &self.data.factors[i].data {
                    // Tous les codes restants sont essayés (pas de sortie anticipée).
                    for (k, c) in codes.iter().enumerate() {
                        if c.used.is_none() && backup::matches(code, &c.hash) && used.is_none() {
                            used = Some(k);
                        }
                    }
                }
                let Some(k) = used else {
                    self.register_failure();
                    self.save()?;
                    return Err(CoreError::Invalid("code de secours incorrect ou déjà utilisé".into()));
                };
                if let FactorData::Backup { codes } = &mut self.data.factors[i].data {
                    codes[k].used = Some(now);
                }
                let f = self.data.factors[i].clone();
                self.succeed(ch, &f)
            }
            FactorResponse::Fido2 { factor_id } => {
                let f = self
                    .data
                    .factors
                    .iter()
                    .find(|f| f.id == *factor_id && f.kind() == FactorKind::Fido2)
                    .cloned()
                    .ok_or_else(|| CoreError::NotFound("clé FIDO2".into()))?;
                let FactorData::Fido2 { rp_id, credential_id, public_key, sign_count, require_uv, .. } = &f.data else { unreachable!() };
                let cred = B64.decode(credential_id).map_err(|_| CoreError::Invalid("identifiant FIDO2 illisible".into()))?;
                let cdj = webauthn::client_data_json("webauthn.get", &ch.signing_bytes());
                let a = self.auth.fido2_get_assertion(&GetAssertionRequest {
                    rp_id: rp_id.clone(),
                    client_data_json: cdj.clone(),
                    allow: vec![cred],
                    user_verification: *require_uv,
                })?;
                let count = webauthn::verify_assertion(public_key, rp_id, &a.authenticator_data, &cdj, &a.signature, *sign_count)?;
                // PIN exigé : le drapeau UV (signé avec le reste) doit être présent.
                if *require_uv && a.authenticator_data[32] & webauthn::FLAG_UV == 0 {
                    return Err(CoreError::Invalid("assertion FIDO2 refusée : PIN de la clé non vérifié".into()));
                }
                let i = self.data.factors.iter().position(|x| x.id == f.id).unwrap_or_default();
                if let FactorData::Fido2 { sign_count, device, .. } = &mut self.data.factors[i].data {
                    *sign_count = count;
                    if device.is_none() {
                        device.clone_from(&a.device);
                    }
                }
                self.succeed(ch, &f)
            }
            FactorResponse::Hello { factor_id } => {
                let f = self
                    .data
                    .factors
                    .iter()
                    .find(|f| f.id == *factor_id && f.kind() == FactorKind::Hello)
                    .cloned()
                    .ok_or_else(|| CoreError::NotFound("Windows Hello".into()))?;
                let FactorData::Hello { key_name, public_key } = &f.data else { unreachable!() };
                let spki = B64.decode(public_key).map_err(|_| CoreError::Invalid("clé Hello illisible".into()))?;
                let data = ch.signing_bytes();
                let sig = self.auth.hello_sign(key_name, &data)?;
                if !webauthn::verify_spki(&spki, &data, &sig) {
                    return Err(CoreError::Invalid("signature Windows Hello invalide".into()));
                }
                self.succeed(ch, &f)
            }
        }
    }

    /// Retire un facteur (ou un enrôlement TOTP en attente). La clé Hello correspondante est
    /// supprimée du système. Les contrôles (mot de passe maître, autre facteur) sont à la charge
    /// de l'appelant.
    pub fn remove(&mut self, id: Uuid) -> Result<()> {
        let before = (self.data.factors.len(), self.data.pending_totp.len());
        if let Some(f) = self.data.factors.iter().find(|f| f.id == id) {
            if let FactorData::Hello { key_name, .. } = &f.data {
                self.auth.hello_delete(key_name);
            }
        }
        self.data.factors.retain(|f| f.id != id);
        self.data.pending_totp.retain(|p| p.id != id);
        if before == (self.data.factors.len(), self.data.pending_totp.len()) {
            return Err(CoreError::NotFound("facteur".into()));
        }
        self.save()
    }
}

/// Windows Hello utilisable sur ce poste (bloquant : interroge le système).
pub fn hello_available() -> bool {
    hello::available()
}

/// Clés FIDO2 utilisables sur ce poste (API WebAuthn sous Windows, hidraw sous Linux).
pub fn fido2_available() -> bool {
    fido2::available()
}

/// Le PIN de la clé (vérification de l'utilisateur) peut être exigé : Windows (WebAuthn) oui ;
/// Linux non (transport U2F sans vérification de l'utilisateur).
pub fn fido2_uv_supported() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests;
