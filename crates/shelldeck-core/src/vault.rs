//! Coffre-fort chiffré : clés SSH privées, passphrases et mots de passe.
//!
//! Format sur disque (JSON) :
//! ```json
//! { "format": "shelldeck-vault", "version": 1,
//!   "kdf": { "alg": "argon2id", "mCost": 65536, "tCost": 3, "pCost": 4, "salt": "<b64>" },
//!   "nonce": "<b64 24 octets>", "ciphertext": "<b64>" }
//! ```
//! * Clé de 32 octets dérivée du mot de passe maître par **Argon2id**.
//! * Chiffrement authentifié **XChaCha20-Poly1305** ; l'en-tête KDF est passé en données
//!   associées (AAD) : toute altération des paramètres invalide le déchiffrement.
//! * Nonce aléatoire neuf à chaque écriture.
//! * En mémoire, la clé dérivée et tous les secrets sont effacés (`zeroize`) au verrouillage
//!   et à la destruction.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use argon2::{Algorithm as A2Alg, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;

/// Chaîne secrète effacée de la mémoire à sa destruction.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, Default)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(s)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CredentialSecret {
    #[serde(rename_all = "camelCase")]
    SshKey {
        /// Clé privée au format OpenSSH/PEM telle qu'importée ou générée.
        private_key: Secret,
        passphrase: Option<Secret>,
        public_key: String,
        algorithm: String,
        fingerprint: String,
    },
    #[serde(rename_all = "camelCase")]
    Password {
        username: Option<String>,
        password: Secret,
    },
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    pub id: Uuid,
    pub name: String,
    pub created: chrono::DateTime<chrono::Utc>,
    pub secret: CredentialSecret,
    /// Dossier du coffre (par ex. un dossier par serveur).
    #[serde(default)]
    pub folder_id: Option<Uuid>,
}

/// Vue sans secret, seule exposée à l'interface.
#[derive(Clone, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSummary {
    pub id: Uuid,
    pub name: String,
    pub folder_id: Option<Uuid>,
    pub kind: &'static str,
    pub created: chrono::DateTime<chrono::Utc>,
    pub algorithm: Option<String>,
    pub fingerprint: Option<String>,
    pub public_key: Option<String>,
    pub has_passphrase: bool,
    pub username: Option<String>,
}

impl From<&Credential> for CredentialSummary {
    fn from(c: &Credential) -> Self {
        match &c.secret {
            CredentialSecret::SshKey {
                passphrase,
                public_key,
                algorithm,
                fingerprint,
                ..
            } => CredentialSummary {
                id: c.id,
                name: c.name.clone(),
                folder_id: c.folder_id,
                kind: "sshKey",
                created: c.created,
                algorithm: Some(algorithm.clone()),
                fingerprint: Some(fingerprint.clone()),
                public_key: Some(public_key.clone()),
                has_passphrase: passphrase.is_some(),
                username: None,
            },
            CredentialSecret::Password { username, .. } => CredentialSummary {
                id: c.id,
                name: c.name.clone(),
                folder_id: c.folder_id,
                kind: "password",
                created: c.created,
                algorithm: None,
                fingerprint: None,
                public_key: None,
                has_passphrase: false,
                username: username.clone(),
            },
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct VaultData {
    credentials: Vec<Credential>,
    #[serde(default)]
    folders: Vec<VaultFolder>,
    /// Clé auxiliaire aléatoire (32 octets, base64), créée au premier besoin : source des
    /// sous-clés [`Vault::derive_subkey`] (facteurs A2F, politique de l'agent, intégrité de
    /// l'inventaire). Indépendante du mot de passe maître : elle survit à son changement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aux_key: Option<Secret>,
    /// Ancres anti-retour arrière des fichiers scellés hors du coffre (facteurs A2F, politique et
    /// jetons de l'agent) : SHA-256 du dernier contenu écrit par ShellDeck. Voir [`crate::anchor`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    anchors: BTreeMap<String, Anchor>,
}

/// Ancre d'un fichier scellé : empreinte du contenu en vigueur et, pendant une écriture (entre
/// l'annonce et la confirmation), empreinte du contenu en cours d'écriture. `seq` croît à chaque
/// changement : deux processus qui enregistrent le coffre gardent l'ancre la plus récente.
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    pub seq: u64,
    pub current: Option<String>,
    pub pending: Option<String>,
}

/// Lecture partielle du coffre : seulement les ancres.
#[derive(Deserialize, Default)]
struct AnchorsOnly {
    #[serde(default)]
    anchors: BTreeMap<String, Anchor>,
}

/// Dossier du coffre (regroupe des mots de passe et clés, par ex. par serveur).
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultFolder {
    pub id: Uuid,
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct KdfParams {
    alg: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
}

/// Bornes des paramètres Argon2 acceptés à la lecture (512 Mio, 10 passes, 16 voies).
const MAX_M_COST: u32 = 512 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 16;

impl KdfParams {
    fn fresh() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        KdfParams {
            alg: "argon2id".into(),
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
            salt: B64.encode(salt),
        }
    }

    fn derive(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        if self.alg != "argon2id" {
            return Err(CoreError::Invalid(format!("KDF non supportée : {}", self.alg)));
        }
        // Un fichier modifié ne doit pas pouvoir provoquer un déni de service mémoire / CPU.
        if self.m_cost > MAX_M_COST || self.t_cost > MAX_T_COST || self.p_cost > MAX_P_COST || self.m_cost < 8 * 1024 {
            return Err(CoreError::Invalid("paramètres Argon2 hors limites (fichier altéré ?)".into()));
        }
        let salt = B64
            .decode(&self.salt)
            .map_err(|_| CoreError::Invalid("sel du coffre illisible".into()))?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| CoreError::Invalid(format!("paramètres Argon2 : {e}")))?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(A2Alg::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, key.as_mut())
            .map_err(|e| CoreError::Other(format!("Argon2 : {e}")))?;
        Ok(key)
    }

    fn aad(&self) -> Vec<u8> {
        format!(
            "shelldeck-vault/1|{}|{}|{}|{}|{}",
            self.alg, self.m_cost, self.t_cost, self.p_cost, self.salt
        )
        .into_bytes()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultFile {
    format: String,
    version: u32,
    kdf: KdfParams,
    nonce: String,
    ciphertext: String,
}

fn seal(data: &VaultData, kdf: &KdfParams, key: &[u8; 32]) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(data)?);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let aad = kdf.aad();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Other("échec du chiffrement du coffre".into()))?;
    let file = VaultFile {
        format: "shelldeck-vault".into(),
        version: 1,
        kdf: kdf.clone(),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
    };
    Ok(serde_json::to_vec_pretty(&file)?)
}

fn open(bytes: &[u8], password: &str) -> Result<(VaultData, KdfParams, Zeroizing<[u8; 32]>)> {
    let file: VaultFile =
        serde_json::from_slice(bytes).map_err(|_| CoreError::Invalid("fichier de coffre illisible".into()))?;
    if file.format != "shelldeck-vault" || file.version != 1 {
        return Err(CoreError::Invalid("format de coffre non reconnu".into()));
    }
    let key = file.kdf.derive(password)?;
    let nonce = B64.decode(&file.nonce).map_err(|_| CoreError::BadPassword)?;
    let ct = B64.decode(&file.ciphertext).map_err(|_| CoreError::BadPassword)?;
    if nonce.len() != 24 {
        return Err(CoreError::BadPassword);
    }
    let aad = file.kdf.aad();
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| CoreError::BadPassword)?,
    );
    let data: VaultData = serde_json::from_slice(&plain).map_err(|_| CoreError::BadPassword)?;
    Ok((data, file.kdf, key))
}

/// Enveloppe chiffrée générique (même schéma que le coffre) : sert à la sauvegarde complète.
/// L'en-tête (format, version, KDF) est authentifié en données associées.
pub fn seal_envelope(format: &str, version: u32, plain: &[u8], password: &str) -> Result<Vec<u8>> {
    check_password_strength(password)?;
    let kdf = KdfParams::fresh();
    let key = kdf.derive(password)?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let aad = envelope_aad(format, version, &kdf);
    let ct = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
        .map_err(|_| CoreError::Other("échec du chiffrement".into()))?;
    let file = VaultFile { format: format.into(), version, kdf, nonce: B64.encode(nonce), ciphertext: B64.encode(ct) };
    Ok(serde_json::to_vec_pretty(&file)?)
}

/// Scelle `plain` avec une clé symétrique (sous-clé du coffre) : XChaCha20-Poly1305, en-tête
/// `format/version` authentifié. Pour les fichiers lus sans ressaisie du mot de passe
/// (facteurs A2F, politique de l'agent) quand le coffre est déverrouillé.
pub fn seal_with_key(format: &str, version: u32, plain: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let aad = format!("{format}/{version}|subkey").into_bytes();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
        .map_err(|_| CoreError::Other("échec du chiffrement".into()))?;
    Ok(serde_json::to_vec_pretty(&serde_json::json!({
        "format": format,
        "version": version,
        "nonce": B64.encode(nonce),
        "ciphertext": B64.encode(ct),
    }))?)
}

/// Ouvre un fichier [`seal_with_key`]. Format ou version inattendus, altération ou mauvaise clé :
/// erreur (échec fermé).
pub fn open_with_key(format: &str, version: u32, bytes: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let v: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| CoreError::Invalid("fichier scellé illisible".into()))?;
    if v["format"] != format || v["version"] != version {
        return Err(CoreError::Invalid("format de fichier scellé non reconnu".into()));
    }
    let dec = |k: &str| v[k].as_str().and_then(|s| B64.decode(s).ok());
    let (Some(nonce), Some(ct)) = (dec("nonce"), dec("ciphertext")) else {
        return Err(CoreError::Invalid("fichier scellé altéré".into()));
    };
    if nonce.len() != 24 {
        return Err(CoreError::Invalid("fichier scellé altéré".into()));
    }
    let aad = format!("{format}/{version}|subkey").into_bytes();
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| CoreError::Invalid("fichier scellé altéré ou clé différente".into()))?,
    ))
}

/// Ouvre une enveloppe [`seal_envelope`] ; toute altération donne `BadPassword`.
pub fn open_envelope(format: &str, version: u32, bytes: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let file: VaultFile =
        serde_json::from_slice(bytes).map_err(|_| CoreError::Invalid("fichier chiffré illisible".into()))?;
    if file.format != format || file.version != version {
        return Err(CoreError::Invalid("format de fichier chiffré non reconnu".into()));
    }
    let key = file.kdf.derive(password)?;
    let nonce = B64.decode(&file.nonce).map_err(|_| CoreError::BadPassword)?;
    let ct = B64.decode(&file.ciphertext).map_err(|_| CoreError::BadPassword)?;
    if nonce.len() != 24 {
        return Err(CoreError::BadPassword);
    }
    let aad = envelope_aad(format, version, &file.kdf);
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
            .map_err(|_| CoreError::BadPassword)?,
    ))
}

fn envelope_aad(format: &str, version: u32, k: &KdfParams) -> Vec<u8> {
    format!("{format}/{version}|{}|{}|{}|{}|{}", k.alg, k.m_cost, k.t_cost, k.p_cost, k.salt).into_bytes()
}

struct Unlocked {
    key: Zeroizing<[u8; 32]>,
    kdf: KdfParams,
    data: VaultData,
}

pub struct Vault {
    path: PathBuf,
    unlocked: Option<Unlocked>,
    /// Fin de la fenêtre pendant laquelle les mots de passe peuvent être affichés sans
    /// ressaisir le mot de passe maître.
    reauth_until: Option<std::time::Instant>,
}

/// Durée pendant laquelle une ressaisie du mot de passe maître autorise l'affichage.
pub const REAUTH_WINDOW: std::time::Duration = std::time::Duration::from_secs(120);

impl Vault {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Vault {
            path: path.as_ref().to_path_buf(),
            unlocked: None,
            reauth_until: None,
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn create(&mut self, password: &str) -> Result<()> {
        if self.exists() {
            return Err(CoreError::VaultExists);
        }
        check_password_strength(password)?;
        let kdf = KdfParams::fresh();
        let key = kdf.derive(password)?;
        let data = VaultData::default();
        atomic_write(&self.path, &seal(&data, &kdf, &key)?)?;
        self.unlocked = Some(Unlocked { key, kdf, data });
        Ok(())
    }

    pub fn unlock(&mut self, password: &str) -> Result<()> {
        if !self.exists() {
            return Err(CoreError::VaultMissing);
        }
        let bytes = std::fs::read(&self.path)?;
        let (data, kdf, key) = open(&bytes, password)?;
        self.unlocked = Some(Unlocked { key, kdf, data });
        Ok(())
    }

/// Sous-clé de 32 octets propre à un usage (`purpose`, ex. « shelldeck-factors-v1 »), dérivée
    /// par HMAC-SHA256 de la clé auxiliaire du coffre. Coffre déverrouillé requis ; la clé
    /// auxiliaire est créée et enregistrée au premier appel.
    pub fn derive_subkey(&mut self, purpose: &str) -> Result<Zeroizing<[u8; 32]>> {
        use hmac::{Hmac, Mac};
        if self.state()?.data.aux_key.is_none() {
            let mut k = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(k.as_mut());
            self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?.data.aux_key = Some(Secret::new(B64.encode(k.as_ref())));
            self.persist()?;
        }
        let raw = Zeroizing::new(
            B64.decode(self.state()?.data.aux_key.as_ref().map(|s| s.expose()).unwrap_or_default())
                .map_err(|_| CoreError::Invalid("clé auxiliaire du coffre illisible".into()))?,
        );
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&raw)
            .map_err(|_| CoreError::Other("dérivation de clé impossible".into()))?;
        mac.update(b"shelldeck-subkey|");
        mac.update(purpose.as_bytes());
        let out = mac.finalize().into_bytes();
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&out);
        Ok(key)
    }

    /// Toutes les valeurs secrètes du coffre (mots de passe, clés privées, passphrases), pour le
    /// masquage par valeur exacte. Coffre verrouillé : liste vide. Le mot de passe maître n'y
    /// figure jamais (il n'est pas conservé).
    pub fn secret_values(&self) -> Vec<Zeroizing<String>> {
        let Some(u) = self.unlocked.as_ref() else { return Vec::new() };
        let mut out = Vec::new();
        for c in &u.data.credentials {
            match &c.secret {
                CredentialSecret::Password { password, .. } => out.push(Zeroizing::new(password.expose().to_string())),
                CredentialSecret::SshKey { private_key, passphrase, .. } => {
                    out.push(Zeroizing::new(private_key.expose().to_string()));
                    if let Some(p) = passphrase {
                        out.push(Zeroizing::new(p.expose().to_string()));
                    }
                }
            }
        }
        out.retain(|s| !s.trim().is_empty());
        out
    }

    /// Verrouille : la clé dérivée et les secrets déchiffrés sont effacés (Drop + zeroize).
    pub fn lock(&mut self) {
        self.unlocked = None;
        self.reauth_until = None;
    }

    /// Vérifie le mot de passe maître (relecture du fichier) et ouvre la fenêtre d'affichage.
    pub fn verify_master(&mut self, password: &str) -> Result<()> {
        self.state()?;
        let bytes = std::fs::read(&self.path)?;
        open(&bytes, password)?;
        self.reauth_until = Some(std::time::Instant::now() + REAUTH_WINDOW);
        Ok(())
    }

    /// Affichage d'un mot de passe : exige une ressaisie récente du mot de passe maître.
    pub fn reveal_password_reauth(&mut self, id: Uuid, master: Option<&str>) -> Result<Zeroizing<String>> {
        match master {
            Some(m) => self.verify_master(m)?,
            None if self.reauth_until.is_some_and(|t| std::time::Instant::now() < t) => {}
            None => return Err(CoreError::ReauthRequired),
        }
        self.reveal_password(id)
    }

    fn state(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or(CoreError::VaultLocked)
    }

    fn persist(&mut self) -> Result<()> {
        // Ancres écrites entre-temps par un autre processus (CLI) : la plus récente est gardée.
        self.refresh_anchors();
        let u = self.state()?;
        atomic_write(&self.path, &seal(&u.data, &u.kdf, &u.key)?)?;
        Ok(())
    }

    /// Fusionne les ancres du fichier du coffre (s'il est chiffré avec la même clé) dans celles
    /// en mémoire : pour chaque nom, la séquence la plus haute l'emporte. Au mieux : un fichier
    /// illisible ou d'une autre clé (mot de passe changé ailleurs) est ignoré.
    fn refresh_anchors(&mut self) {
        let Some(u) = self.unlocked.as_mut() else { return };
        let Ok(bytes) = std::fs::read(&self.path) else { return };
        let Ok(file) = serde_json::from_slice::<VaultFile>(&bytes) else { return };
        if file.format != "shelldeck-vault" || file.version != 1 || file.kdf.aad() != u.kdf.aad() {
            return;
        }
        let (Ok(nonce), Ok(ct)) = (B64.decode(&file.nonce), B64.decode(&file.ciphertext)) else { return };
        if nonce.len() != 24 {
            return;
        }
        let aad = file.kdf.aad();
        let Ok(plain) = XChaCha20Poly1305::new(u.key.as_ref().into()).decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad }) else {
            return;
        };
        let plain = Zeroizing::new(plain);
        let Ok(disk) = serde_json::from_slice::<AnchorsOnly>(&plain) else { return };
        for (name, a) in disk.anchors {
            let cur = u.data.anchors.entry(name).or_default();
            if a.seq > cur.seq {
                *cur = a;
            }
        }
    }

    /// Ancre du fichier scellé `name` (relue sur le disque). Coffre verrouillé : erreur.
    pub fn anchor(&mut self, name: &str) -> Result<Anchor> {
        self.state()?;
        self.refresh_anchors();
        Ok(self.state()?.data.anchors.get(name).cloned().unwrap_or_default())
    }

    /// Annonce l'écriture du contenu d'empreinte `sha` (avant l'écriture du fichier).
    pub fn anchor_begin(&mut self, name: &str, sha: &str) -> Result<()> {
        self.state()?;
        self.refresh_anchors();
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        let a = u.data.anchors.entry(name.to_string()).or_default();
        a.pending = Some(sha.to_string());
        a.seq += 1;
        self.persist()
    }

    /// Confirme que le fichier `name` contient désormais le contenu d'empreinte `sha`.
    pub fn anchor_commit(&mut self, name: &str, sha: &str) -> Result<()> {
        self.state()?;
        self.refresh_anchors();
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        let a = u.data.anchors.entry(name.to_string()).or_default();
        if a.current.as_deref() == Some(sha) && a.pending.is_none() {
            return Ok(());
        }
        a.current = Some(sha.to_string());
        a.pending = None;
        a.seq += 1;
        self.persist()
    }

    /// Chemin du fichier du coffre.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<CredentialSummary>> {
        Ok(self.state()?.data.credentials.iter().map(Into::into).collect())
    }

    pub fn get(&self, id: Uuid) -> Result<&Credential> {
        self.state()?
            .data
            .credentials
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("identifiant {id} du coffre")))
    }

    fn insert(&mut self, name: String, secret: CredentialSecret) -> Result<CredentialSummary> {
        let cred = Credential {
            id: Uuid::new_v4(),
            name,
            created: chrono::Utc::now(),
            secret,
            folder_id: None,
        };
        let summary = CredentialSummary::from(&cred);
        self.unlocked
            .as_mut()
            .ok_or(CoreError::VaultLocked)?
            .data
            .credentials
            .push(cred);
        self.persist()?;
        Ok(summary)
    }

    /// Importe une clé privée OpenSSH/PEM (ed25519, RSA, ECDSA). La clé est validée
    /// (et la passphrase vérifiée) avant stockage.
    pub fn add_private_key(
        &mut self,
        name: String,
        private_key: Secret,
        passphrase: Option<Secret>,
    ) -> Result<CredentialSummary> {
        self.state()?;
        let parsed = crate::ssh::keys::decode(private_key.expose(), passphrase.as_ref())?;
        let info = crate::ssh::keys::describe(&parsed)?;
        let name = if name.trim().is_empty() { info.default_name() } else { name };
        self.insert(
            name,
            CredentialSecret::SshKey {
                private_key,
                passphrase,
                public_key: info.public_key,
                algorithm: info.algorithm,
                fingerprint: info.fingerprint,
            },
        )
    }

    /// Génère une nouvelle clé (ed25519 par défaut) directement dans le coffre.
    pub fn generate_key(&mut self, name: String, comment: String) -> Result<CredentialSummary> {
        self.state()?;
        let pem = crate::ssh::keys::generate_ed25519(&comment)?;
        self.add_private_key(name, pem, None)
    }

    pub fn add_password(
        &mut self,
        name: String,
        username: Option<String>,
        password: Secret,
    ) -> Result<CredentialSummary> {
        if name.trim().is_empty() {
            return Err(CoreError::Invalid("nom obligatoire".into()));
        }
        self.insert(name, CredentialSecret::Password { username, password })
    }

    /// Mot de passe en clair d'une entrée (affichage à la demande dans l'interface).
    pub fn reveal_password(&self, id: Uuid) -> Result<Zeroizing<String>> {
        match &self.get(id)?.secret {
            CredentialSecret::Password { password, .. } => Ok(Zeroizing::new(password.expose().to_string())),
            CredentialSecret::SshKey { .. } => Err(CoreError::Invalid("cette entrée est une clé SSH, pas un mot de passe".into())),
        }
    }

    /// Modifie l'utilisateur et, si fourni, le mot de passe d'une entrée « mot de passe ».
    pub fn update_password(&mut self, id: Uuid, username: Option<String>, password: Option<Secret>) -> Result<()> {
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        let c = u
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| CoreError::NotFound(id.to_string()))?;
        match &mut c.secret {
            CredentialSecret::Password { username: un, password: pw } => {
                *un = username.filter(|s| !s.is_empty());
                if let Some(p) = password {
                    *pw = p;
                }
            }
            CredentialSecret::SshKey { .. } => return Err(CoreError::Invalid("cette entrée est une clé SSH, pas un mot de passe".into())),
        }
        self.persist()
    }

    pub fn rename(&mut self, id: Uuid, name: String) -> Result<()> {
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        let c = u
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| CoreError::NotFound(id.to_string()))?;
        c.name = name;
        self.persist()
    }

    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        u.data.credentials.retain(|c| c.id != id);
        self.persist()
    }

    // ── Dossiers ──

    pub fn folders(&self) -> Result<Vec<VaultFolder>> {
        let mut f = self.state()?.data.folders.clone();
        f.sort_by_key(|x| x.name.to_lowercase());
        Ok(f)
    }

    pub fn folder_save(&mut self, folder: VaultFolder) -> Result<VaultFolder> {
        let name = folder.name.trim().to_string();
        if name.is_empty() {
            return Err(CoreError::Invalid("nom de dossier obligatoire".into()));
        }
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        let f = VaultFolder { id: folder.id, name };
        match u.data.folders.iter_mut().find(|x| x.id == f.id) {
            Some(x) => *x = f.clone(),
            None => u.data.folders.push(f.clone()),
        }
        self.persist()?;
        Ok(f)
    }

    /// Supprime un dossier : ses entrées remontent à la racine (rien n'est supprimé).
    pub fn folder_delete(&mut self, id: Uuid) -> Result<()> {
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        u.data.folders.retain(|f| f.id != id);
        for c in &mut u.data.credentials {
            if c.folder_id == Some(id) {
                c.folder_id = None;
            }
        }
        self.persist()
    }

    pub fn set_folder(&mut self, id: Uuid, folder_id: Option<Uuid>) -> Result<()> {
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        if let Some(f) = folder_id {
            if !u.data.folders.iter().any(|x| x.id == f) {
                return Err(CoreError::NotFound(format!("dossier {f}")));
            }
        }
        let c = u
            .data
            .credentials
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| CoreError::NotFound(id.to_string()))?;
        c.folder_id = folder_id;
        self.persist()
    }

    /// Change le mot de passe maître (nouveau sel, nouvelle clé dérivée).
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        check_password_strength(new)?;
        let bytes = std::fs::read(&self.path)?;
        open(&bytes, current)?;
        let kdf = KdfParams::fresh();
        let key = kdf.derive(new)?;
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        u.kdf = kdf;
        u.key = key;
        self.persist()
    }

    /// Restaure les entrées d'une sauvegarde chiffrée (fusion : les identifiants déjà présents
    /// sont conservés tels quels). Renvoie le nombre d'entrées ajoutées.
    pub fn import_backup(&mut self, src: &Path, backup_password: &str) -> Result<usize> {
        self.import_backup_bytes(&std::fs::read(src)?, backup_password)
    }

    /// Variante en mémoire de [`Vault::import_backup`].
    pub fn import_backup_bytes(&mut self, bytes: &[u8], backup_password: &str) -> Result<usize> {
        let (data, _, _) = open(bytes, backup_password)?;
        let u = self.unlocked.as_mut().ok_or(CoreError::VaultLocked)?;
        for f in data.folders {
            if !u.data.folders.iter().any(|x| x.id == f.id) {
                u.data.folders.push(f);
            }
        }
        let mut added = 0;
        for c in data.credentials {
            if !u.data.credentials.iter().any(|x| x.id == c.id) {
                u.data.credentials.push(c);
                added += 1;
            }
        }
        self.persist()?;
        Ok(added)
    }

    /// Exporte une copie chiffrée du coffre avec un mot de passe dédié à la sauvegarde.
    pub fn export(&self, dest: &Path, export_password: &str) -> Result<()> {
        atomic_write(dest, &self.export_bytes(export_password)?)?;
        Ok(())
    }

    /// Copie chiffrée du coffre (même format que le fichier du coffre) avec un autre mot de passe.
    pub fn export_bytes(&self, export_password: &str) -> Result<Vec<u8>> {
        check_password_strength(export_password)?;
        let u = self.state()?;
        let kdf = KdfParams::fresh();
        let key = kdf.derive(export_password)?;
        seal(&u.data, &kdf, &key)
    }

    /// Restauration après réinstallation : si aucun coffre n'existe, la copie chiffrée devient
    /// le coffre (son mot de passe devient le mot de passe maître) ; sinon ses entrées sont
    /// fusionnées dans le coffre ouvert. Renvoie le nombre d'entrées ajoutées.
    pub fn restore_bytes(&mut self, bytes: &[u8], password: &str) -> Result<usize> {
        if self.exists() {
            return self.import_backup_bytes(bytes, password);
        }
        let (mut data, kdf, key) = open(bytes, password)?;
        let n = data.credentials.len();
        // Les ancres d'une copie ancienne ne correspondent plus aux fichiers scellés actuels :
        // elles sont recréées à la prochaine ouverture de chacun.
        data.anchors.clear();
        atomic_write(&self.path, &seal(&data, &kdf, &key)?)?;
        self.unlocked = Some(Unlocked { key, kdf, data });
        Ok(n)
    }

    /// Vérifie le mot de passe d'une copie chiffrée sans rien modifier (nombre d'entrées).
    pub fn check_backup_password(bytes: &[u8], password: &str) -> Result<usize> {
        Ok(open(bytes, password)?.0.credentials.len())
    }
}

fn check_password_strength(p: &str) -> Result<()> {
    if p.chars().count() < 10 {
        return Err(CoreError::Invalid(
            "le mot de passe doit contenir au moins 10 caractères".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut v = Vault::new(&path);
        v.create("correct horse battery").unwrap();
        v.add_password("secours".into(), Some("admin".into()), Secret::new("p@ss".into()))
            .unwrap();
        let k = v.generate_key("clé test".into(), "test@shelldeck".into()).unwrap();
        assert_eq!(k.algorithm.as_deref(), Some("ssh-ed25519"));
        assert!(k.public_key.unwrap().starts_with("ssh-ed25519 "));
        v.lock();
        assert!(matches!(v.list(), Err(CoreError::VaultLocked)));

        // Aucun secret en clair sur disque.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("p@ss") && !raw.contains("OPENSSH"));

        let mut v2 = Vault::new(&path);
        assert!(matches!(v2.unlock("mauvais mot de passe"), Err(CoreError::BadPassword)));
        v2.unlock("correct horse battery").unwrap();
        assert_eq!(v2.list().unwrap().len(), 2);

        // Export avec un autre mot de passe, relisible indépendamment.
        let exp = dir.path().join("backup.json");
        v2.export(&exp, "mot de passe export").unwrap();
        let mut v3 = Vault::new(&exp);
        v3.unlock("mot de passe export").unwrap();
        assert_eq!(v3.list().unwrap().len(), 2);

        // Restauration dans un coffre neuf, puis ré-import sans doublon.
        let mut v4 = Vault::new(dir.path().join("neuf.json"));
        v4.create("autre mot de passe maitre").unwrap();
        assert_eq!(v4.import_backup(&exp, "mot de passe export").unwrap(), 2);
        assert_eq!(v4.import_backup(&exp, "mot de passe export").unwrap(), 0);
        assert!(matches!(v4.import_backup(&exp, "faux"), Err(CoreError::BadPassword)));
    }

    #[test]
    fn tampered_kdf_header_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        Vault::new(&path).create("correct horse battery").unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, raw.replace("\"tCost\": 3", "\"tCost\": 2")).unwrap();
        assert!(matches!(
            Vault::new(&path).unlock("correct horse battery"),
            Err(CoreError::BadPassword)
        ));
    }
}

#[cfg(test)]
mod folder_tests {
    use super::*;

    #[test]
    fn folders_persist_and_delete_moves_entries_to_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut v = Vault::new(&path);
        v.create("correct horse battery").unwrap();
        let p = v.add_password("root".into(), Some("root".into()), Secret::new("x".into())).unwrap();
        let f = v.folder_save(VaultFolder { id: Uuid::new_v4(), name: " SRV-01 ".into() }).unwrap();
        assert_eq!(f.name, "SRV-01");
        v.set_folder(p.id, Some(f.id)).unwrap();
        assert!(v.set_folder(p.id, Some(Uuid::new_v4())).is_err(), "dossier inexistant refusé");
        v.lock();
        v.unlock("correct horse battery").unwrap();
        assert_eq!(v.folders().unwrap(), vec![f.clone()]);
        assert_eq!(v.list().unwrap()[0].folder_id, Some(f.id));
        v.folder_delete(f.id).unwrap();
        assert!(v.folders().unwrap().is_empty());
        assert_eq!(v.list().unwrap()[0].folder_id, None, "l'entrée est conservée, à la racine");
    }

    #[test]
    fn reveal_requires_recent_master_password() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::new(dir.path().join("vault.json"));
        v.create("correct horse battery").unwrap();
        let c = v.add_password("x".into(), None, Secret::new("p@ss".into())).unwrap();
        assert!(matches!(v.reveal_password_reauth(c.id, None), Err(CoreError::ReauthRequired)));
        assert!(matches!(v.reveal_password_reauth(c.id, Some("faux")), Err(CoreError::BadPassword)));
        assert_eq!(v.reveal_password_reauth(c.id, Some("correct horse battery")).unwrap().as_str(), "p@ss");
        // Fenêtre ouverte : pas de nouvelle saisie.
        assert_eq!(v.reveal_password_reauth(c.id, None).unwrap().as_str(), "p@ss");
        // Le verrouillage referme la fenêtre.
        v.lock();
        v.unlock("correct horse battery").unwrap();
        assert!(matches!(v.reveal_password_reauth(c.id, None), Err(CoreError::ReauthRequired)));
    }
}
