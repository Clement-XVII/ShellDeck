//! Jetons des agents (F4) : 32 octets aléatoires (base64url), montrés **une seule fois** à la
//! création, stockés hachés (SHA-256 : suffisant pour un secret aléatoire de 256 bits) dans un
//! fichier scellé (`<données>/agent-tokens.json`, sous-clé `shelldeck-agent-tokens-v1`).
//!
//! Liaison au processus : au premier usage, le compte (SID / uid) du processus pair est relevé, et
//! son exécutable si la liaison est demandée (défaut). Ensuite, un autre compte ou un autre
//! exécutable ⇒ refus + alerte. Le PID n'est pas lié : `shelldeck-mcp` est relancé à chaque session
//! de l'agent, le PID change légitimement.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agentlink::PeerInfo;
use crate::anchor::{self, Anchors};
use crate::error::{CoreError, Result};
use crate::vault::{open_with_key, seal_with_key};

pub const TOKENS_FILE: &str = "agent-tokens.json";
pub const TOKENS_KEY_PURPOSE: &str = "shelldeck-agent-tokens-v1";
const FORMAT: &str = "shelldeck-agent-tokens";
const VERSION: u32 = 1;
/// Préfixe des jetons (repérage dans un fichier de configuration, détection de fuite).
pub const TOKEN_PREFIX: &str = "sdagent_";
const MAX_TOKENS: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredToken {
    id: Uuid,
    name: String,
    /// SHA-256 (hex) du jeton complet.
    hash: String,
    created: DateTime<Utc>,
    last_used: Option<DateTime<Utc>>,
    revoked: Option<DateTime<Utc>>,
    bind_exe: bool,
    bound_exe: Option<String>,
    bound_user: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TokensData {
    tokens: Vec<StoredToken>,
}

/// Vue sans secret d'un jeton.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    pub id: Uuid,
    pub name: String,
    /// 8 premiers caractères hexadécimaux du hachage (journal d'audit).
    pub fingerprint: String,
    pub created: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub bind_exe: bool,
    pub bound_exe: Option<String>,
    pub bound: bool,
}

impl From<&StoredToken> for TokenInfo {
    fn from(t: &StoredToken) -> Self {
        TokenInfo {
            id: t.id,
            name: t.name.clone(),
            fingerprint: t.hash.chars().take(8).collect(),
            created: t.created,
            last_used: t.last_used,
            revoked: t.revoked.is_some(),
            revoked_at: t.revoked,
            bind_exe: t.bind_exe,
            bound_exe: t.bound_exe.clone(),
            bound: t.bound_user.is_some(),
        }
    }
}

/// Jeton créé : la valeur n'est renvoyée qu'ici.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewToken {
    pub info: TokenInfo,
    #[serde(serialize_with = "ser_secret")]
    pub token: Zeroizing<String>,
}

fn ser_secret<S: serde::Serializer>(t: &Zeroizing<String>, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(t.as_str())
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewToken").field("info", &self.info).field("token", &"***").finish()
    }
}

/// Résultat de l'authentification d'un appel.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthOutcome {
    Ok { id: Uuid, name: String, fingerprint: String },
    Unknown,
    Revoked { name: String },
    /// Autre compte ou autre exécutable que ceux relevés au premier usage.
    BindingMismatch { name: String, detail: String },
}

/// Empreinte courte (8 hex) d'un jeton présenté, pour l'audit des refus.
pub fn fingerprint(token: &str) -> String {
    super::sha256_hex(token.as_bytes()).chars().take(8).collect()
}

fn same_exe(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Sérialise, dans tout le processus, chaque lecture-modification-écriture du fichier des jetons
/// (authentification d'un appel, création, révocation) : une révocation ne peut pas être écrasée
/// par l'enregistrement concurrent de la « dernière utilisation » d'un appel en cours.
static TOKENS_LOCK: Mutex<()> = Mutex::new(());

/// Magasin ouvert. Le verrou de processus est tenu tant que le magasin vit : ne pas le garder
/// pendant une attente (et ne jamais en ouvrir deux à la fois sur le même fil).
pub struct TokenStore {
    path: std::path::PathBuf,
    key: Zeroizing<[u8; 32]>,
    data: TokensData,
    anchors: Arc<dyn Anchors>,
    _guard: MutexGuard<'static, ()>,
}

impl TokenStore {
    /// Absent = aucun jeton ; altéré, illisible, autre clé ou copie plus ancienne (ancre du coffre,
    /// voir [`crate::anchor`]) = erreur.
    pub fn open(dir: &Path, key: &[u8; 32], anchors: Arc<dyn Anchors>) -> Result<Self> {
        let guard = TOKENS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let path = dir.join(TOKENS_FILE);
        let data = match anchor::read_checked(anchors.as_ref(), anchor::AGENT_TOKENS, &path)? {
            Some(b) => {
                let plain = open_with_key(FORMAT, VERSION, &b, key)?;
                serde_json::from_slice(&plain).map_err(|_| CoreError::Invalid("fichier des jetons illisible".into()))?
            }
            None => TokensData::default(),
        };
        Ok(TokenStore { path, key: Zeroizing::new(*key), data, anchors, _guard: guard })
    }

    /// Ouverture pour créer un jeton (mot de passe maître + A2F déjà vérifiés) : un fichier altéré
    /// ou revenu en arrière est remplacé par un magasin vide (tous les anciens jetons deviennent
    /// invalides : sens restrictif). Renvoie aussi vrai si le fichier a été réinitialisé.
    pub fn open_or_reset(dir: &Path, key: &[u8; 32], anchors: Arc<dyn Anchors>) -> Result<(Self, bool)> {
        match Self::open(dir, key, anchors.clone()) {
            Ok(s) => Ok((s, false)),
            Err(CoreError::VaultLocked) => Err(CoreError::VaultLocked),
            Err(_) => {
                let guard = TOKENS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
                let path = dir.join(TOKENS_FILE);
                Ok((TokenStore { path, key: Zeroizing::new(*key), data: TokensData::default(), anchors, _guard: guard }, true))
            }
        }
    }

    pub fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let sealed = seal_with_key(FORMAT, VERSION, &plain, &self.key)?;
        anchor::write(self.anchors.as_ref(), anchor::AGENT_TOKENS, &self.path, &sealed)
    }

    /// Jeton `id` toujours présent et non révoqué (contrôle refait après une approbation).
    pub fn is_active(&self, id: Uuid) -> bool {
        self.data.tokens.iter().any(|t| t.id == id && t.revoked.is_none())
    }

    pub fn list(&self) -> Vec<TokenInfo> {
        self.data.tokens.iter().map(TokenInfo::from).collect()
    }

    /// Crée un jeton (nom : 1 à 64 caractères `A-Z a-z 0-9 . _ -`, unique parmi les jetons actifs).
    pub fn create(&mut self, name: &str, bind_exe: bool) -> Result<NewToken> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
            return Err(CoreError::Invalid("nom de jeton invalide (lettres, chiffres, « . _ - », 64 caractères au plus)".into()));
        }
        if self.data.tokens.iter().any(|t| t.revoked.is_none() && t.name.eq_ignore_ascii_case(name)) {
            return Err(CoreError::Invalid("un jeton actif porte déjà ce nom".into()));
        }
        if self.data.tokens.iter().filter(|t| t.revoked.is_none()).count() >= MAX_TOKENS {
            return Err(CoreError::Invalid("trop de jetons actifs : révoquez-en".into()));
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(raw.as_mut());
        let token = Zeroizing::new(format!("{TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_ref())));
        let stored = StoredToken {
            id: Uuid::new_v4(),
            name: name.to_string(),
            hash: super::sha256_hex(token.as_bytes()),
            created: Utc::now(),
            last_used: None,
            revoked: None,
            bind_exe,
            bound_exe: None,
            bound_user: None,
        };
        let info = TokenInfo::from(&stored);
        self.data.tokens.push(stored);
        self.save()?;
        Ok(NewToken { info, token })
    }

    pub fn revoke(&mut self, id: Uuid) -> Result<TokenInfo> {
        let t = self.data.tokens.iter_mut().find(|t| t.id == id).ok_or_else(|| CoreError::NotFound("jeton".into()))?;
        if t.revoked.is_none() {
            t.revoked = Some(Utc::now());
        }
        let info = TokenInfo::from(&*t);
        self.save()?;
        Ok(info)
    }

    /// Vérifie un jeton présenté et le processus pair. Renvoie aussi `true` si le fichier doit être
    /// réenregistré (liaison relevée, dernière utilisation).
    pub fn authenticate(&mut self, presented: &str, peer: &PeerInfo, now: DateTime<Utc>) -> (AuthOutcome, bool) {
        if !presented.starts_with(TOKEN_PREFIX) || presented.len() > 128 {
            return (AuthOutcome::Unknown, false);
        }
        let h = super::sha256_hex(presented.as_bytes());
        let Some(t) = self.data.tokens.iter_mut().find(|t| super::ct_eq(t.hash.as_bytes(), h.as_bytes())) else {
            return (AuthOutcome::Unknown, false);
        };
        if t.revoked.is_some() {
            return (AuthOutcome::Revoked { name: t.name.clone() }, false);
        }
        let mut dirty = false;
        let user = peer.user.clone();
        let exe = peer.exe.as_ref().map(|p| p.to_string_lossy().into_owned());
        match (&t.bound_user, &user) {
            (Some(b), Some(u)) if b != u => {
                return (AuthOutcome::BindingMismatch { name: t.name.clone(), detail: "autre compte système".into() }, false);
            }
            (Some(_), None) => {
                return (AuthOutcome::BindingMismatch { name: t.name.clone(), detail: "compte du processus inconnu".into() }, false);
            }
            (None, u) => {
                t.bound_user = Some(u.clone().unwrap_or_default());
                dirty = true;
            }
            _ => {}
        }
        if t.bind_exe {
            match (&t.bound_exe, &exe) {
                (_, None) => {
                    return (AuthOutcome::BindingMismatch { name: t.name.clone(), detail: "exécutable du processus inconnu".into() }, false);
                }
                (Some(b), Some(e)) if !same_exe(b, e) => {
                    return (AuthOutcome::BindingMismatch { name: t.name.clone(), detail: format!("exécutable différent : {}", super::short(e, 260)) }, false);
                }
                (None, Some(e)) => {
                    t.bound_exe = Some(e.clone());
                    dirty = true;
                }
                _ => {}
            }
        }
        // Dernière utilisation : enregistrée au plus une fois par minute.
        if t.last_used.is_none_or(|l| now - l > chrono::Duration::seconds(60)) {
            t.last_used = Some(now);
            dirty = true;
        }
        (AuthOutcome::Ok { id: t.id, name: t.name.clone(), fingerprint: t.hash.chars().take(8).collect() }, dirty)
    }
}
