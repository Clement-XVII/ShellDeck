//! Manipulation des clés SSH (import OpenSSH/PEM, génération, empreintes).

use russh::keys::ssh_key::LineEnding;
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey};

use crate::error::{CoreError, Result};
use crate::vault::Secret;

pub struct KeyInfo {
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key: String,
    pub comment: String,
}

impl KeyInfo {
    pub fn default_name(&self) -> String {
        if self.comment.is_empty() {
            format!("{} {}", self.algorithm, &self.fingerprint[..self.fingerprint.len().min(20)])
        } else {
            self.comment.clone()
        }
    }
}

/// Décode une clé privée OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`) ou PEM
/// (RSA/PKCS#8), chiffrée ou non.
pub fn decode(pem: &str, passphrase: Option<&Secret>) -> Result<PrivateKey> {
    decode_secret_key(pem.trim(), passphrase.map(Secret::expose)).map_err(|e| {
        let msg = e.to_string();
        if passphrase.is_none() && msg.to_lowercase().contains("encrypt") {
            CoreError::Invalid("cette clé est protégée par une passphrase : renseignez-la".into())
        } else {
            CoreError::Invalid(format!("clé privée illisible ou passphrase incorrecte ({msg})"))
        }
    })
}

pub fn describe(key: &PrivateKey) -> Result<KeyInfo> {
    let public = key.public_key();
    Ok(KeyInfo {
        algorithm: public.algorithm().as_str().to_string(),
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        public_key: public
            .to_openssh()
            .map_err(|e| CoreError::Other(format!("encodage clé publique : {e}")))?,
        comment: key.comment().to_string(),
    })
}

pub fn generate_ed25519(comment: &str) -> Result<Secret> {
    let mut rng = rand10::rng();
    let mut key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .map_err(|e| CoreError::Other(format!("génération de clé : {e}")))?;
    key.set_comment(comment);
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| CoreError::Other(format!("encodage clé : {e}")))?;
    Ok(Secret::new(pem.to_string()))
}
