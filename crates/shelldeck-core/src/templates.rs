//! Bibliothèque de modèles partageable par fichier **signé** (F13) : signature SSH (format
//! `ssh-keygen -Y sign`, espace de noms « shelldeck-templates ») avec une clé du coffre, vérifiée
//! avant import. Un fichier modifié ou non signé est signalé ; l'utilisateur voit l'empreinte du
//! signataire et si elle correspond à une clé de son coffre.

use russh::keys::{HashAlg, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use ssh_key::{LineEnding, SshSig};

use crate::error::{CoreError, Result};

pub const NAMESPACE: &str = "shelldeck-templates";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedFile {
    format: String,
    /// Modèles (JSON canonique signé tel quel).
    payload: String,
    #[serde(default)]
    signer: String,
    #[serde(default)]
    signature: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verified {
    pub templates: serde_json::Value,
    /// Empreinte SHA-256 du signataire (None : fichier non signé).
    pub signer_fingerprint: Option<String>,
    pub signer_key: Option<String>,
}

/// Empreinte SHA-256 de la clé publique associée à une clé privée.
pub fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

/// Fichier signé contenant `templates` (tableau JSON).
pub fn sign(templates: &serde_json::Value, key: &PrivateKey) -> Result<String> {
    let payload = serde_json::to_string(templates)?;
    let sig = key.sign(NAMESPACE, HashAlg::Sha512, payload.as_bytes()).map_err(|e| CoreError::Other(format!("signature : {e}")))?;
    let file = SignedFile {
        format: "shelldeck-templates-signed".into(),
        signer: key.public_key().to_openssh().map_err(|e| CoreError::Other(e.to_string()))?,
        signature: sig.to_pem(LineEnding::LF).map_err(|e| CoreError::Other(e.to_string()))?,
        payload,
    };
    Ok(serde_json::to_string_pretty(&file)?)
}

/// Vérifie un fichier de modèles. Accepte aussi l'ancien format non signé (signalé).
pub fn verify(text: &str) -> Result<Verified> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| CoreError::Invalid("fichier de modèles illisible".into()))?;
    if v.get("format").and_then(|f| f.as_str()) != Some("shelldeck-templates-signed") {
        // Ancien format : { templates: [...] } ou tableau, sans signature.
        let templates = v.get("templates").cloned().unwrap_or(v);
        if !templates.is_array() {
            return Err(CoreError::Invalid("ce fichier ne contient pas de modèles ShellDeck".into()));
        }
        return Ok(Verified { templates, signer_fingerprint: None, signer_key: None });
    }
    let f: SignedFile = serde_json::from_value(v).map_err(|_| CoreError::Invalid("fichier signé illisible".into()))?;
    let key = PublicKey::from_openssh(&f.signer).map_err(|_| CoreError::Invalid("signataire illisible".into()))?;
    let sig = SshSig::from_pem(f.signature.as_bytes()).map_err(|_| CoreError::Invalid("signature illisible".into()))?;
    key.verify(NAMESPACE, f.payload.as_bytes(), &sig)
        .map_err(|_| CoreError::Invalid("SIGNATURE INVALIDE : le fichier a été modifié après sa signature, import refusé".into()))?;
    let templates: serde_json::Value = serde_json::from_str(&f.payload)?;
    if !templates.is_array() {
        return Err(CoreError::Invalid("contenu signé inattendu".into()));
    }
    Ok(Verified { templates, signer_fingerprint: Some(key.fingerprint(HashAlg::Sha256).to_string()), signer_key: Some(f.signer) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_bundles_detect_tampering() {
        let key = PrivateKey::random(&mut rand10::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let t = serde_json::json!([{ "label": "Redémarrer le spouleur", "script": "Restart-Service Spooler" }]);
        let file = sign(&t, &key).unwrap();
        let v = verify(&file).unwrap();
        assert_eq!(v.templates, t);
        assert_eq!(v.signer_fingerprint.unwrap(), key.public_key().fingerprint(HashAlg::Sha256).to_string());
        // Script modifié dans le fichier : rejet.
        let tampered = file.replace("Restart-Service Spooler", "Remove-Item C:\\\\ -Recurse");
        assert!(verify(&tampered).is_err());
        // Ancien format non signé : accepté mais sans signataire.
        let old = verify(r#"{"format":"shelldeck-mass-templates","templates":[{"label":"x","script":"y"}]}"#).unwrap();
        assert!(old.signer_fingerprint.is_none());
    }
}
