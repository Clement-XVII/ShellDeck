use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};

pub type Result<T> = std::result::Result<T, CoreError>;

/// Erreur métier, sérialisée vers l'UI sous la forme `{ kind, message, detail }`
/// pour que le frontend puisse réagir finement (alerte clé d'hôte, invite de mot de passe…).
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("Le coffre est verrouillé")]
    VaultLocked,
    #[error("Aucun coffre n'existe encore")]
    VaultMissing,
    #[error("Un coffre existe déjà")]
    VaultExists,
    #[error("Mot de passe maître incorrect ou coffre corrompu")]
    BadPassword,
    #[error("Ressaisissez le mot de passe maître")]
    ReauthRequired,
    #[error("Clé d'hôte inconnue pour {host}")]
    UnknownHostKey {
        host: String,
        algorithm: String,
        fingerprint: String,
    },
    #[error("ALERTE SÉCURITÉ : la clé d'hôte de {host} a changé (attaque MITM possible)")]
    HostKeyChanged {
        host: String,
        algorithm: String,
        old_fingerprint: String,
        new_fingerprint: String,
    },
    #[error("Authentification refusée par {host}")]
    AuthFailed { host: String, tried: Vec<String> },
    #[error("Introuvable : {0}")]
    NotFound(String),
    #[error("Entrée invalide : {0}")]
    Invalid(String),
    #[error("Erreur d'E/S : {0}")]
    Io(String),
    #[error("Connexion impossible : {0}")]
    Connect(String),
    #[error("Erreur SSH : {0}")]
    Ssh(String),
    #[error("Erreur SFTP : {0}")]
    Sftp(String),
    #[error("{0}")]
    Other(String),
}

impl CoreError {
    pub fn kind(&self) -> &'static str {
        match self {
            CoreError::VaultLocked => "vaultLocked",
            CoreError::VaultMissing => "vaultMissing",
            CoreError::VaultExists => "vaultExists",
            CoreError::BadPassword => "badPassword",
            CoreError::ReauthRequired => "reauthRequired",
            CoreError::UnknownHostKey { .. } => "unknownHostKey",
            CoreError::HostKeyChanged { .. } => "hostKeyChanged",
            CoreError::AuthFailed { .. } => "authFailed",
            CoreError::NotFound(_) => "notFound",
            CoreError::Invalid(_) => "invalid",
            CoreError::Io(_) => "io",
            CoreError::Connect(_) => "connect",
            CoreError::Ssh(_) => "ssh",
            CoreError::Sftp(_) => "sftp",
            CoreError::Other(_) => "other",
        }
    }

    fn detail(&self) -> Value {
        match self {
            CoreError::UnknownHostKey {
                host,
                algorithm,
                fingerprint,
            } => json!({ "host": host, "algorithm": algorithm, "fingerprint": fingerprint }),
            CoreError::HostKeyChanged {
                host,
                algorithm,
                old_fingerprint,
                new_fingerprint,
            } => json!({
                "host": host,
                "algorithm": algorithm,
                "oldFingerprint": old_fingerprint,
                "newFingerprint": new_fingerprint
            }),
            CoreError::AuthFailed { host, tried } => json!({ "host": host, "tried": tried }),
            _ => Value::Null,
        }
    }
}

impl Serialize for CoreError {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("CoreError", 3)?;
        st.serialize_field("kind", self.kind())?;
        st.serialize_field("message", &self.to_string())?;
        st.serialize_field("detail", &self.detail())?;
        st.end()
    }
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        CoreError::Io(e.to_string())
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(e: serde_json::Error) -> Self {
        CoreError::Io(format!("JSON : {e}"))
    }
}

impl From<russh::Error> for CoreError {
    fn from(e: russh::Error) -> Self {
        CoreError::Ssh(e.to_string())
    }
}

impl From<russh_sftp::client::error::Error> for CoreError {
    fn from(e: russh_sftp::client::error::Error) -> Self {
        CoreError::Sftp(e.to_string())
    }
}
