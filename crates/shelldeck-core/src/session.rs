//! Abstraction de session interactive indépendante du protocole (SSH aujourd'hui,
//! Telnet / TCP brut / série ensuite) et de l'UI (les évènements passent par un `EventSink`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Serialize;
use tokio::sync::mpsc::UnboundedSender;
use uuid::Uuid;

use crate::error::{CoreError, Result};

pub enum SessionInput {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SessionEvent {
    /// Octets reçus, encodés en base64.
    Data { data: String },
    #[serde(rename_all = "camelCase")]
    Closed {
        reason: Option<String>,
        exit_status: Option<u32>,
    },
    /// Avertissement à afficher sur la session (badge) : algorithmes anciens, connexion sans
    /// authentification SSH…
    Notice { level: String, text: String },
}

impl SessionEvent {
    /// Octets d'un évènement de données (décodage base64).
    pub fn bytes(&self) -> Option<Vec<u8>> {
        match self {
            SessionEvent::Data { data } => B64.decode(data).ok(),
            _ => None,
        }
    }

    pub fn data(bytes: &[u8]) -> Self {
        SessionEvent::Data {
            data: B64.encode(bytes),
        }
    }
}

pub type EventSink = Arc<dyn Fn(SessionEvent) + Send + Sync>;

#[derive(Default)]
pub struct SessionManager {
    sessions: Mutex<HashMap<Uuid, (UnboundedSender<SessionInput>, crate::model::Protocol)>>,
}

impl SessionManager {
    pub fn register(&self, id: Uuid, tx: UnboundedSender<SessionInput>, protocol: crate::model::Protocol) {
        self.sessions.lock().unwrap().insert(id, (tx, protocol));
    }

    /// Protocole de la session (pour refuser par défaut l'envoi de secrets en clair).
    pub fn protocol(&self, id: Uuid) -> Option<crate::model::Protocol> {
        self.sessions.lock().unwrap().get(&id).map(|(_, p)| *p)
    }

    pub fn remove(&self, id: Uuid) {
        self.sessions.lock().unwrap().remove(&id);
    }

    pub fn send(&self, id: Uuid, input: SessionInput) -> Result<()> {
        let map = self.sessions.lock().unwrap();
        let (tx, _) = map
            .get(&id)
            .ok_or_else(|| CoreError::NotFound(format!("session {id}")))?;
        tx.send(input)
            .map_err(|_| CoreError::Other("session terminée".into()))
    }

    pub fn close_all(&self) {
        for (tx, _) in self.sessions.lock().unwrap().values() {
            let _ = tx.send(SessionInput::Close);
        }
    }
}
