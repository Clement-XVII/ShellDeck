//! Accès aux authentificateurs matériels (dialogues système), derrière un trait pour pouvoir
//! tester toute la logique de vérification avec un authentificateur logiciel.

use std::sync::Arc;

use super::webauthn::Registration;
use super::KeyPresence;
use crate::error::Result;

/// Demande d'enrôlement FIDO2.
pub struct MakeCredentialRequest {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    /// Credentials déjà enrôlés (la même clé n'est pas enrôlée deux fois).
    pub exclude: Vec<Vec<u8>>,
    /// Vérification de l'utilisateur (PIN de la clé ou biométrie) exigée.
    pub user_verification: bool,
}

/// Demande d'assertion FIDO2 (toucher de la clé).
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    pub allow: Vec<Vec<u8>>,
    /// Vérification de l'utilisateur (PIN de la clé ou biométrie) exigée.
    pub user_verification: bool,
}

/// Assertion brute : la vérification est faite par l'appelant.
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// Périphérique qui a répondu, si le transport le sait.
    pub device: Option<KeyPresence>,
}

/// Authentificateurs du système. Chaque méthode peut bloquer (dialogue) : à appeler hors du
/// fil de l'interface.
pub trait PlatformAuth: Send + Sync {
    fn fido2_available(&self) -> bool;
    fn fido2_make_credential(&self, req: &MakeCredentialRequest) -> Result<Registration>;
    fn fido2_get_assertion(&self, req: &GetAssertionRequest) -> Result<Assertion>;
    fn hello_available(&self) -> bool;
    /// Crée (ou remplace) la clé Hello `name` ; renvoie sa clé publique (SubjectPublicKeyInfo DER).
    fn hello_create(&self, name: &str) -> Result<Vec<u8>>;
    /// Signe `data` avec la clé Hello `name` (dialogue Hello : biométrie ou PIN).
    fn hello_sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>>;
    fn hello_delete(&self, name: &str);
    fn fido_devices(&self) -> Vec<KeyPresence> {
        super::fido_devices()
    }
}

/// Authentificateurs réels du poste. `parent_window` : HWND (Windows) de la fenêtre qui
/// possède les dialogues, 0 = fenêtre au premier plan.
pub fn system(parent_window: isize) -> Arc<dyn PlatformAuth> {
    Arc::new(System { hwnd: parent_window })
}

struct System {
    #[cfg_attr(not(windows), allow(dead_code))]
    hwnd: isize,
}

impl PlatformAuth for System {
    fn fido2_available(&self) -> bool {
        super::fido2::available()
    }
    fn fido2_make_credential(&self, req: &MakeCredentialRequest) -> Result<Registration> {
        #[cfg(windows)]
        return super::fido2::make_credential(self.hwnd, req);
        #[cfg(not(windows))]
        return super::fido2::make_credential(req);
    }
    fn fido2_get_assertion(&self, req: &GetAssertionRequest) -> Result<Assertion> {
        #[cfg(windows)]
        return super::fido2::get_assertion(self.hwnd, req);
        #[cfg(not(windows))]
        return super::fido2::get_assertion(req);
    }
    fn hello_available(&self) -> bool {
        super::hello::available()
    }
    fn hello_create(&self, name: &str) -> Result<Vec<u8>> {
        super::hello::create(name)
    }
    fn hello_sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>> {
        super::hello::sign(name, data)
    }
    fn hello_delete(&self, name: &str) {
        super::hello::delete(name)
    }
}
