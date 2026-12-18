//! Windows Hello : clé asymétrique non exportable (TPM si présent) créée par
//! `Windows.Security.Credentials.KeyCredentialManager`, protégée par Hello (empreinte, visage ou
//! PIN selon l'appareil : l'API ne permet pas d'imposer la biométrie seule, le PIN Hello reste
//! toujours un repli). ShellDeck signe l'empreinte de la demande et vérifie la signature avec la
//! clé publique enregistrée à l'enrôlement.
//!
//! Fenêtre parente : l'API WinRT n'offre pas d'interop « ForWindow » pour KeyCredentialManager
//! (contrairement à UserConsentVerifier). Le dialogue Hello est donc ramené au premier plan en
//! cherchant sa fenêtre (« Credential Dialog Xaml Host »), comme le font d'autres applications
//! de bureau.
//!
//! Non testé sur matériel dans l'intégration continue : compilé ; la vérification des
//! signatures (SPKI RSA/ECDSA) est couverte par les tests de `webauthn`.

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use windows::core::{Array, HSTRING};
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::Storage::Streams::IBuffer;

    use crate::error::{CoreError, Result};

    fn werr(e: windows::core::Error) -> CoreError {
        CoreError::Other(format!("Windows Hello : erreur 0x{:08X}", e.code().0 as u32))
    }

    fn status_err(s: KeyCredentialStatus) -> CoreError {
        let msg = match s {
            KeyCredentialStatus::UserCanceled => "opération annulée",
            KeyCredentialStatus::NotFound => "clé Hello introuvable (supprimée ou autre compte Windows) : ré-enrôlez",
            KeyCredentialStatus::UserPrefersPassword => "l'utilisateur a choisi le mot de passe",
            KeyCredentialStatus::CredentialAlreadyExists => "la clé existe déjà",
            KeyCredentialStatus::SecurityDeviceLocked => "appareil de sécurité verrouillé (trop d'essais)",
            _ => "échec",
        };
        CoreError::Other(format!("Windows Hello : {msg}"))
    }

    fn bytes(buf: &IBuffer) -> Result<Vec<u8>> {
        let mut a = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(buf, &mut a).map_err(werr)?;
        Ok(a.to_vec())
    }

    /// Ramène le dialogue Hello au premier plan tant que l'opération dure (il s'ouvre souvent
    /// derrière la fenêtre d'une application Win32).
    struct Foreground(Arc<AtomicBool>);
    impl Foreground {
        fn start() -> Self {
            use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, FindWindowW, SetForegroundWindow, ASFW_ANY};
            let stop = Arc::new(AtomicBool::new(false));
            let s = stop.clone();
            // SAFETY : autorise le processus du dialogue à passer au premier plan.
            unsafe { AllowSetForegroundWindow(ASFW_ANY) };
            std::thread::spawn(move || {
                let class: Vec<u16> = "Credential Dialog Xaml Host".encode_utf16().chain(std::iter::once(0)).collect();
                let end = Instant::now() + Duration::from_secs(10);
                while !s.load(Ordering::Relaxed) && Instant::now() < end {
                    // SAFETY : recherche d'une fenêtre par classe, sans effet de bord.
                    let h = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
                    if !h.is_null() {
                        // SAFETY : poignée valide renvoyée par FindWindowW.
                        unsafe { SetForegroundWindow(h) };
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            Foreground(stop)
        }
    }
    impl Drop for Foreground {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }

    pub fn create(name: &str) -> Result<Vec<u8>> {
        let _fg = Foreground::start();
        let r = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name), KeyCredentialCreationOption::ReplaceExisting)
            .and_then(|op| op.join())
            .map_err(werr)?;
        let st = r.Status().map_err(werr)?;
        if st != KeyCredentialStatus::Success {
            return Err(status_err(st));
        }
        let cred = r.Credential().map_err(werr)?;
        // Format par défaut : X.509 SubjectPublicKeyInfo (DER).
        bytes(&cred.RetrievePublicKeyWithDefaultBlobType().map_err(werr)?)
    }

    pub fn sign(name: &str, data: &[u8]) -> Result<Vec<u8>> {
        let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).and_then(|op| op.join()).map_err(werr)?;
        let st = opened.Status().map_err(werr)?;
        if st != KeyCredentialStatus::Success {
            return Err(status_err(st));
        }
        let cred = opened.Credential().map_err(werr)?;
        let buf = CryptographicBuffer::CreateFromByteArray(data).map_err(werr)?;
        let _fg = Foreground::start();
        let r = cred.RequestSignAsync(&buf).and_then(|op| op.join()).map_err(werr)?;
        let st = r.Status().map_err(werr)?;
        if st != KeyCredentialStatus::Success {
            return Err(status_err(st));
        }
        bytes(&r.Result().map_err(werr)?)
    }

    pub fn delete(name: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join());
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::error::{CoreError, Result};

    pub fn available() -> bool {
        false
    }
    pub fn create(_: &str) -> Result<Vec<u8>> {
        Err(CoreError::Other("Windows Hello n'existe que sous Windows".into()))
    }
    pub fn sign(_: &str, _: &[u8]) -> Result<Vec<u8>> {
        Err(CoreError::Other("Windows Hello n'existe que sous Windows".into()))
    }
    pub fn delete(_: &str) {}
}

pub use imp::{available, create, delete, sign};
