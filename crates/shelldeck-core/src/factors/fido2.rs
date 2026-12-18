//! Transport FIDO selon la plateforme : WebAuthn natif (Windows), U2F sur hidraw (Linux),
//! indisponible ailleurs.

#[cfg(windows)]
pub use super::fido2_win::{available, get_assertion, make_credential};

#[cfg(target_os = "linux")]
pub use super::fido2_linux::{available, get_assertion, make_credential};

#[cfg(not(any(windows, target_os = "linux")))]
mod unsupported {
    use super::super::platform::{Assertion, GetAssertionRequest, MakeCredentialRequest};
    use super::super::webauthn::Registration;
    use crate::error::{CoreError, Result};

    pub fn available() -> bool {
        false
    }
    pub fn make_credential(_: &MakeCredentialRequest) -> Result<Registration> {
        Err(CoreError::Other("Clés FIDO2 non prises en charge sur ce système".into()))
    }
    pub fn get_assertion(_: &GetAssertionRequest) -> Result<Assertion> {
        Err(CoreError::Other("Clés FIDO2 non prises en charge sur ce système".into()))
    }
}
#[cfg(not(any(windows, target_os = "linux")))]
pub use unsupported::{available, get_assertion, make_credential};
