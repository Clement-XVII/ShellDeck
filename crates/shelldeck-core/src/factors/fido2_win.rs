//! FIDO2 sous Windows : API WebAuthn native (`webauthn.dll`, Windows 10 1903+), seule voie sans
//! élévation (Windows réserve l'accès HID brut aux clés FIDO aux administrateurs). La DLL est
//! chargée dynamiquement depuis System32 : son absence rend simplement FIDO2 indisponible.
//!
//! Non testé sur matériel dans l'intégration continue : compilé, et la vérification des réponses
//! (données d'authentificateur, signatures) est couverte par les tests de `webauthn`.

use std::sync::OnceLock;

use windows_sys::core::{HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Networking::WindowsWebServices::*;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

use super::platform::{Assertion, GetAssertionRequest, MakeCredentialRequest};
use super::webauthn::{parse_registration, Registration, COSE_EDDSA, COSE_ES256};
use crate::error::{CoreError, Result};

type GetVersionFn = unsafe extern "system" fn() -> u32;
type MakeFn = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type GetFn = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAttFn = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertFn = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type ErrNameFn = unsafe extern "system" fn(HRESULT) -> PCWSTR;
/// Pointeur renvoyé par GetProcAddress.
type RawProc = unsafe extern "system" fn() -> isize;

struct Api {
    make: MakeFn,
    get: GetFn,
    free_att: FreeAttFn,
    free_assert: FreeAssertFn,
    err_name: Option<ErrNameFn>,
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let name = wide("webauthn.dll");
        // SAFETY : chargement depuis System32 uniquement ; les pointeurs de fonction sont
        // convertis vers les signatures documentées de webauthn.h. La DLL n'est jamais libérée.
        unsafe {
            let h = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if h.is_null() {
                return None;
            }
            let sym = |s: &[u8]| GetProcAddress(h, s.as_ptr());
            let version = std::mem::transmute::<RawProc, GetVersionFn>(sym(b"WebAuthNGetApiVersionNumber\0")?);
            if version() < WEBAUTHN_API_VERSION_1 {
                return None;
            }
            Some(Api {
                make: std::mem::transmute::<RawProc, MakeFn>(sym(b"WebAuthNAuthenticatorMakeCredential\0")?),
                get: std::mem::transmute::<RawProc, GetFn>(sym(b"WebAuthNAuthenticatorGetAssertion\0")?),
                free_att: std::mem::transmute::<RawProc, FreeAttFn>(sym(b"WebAuthNFreeCredentialAttestation\0")?),
                free_assert: std::mem::transmute::<RawProc, FreeAssertFn>(sym(b"WebAuthNFreeAssertion\0")?),
                err_name: sym(b"WebAuthNGetErrorName\0").map(|f| std::mem::transmute::<RawProc, ErrNameFn>(f)),
            })
        }
    })
    .as_ref()
}

pub fn available() -> bool {
    api().is_some()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn owner(hwnd: isize) -> HWND {
    if hwnd != 0 {
        hwnd as HWND
    } else {
        // SAFETY : sans effet de bord.
        unsafe { GetForegroundWindow() }
    }
}

fn error(api: &Api, hr: HRESULT) -> CoreError {
    let code = hr as u32;
    let msg = match code {
        0x8007_04C7 | 0x8009_0036 => "opération annulée".to_string(),
        0x8009_000F => "cette clé est déjà enrôlée".to_string(),
        0x8009_0011 | 0x8009_0029 => "clé inconnue : présentez la clé enrôlée".to_string(),
        0x8007_05B4 => "délai dépassé".to_string(),
        _ => {
            let name = api
                .err_name
                .map(|f| {
                    // SAFETY : chaîne statique renvoyée par la DLL, terminée par un zéro.
                    unsafe {
                        let p = f(hr);
                        if p.is_null() {
                            return String::new();
                        }
                        let len = (0..256).take_while(|i| *p.add(*i) != 0).count();
                        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
                    }
                })
                .unwrap_or_default();
            format!("erreur WebAuthn 0x{code:08X} {name}").trim().to_string()
        }
    };
    CoreError::Other(format!("Clé FIDO2 : {msg}"))
}

fn credential_list(ids: &mut [Vec<u8>]) -> Vec<WEBAUTHN_CREDENTIAL> {
    ids.iter_mut()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect()
}

/// Exigence de vérification de l'utilisateur : « exigée » (PIN de la clé) ou « déconseillée »
/// (toucher seul). Le drapeau UV des données d'authentificateur est contrôlé par l'appelant.
fn uv_requirement(required: bool) -> u32 {
    if required {
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
    } else {
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
    }
}

pub fn make_credential(hwnd: isize, req: &MakeCredentialRequest) -> Result<Registration> {
    let api = api().ok_or_else(|| CoreError::Other("WebAuthn indisponible sur ce poste (Windows 10 1903 ou plus récent requis)".into()))?;
    let rp_id = wide(&req.rp_id);
    let rp_name = wide("ShellDeck");
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: rp_id.as_ptr(),
        pwszName: rp_name.as_ptr(),
        pwszIcon: std::ptr::null(),
    };
    let mut user_id = req.user_id.clone();
    let user_name = wide(&req.user_name);
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: user_id.len() as u32,
        pbId: user_id.as_mut_ptr(),
        pwszName: user_name.as_ptr(),
        pwszIcon: std::ptr::null(),
        pwszDisplayName: user_name.as_ptr(),
    };
    let mut params = [COSE_ES256, COSE_EDDSA].map(|alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: alg,
    });
    let cose = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: params.len() as u32, pCredentialParameters: params.as_mut_ptr() };
    let mut cdj = req.client_data_json.clone();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: cdj.len() as u32,
        pbClientDataJSON: cdj.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut exclude_ids = req.exclude.clone();
    let mut exclude = credential_list(&mut exclude_ids);
    // Version 1 des options : lue par toutes les versions de webauthn.dll. En v1, la liste de
    // credentials sert d'exclusion.
    let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_1,
        dwTimeoutMilliseconds: 60_000,
        CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: exclude.len() as u32, pCredentials: exclude.as_mut_ptr() },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        bRequireResidentKey: 0,
        dwUserVerificationRequirement: uv_requirement(req.user_verification),
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
    // SAFETY : toutes les structures et tampons vivent jusqu'au retour ; le résultat est copié
    // puis libéré par la fonction dédiée.
    let auth_data = unsafe {
        let hr = (api.make)(owner(hwnd), &rp, &user, &cose, &client, &opts, &mut out);
        if hr < 0 || out.is_null() {
            return Err(error(api, hr));
        }
        let a = &*out;
        let data = if a.pbAuthenticatorData.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(a.pbAuthenticatorData, a.cbAuthenticatorData as usize).to_vec()
        };
        (api.free_att)(out);
        data
    };
    parse_registration(&auth_data)
}

pub fn get_assertion(hwnd: isize, req: &GetAssertionRequest) -> Result<Assertion> {
    let api = api().ok_or_else(|| CoreError::Other("WebAuthn indisponible sur ce poste".into()))?;
    let rp_id = wide(&req.rp_id);
    let mut cdj = req.client_data_json.clone();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: cdj.len() as u32,
        pbClientDataJSON: cdj.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut allow_ids = req.allow.clone();
    let mut allow = credential_list(&mut allow_ids);
    let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1,
        dwTimeoutMilliseconds: 60_000,
        CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: allow.len() as u32, pCredentials: allow.as_mut_ptr() },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: uv_requirement(req.user_verification),
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    // SAFETY : comme ci-dessus.
    unsafe {
        let hr = (api.get)(owner(hwnd), rp_id.as_ptr(), &client, &opts, &mut out);
        if hr < 0 || out.is_null() {
            return Err(error(api, hr));
        }
        let a = &*out;
        let copy = |p: *mut u8, n: u32| if p.is_null() { Vec::new() } else { std::slice::from_raw_parts(p, n as usize).to_vec() };
        let res = Assertion {
            authenticator_data: copy(a.pbAuthenticatorData, a.cbAuthenticatorData),
            signature: copy(a.pbSignature, a.cbSignature),
            device: None,
        };
        (api.free_assert)(out);
        Ok(res)
    }
}
