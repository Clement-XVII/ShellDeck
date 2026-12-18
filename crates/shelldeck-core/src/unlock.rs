//! Déverrouillage non interactif du coffre pour la CLI planifiée (F17).
//!
//! Le mot de passe maître n'est **jamais** stocké en clair : sous Windows il est chiffré par DPAPI
//! (portée « utilisateur courant », entropie propre à ShellDeck). Seul le même compte Windows, sur le
//! même poste, peut le relire. Ailleurs, la CLI demande le mot de passe à l'invite.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

#[cfg(windows)]
const ENTROPY: &[u8] = b"ShellDeck CLI unlock v1";

pub fn blob_path(data_dir: &Path) -> PathBuf {
    data_dir.join("cli-unlock.dpapi")
}

/// Mémorise le mot de passe (chiffré DPAPI) après avoir vérifié qu'il ouvre le coffre.
pub fn store(data_dir: &Path, password: &str) -> Result<()> {
    let blob = protect(password.as_bytes())?;
    let p = blob_path(data_dir);
    crate::fsutil::atomic_write(&p, &blob)?;
    crate::fsutil::restrict_to_owner(&p);
    Ok(())
}

pub fn load(data_dir: &Path) -> Result<Option<Zeroizing<String>>> {
    let p = blob_path(data_dir);
    if !p.exists() {
        return Ok(None);
    }
    let blob = std::fs::read(&p)?;
    let clear = Zeroizing::new(unprotect(&blob)?);
    let s = String::from_utf8(clear.to_vec()).map_err(|_| CoreError::Invalid("mot de passe mémorisé illisible".into()))?;
    Ok(Some(Zeroizing::new(s)))
}

pub fn remove(data_dir: &Path) -> Result<bool> {
    let p = blob_path(data_dir);
    if p.exists() {
        std::fs::remove_file(p)?;
        return Ok(true);
    }
    Ok(false)
}

/// Vrai si l'application exige un second facteur au déverrouillage du coffre (réglage
/// `require2faUnlock` de `security.json`, géré par l'application). Fichier illisible : vrai
/// (échec fermé). Dans ce cas la CLI refuse le mot de passe mémorisé et demande un code TOTP ou
/// de secours à l'invite.
pub fn second_factor_required(data_dir: &Path) -> bool {
    match std::fs::read(data_dir.join("security.json")) {
        Ok(b) => serde_json::from_slice::<serde_json::Value>(&b)
            .map(|v| v.get("require2faUnlock").and_then(|x| x.as_bool()).unwrap_or(false))
            .unwrap_or(true),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Vérifie un code TOTP ou de secours pour le déverrouillage du coffre (CLI). Coffre ouvert requis
/// (le magasin des facteurs est scellé par une sous-clé du coffre). Les échecs suivent le verrou
/// du magasin (5 codes faux ⇒ 5 minutes).
pub fn verify_unlock_code(vault: &mut crate::vault::Vault, data_dir: &Path, code: &str) -> Result<()> {
    use crate::factors::KEY_PURPOSE;
    let key = vault.derive_subkey(KEY_PURPOSE)?;
    crate::anchor::with_vault(vault, |anchors| verify_code(data_dir, &key, anchors, code))
}

fn verify_code(data_dir: &Path, key: &[u8; 32], anchors: std::sync::Arc<dyn crate::anchor::Anchors>, code: &str) -> Result<()> {
    use crate::factors::{Challenge, FactorResponse, FactorStore, CHALLENGE_TTL_SECS};
    let mut store = FactorStore::open(data_dir, key, anchors)?;
    let code = code.trim();
    // TOTP : 6 à 8 chiffres ; code de secours : 10 caractères (XXXXX-XXXXX).
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let resp = if digits.len() <= 8 && digits.chars().all(|c| c.is_ascii_digit()) {
        FactorResponse::Totp { code: code.to_string() }
    } else {
        FactorResponse::Backup { code: code.to_string() }
    };
    let ch = Challenge::new("vault-unlock-cli", b"cli", CHALLENGE_TTL_SECS);
    store.verify(&resp, &ch)?;
    Ok(())
}

#[cfg(windows)]
fn call(input: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let data_in = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: ENTROPY.len() as u32, pbData: ENTROPY.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY : tampons valides pendant l'appel ; la sortie est allouée par Windows et libérée par LocalFree.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(&data_in, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&data_in, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        return Err(CoreError::Other(format!(
            "DPAPI : {} (mot de passe mémorisé par un autre compte Windows ou sur un autre poste ?)",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY : `out` décrit un tampon de `cbData` octets alloué par Windows.
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe {
        LocalFree(out.pbData as _);
    }
    Ok(v)
}

#[cfg(windows)]
fn protect(b: &[u8]) -> Result<Vec<u8>> {
    call(b, true)
}
#[cfg(windows)]
fn unprotect(b: &[u8]) -> Result<Vec<u8>> {
    call(b, false)
}

#[cfg(not(windows))]
fn protect(_: &[u8]) -> Result<Vec<u8>> {
    Err(CoreError::Invalid("mémorisation DPAPI disponible sous Windows uniquement : utilisez --vault-prompt".into()))
}
#[cfg(not(windows))]
fn unprotect(_: &[u8]) -> Result<Vec<u8>> {
    Err(CoreError::Invalid("mémorisation DPAPI disponible sous Windows uniquement".into()))
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn dpapi_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        super::store(dir.path(), "maître ü 123").unwrap();
        let raw = std::fs::read(super::blob_path(dir.path())).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("maître"), "jamais en clair");
        assert_eq!(super::load(dir.path()).unwrap().unwrap().as_str(), "maître ü 123");
        assert!(super::remove(dir.path()).unwrap());
        assert!(super::load(dir.path()).unwrap().is_none());
    }
}

#[cfg(test)]
mod gate_tests {
    #[test]
    fn second_factor_flag_fails_closed() {
        let dir = std::env::temp_dir().join(format!("shelldeck-unlock-gate-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!super::second_factor_required(&dir), "absent = non exigé");
        std::fs::write(dir.join("security.json"), br#"{"idleMinutes":5}"#).unwrap();
        assert!(!super::second_factor_required(&dir));
        std::fs::write(dir.join("security.json"), br#"{"require2faUnlock":true}"#).unwrap();
        assert!(super::second_factor_required(&dir));
        std::fs::write(dir.join("security.json"), b"{corrompu").unwrap();
        assert!(super::second_factor_required(&dir), "illisible = exigé");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
