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
