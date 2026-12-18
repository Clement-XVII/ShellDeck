//! Commandes de la double authentification (A2F) : facteurs TOTP, codes de secours, clés FIDO2,
//! Windows Hello (`shelldeck_core::factors`).
//!
//! * Le fichier des facteurs est scellé par une sous-clé du coffre : coffre déverrouillé requis.
//! * Ajouter, régénérer ou retirer un facteur exige la ressaisie du mot de passe maître ET, si un
//!   facteur est déjà enrôlé, une vérification par un facteur existant (autre que celui retiré) :
//!   une session laissée ouverte ne suffit pas à s'enrôler son propre facteur.
//! * Les dialogues système (toucher de la clé, Windows Hello) bloquent : ils tournent sur un fil
//!   dédié, jamais sur celui de l'interface. Un seul à la fois (verrou global).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use shelldeck_core::factors::{
    self, Challenge, FactorInfo, FactorResponse, FactorStore, KeyPresence, TotpEnrollment, Verified, CHALLENGE_TTL_SECS,
    KEY_PURPOSE,
};
use shelldeck_core::vault::Vault;
use shelldeck_core::CoreError;
use tauri::{AppHandle, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AppState, CmdResult};

/// Sérialise les opérations sur le fichier des facteurs (lecture-modification-écriture) et les
/// dialogues système.
static STORE_LOCK: Mutex<()> = Mutex::new(());

/// HWND de la fenêtre principale (parent des dialogues WebAuthn), 0 si inconnu.
pub(crate) fn parent_window(app: &AppHandle) -> isize {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window("main").and_then(|w| w.hwnd().ok()).map(|h| h.0 as isize).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        0
    }
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> CmdResult<T> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| CoreError::Other(e.to_string()))?
}

/// Ouvre le magasin avec la sous-clé d'un coffre donné, hors de `AppState.vault` (déverrouillage
/// en attente du second facteur). Synchrone : à appeler sur un fil bloquant.
pub(crate) fn with_store_of<T>(
    vault: &mut Vault,
    dir: &std::path::Path,
    hwnd: isize,
    f: impl FnOnce(&mut FactorStore) -> CmdResult<T>,
) -> CmdResult<T> {
    let key = vault.derive_subkey(KEY_PURPOSE)?;
    let _g = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Ancres anti-retour arrière lues dans ce coffre (pas encore installé dans `AppState`).
    shelldeck_core::anchor::with_vault(vault, |anchors| {
        let mut store = FactorStore::open(dir, &key, anchors)?;
        drop(key);
        store.set_parent_window(hwnd);
        f(&mut store)
    })
}

/// Ouvre le magasin (sous-clé dérivée du coffre) et exécute `f` sur un fil bloquant.
pub(crate) async fn with_store<T: Send + 'static>(
    app: &AppHandle,
    state: &AppState,
    f: impl FnOnce(&mut FactorStore, &Arc<Mutex<Vault>>) -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    let vault = state.vault.clone();
    let dir: PathBuf = state.data_dir.clone();
    let hwnd = parent_window(app);
    blocking(move || {
        let key = vault.lock().unwrap().derive_subkey(KEY_PURPOSE)?;
        let _g = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = FactorStore::open(&dir, &key, vault.clone())?;
        drop(key);
        store.set_parent_window(hwnd);
        f(&mut store, &vault)
    })
    .await
}

/// Mot de passe maître + (si un facteur existe) vérification par un facteur autre que `except`.
fn authorize(
    store: &mut FactorStore,
    vault: &Arc<Mutex<Vault>>,
    master: &str,
    proof: Option<&FactorResponse>,
    purpose: &str,
    except: Option<Uuid>,
) -> CmdResult<Option<Verified>> {
    vault.lock().unwrap().verify_master(master)?;
    let others = store.list().into_iter().filter(|f| Some(f.id) != except).count();
    if others == 0 {
        return Ok(None);
    }
    let Some(proof) = proof else {
        return Err(CoreError::Invalid("vérification par un facteur déjà enrôlé requise".into()));
    };
    let ch = Challenge::new(purpose, purpose.as_bytes(), CHALLENGE_TTL_SECS);
    let v = store.verify(proof, &ch)?;
    if Some(v.factor_id) == except {
        return Err(CoreError::Invalid("le facteur retiré ne peut pas confirmer son propre retrait".into()));
    }
    Ok(Some(v))
}

fn audit(state: &AppState, target: &str, detail: &str) {
    state.audit.log("a2f", target, detail);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Availability {
    hello: bool,
    fido2: bool,
    /// « PIN de la clé exigé » (vérification de l'utilisateur) disponible : Windows seulement.
    fido2_uv: bool,
    /// Clés FIDO USB branchées.
    devices: Vec<KeyPresence>,
    /// Fin du verrou après trop d'échecs (codes TOTP / de secours), si actif.
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
}

#[tauri::command]
pub async fn factors_list(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Vec<FactorInfo>> {
    with_store(&app, &state, |s, _| Ok(s.list())).await
}

#[tauri::command]
pub async fn factors_availability(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Availability> {
    let locked_until = with_store(&app, &state, |s, _| Ok(s.locked_until())).await.ok().flatten();
    // Interrogations du système (WinRT, chargement de webauthn.dll) : fil bloquant.
    blocking(move || {
        Ok(Availability {
            hello: factors::hello_available(),
            fido2: factors::fido2_available(),
            fido2_uv: factors::fido2_uv_supported(),
            devices: factors::fido_devices(),
            locked_until,
        })
    })
    .await
}

#[tauri::command]
pub async fn factors_totp_begin(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<TotpEnrollment> {
    let master = Zeroizing::new(master);
    let r = with_store(&app, &state, move |s, v| {
        authorize(s, v, &master, proof.as_ref(), "factor-add", None)?;
        s.totp_begin(&label)
    })
    .await;
    if r.is_err() {
        audit(&state, "totp", "enrôlement refusé");
    }
    r
}

#[tauri::command]
pub async fn factors_totp_confirm(app: AppHandle, state: State<'_, AppState>, id: Uuid, code: String) -> CmdResult<FactorInfo> {
    let code = Zeroizing::new(code);
    let info = with_store(&app, &state, move |s, _| s.totp_confirm(id, &code)).await?;
    audit(&state, &info.label, "facteur TOTP enrôlé");
    Ok(info)
}

#[tauri::command]
pub async fn factors_backup_generate(
    app: AppHandle,
    state: State<'_, AppState>,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<Vec<String>> {
    let master = Zeroizing::new(master);
    let r = with_store(&app, &state, move |s, v| {
        authorize(s, v, &master, proof.as_ref(), "factor-add", None)?;
        s.backup_generate()
    })
    .await;
    audit(&state, "codes de secours", if r.is_ok() { "10 codes générés" } else { "génération refusée" });
    r
}

#[tauri::command]
pub async fn factors_fido2_enroll(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
    master: String,
    proof: Option<FactorResponse>,
    user_verification: Option<bool>,
) -> CmdResult<FactorInfo> {
    let master = Zeroizing::new(master);
    // « PIN de la clé exigé » : activé par défaut là où il est possible (Windows).
    let uv = user_verification.unwrap_or(factors::fido2_uv_supported());
    let r = with_store(&app, &state, move |s, v| {
        authorize(s, v, &master, proof.as_ref(), "factor-add", None)?;
        s.fido2_enroll(&label, uv)
    })
    .await;
    match &r {
        Ok(i) => audit(&state, &i.label, "clé FIDO2 enrôlée"),
        Err(_) => audit(&state, "fido2", "enrôlement refusé ou annulé"),
    }
    r
}

/// Associe le périphérique USB d'une clé FIDO2 quand plusieurs clés étaient branchées à
/// l'enrôlement. Seulement si aucun n'est encore associé (sinon : retirer et ré-enrôler).
#[tauri::command]
pub async fn factors_fido2_bind(app: AppHandle, state: State<'_, AppState>, id: Uuid, device: KeyPresence) -> CmdResult<FactorInfo> {
    let info = with_store(&app, &state, move |s, _| {
        let cur = s.get(id).ok_or_else(|| CoreError::NotFound("facteur".into()))?;
        if cur.device.is_some() {
            return Err(CoreError::Invalid("une clé USB est déjà associée à ce facteur".into()));
        }
        if !factors::fido_devices().iter().any(|d| d.matches(&device)) {
            return Err(CoreError::Invalid("cette clé n'est plus branchée".into()));
        }
        s.fido2_bind_device(id, Some(device))
    })
    .await?;
    audit(&state, &info.label, "clé USB associée");
    Ok(info)
}

#[tauri::command]
pub async fn factors_hello_enroll(
    app: AppHandle,
    state: State<'_, AppState>,
    label: String,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<FactorInfo> {
    let master = Zeroizing::new(master);
    let r = with_store(&app, &state, move |s, v| {
        authorize(s, v, &master, proof.as_ref(), "factor-add", None)?;
        s.hello_enroll(&label)
    })
    .await;
    match &r {
        Ok(i) => audit(&state, &i.label, "Windows Hello enrôlé"),
        Err(_) => audit(&state, "hello", "enrôlement refusé ou annulé"),
    }
    r
}

#[tauri::command]
pub async fn factors_remove(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Uuid,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<()> {
    let master = Zeroizing::new(master);
    let r = with_store(&app, &state, move |s, v| {
        let label = s.get(id).map(|f| f.label).ok_or_else(|| CoreError::NotFound("facteur".into()))?;
        authorize(s, v, &master, proof.as_ref(), "factor-remove", Some(id))?;
        s.remove(id)?;
        Ok(label)
    })
    .await;
    match &r {
        Ok(label) => audit(&state, label, "facteur retiré"),
        Err(_) => audit(&state, &id.to_string(), "retrait de facteur refusé"),
    }
    r.map(|_| ())
}

/// Vérifie une preuve pour un défi construit ici (usage + empreinte du contenu affiché).
/// Utilisable par les autres modules (pont agent) avec leurs propres défis.
pub(crate) async fn verify_challenge(app: &AppHandle, state: &AppState, ch: Challenge, resp: FactorResponse) -> CmdResult<Verified> {
    let purpose = ch.purpose.clone();
    let r = with_store(app, state, move |s, _| s.verify(&resp, &ch)).await;
    match &r {
        Ok(v) => audit(state, &purpose, &format!("approbation A2F ({})", v.kind.as_str())),
        Err(_) => audit(state, &purpose, "approbation A2F refusée"),
    }
    r
}

/// Approbation générique : `payload_digest_hex` = SHA-256 (hex) du contenu affiché à l'écran.
#[tauri::command]
pub async fn factors_verify(
    app: AppHandle,
    state: State<'_, AppState>,
    purpose: String,
    payload_digest_hex: String,
    response: FactorResponse,
) -> CmdResult<Verified> {
    let digest = decode_hex(&payload_digest_hex).filter(|d| d.len() == 32).ok_or_else(|| CoreError::Invalid("empreinte invalide".into()))?;
    if purpose.trim().is_empty() || purpose.len() > 64 {
        return Err(CoreError::Invalid("usage invalide".into()));
    }
    let ch = Challenge::new(&purpose, &digest, CHALLENGE_TTL_SECS);
    verify_challenge(&app, &state, ch, response).await
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn hex() {
        assert_eq!(super::decode_hex("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(super::decode_hex("0"), None);
        assert_eq!(super::decode_hex("zz"), None);
    }
}
