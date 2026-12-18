//! Double authentification au déverrouillage du coffre (décision 9) et déverrouillage de secours.
//!
//! Le magasin des facteurs est scellé par une sous-clé du coffre : il faut donc d'abord ouvrir le
//! coffre avec le mot de passe maître. Quand un second facteur est exigé, le coffre ouvert est
//! **retiré** de `AppState.vault` (qui reste verrouillé : toutes les autres commandes voient un
//! coffre verrouillé, le dictionnaire de masquage n'est pas reconstruit, rien ne démarre) et placé
//! dans un emplacement d'attente ([`PendingSlot`]). `vault_unlock_second_factor` vérifie la preuve
//! puis installe le coffre. L'attente expire au bout de 2 minutes ; tout verrouillage l'annule.
//!
//! Second facteur exigé quand :
//! * le réglage `require_2fa_unlock` est actif (TOTP, clé FIDO2, Windows Hello ou code de secours) ;
//! * le verrouillage au retrait de la clé est actif et la clé surveillée est absente : seul un code
//!   de secours est alors accepté (bris de glace), et la surveillance est suspendue jusqu'au
//!   prochain verrouillage pour permettre de désactiver le réglage si la clé est perdue.
//!
//! Les échecs suivent le verrou du magasin (5 codes faux ⇒ 5 minutes) ; quand il se déclenche,
//! l'attente est abandonnée (ressaisie du mot de passe maître).
//!
//! Limite : sans liaison cryptographique coffre/facteur (décision 7), ce contrôle est applicatif.
//! Qui possède le fichier du coffre et le mot de passe maître peut le déchiffrer hors de ShellDeck.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use shelldeck_core::factors::{Challenge, FactorInfo, FactorKind, FactorResponse, CHALLENGE_TTL_SECS};
use shelldeck_core::vault::Vault;
use shelldeck_core::CoreError;
use tauri::{AppHandle, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::factors::{blocking, parent_window, with_store, with_store_of};
use crate::security::{self, SecuritySettings};
use crate::{keywatch, AppState, CmdResult};

/// Durée de vie d'un déverrouillage en attente du second facteur.
pub const PENDING_TTL: Duration = Duration::from_secs(120);
const PURPOSE: &str = "vault-unlock";

/// Coffre ouvert en mémoire, en attente du second facteur.
pub struct PendingUnlock {
    vault: Vault,
    id: Uuid,
    started: Instant,
    /// Clé de sécurité absente : seuls les codes de secours sont acceptés (bris de glace).
    backup_only: bool,
}

impl PendingUnlock {
    fn expired(&self) -> bool {
        self.started.elapsed() >= PENDING_TTL
    }
}

/// Emplacement d'attente (un seul déverrouillage à la fois). `epoch` change à chaque abandon :
/// une vérification en cours pendant un verrouillage ne peut pas réinstaller le coffre.
#[derive(Default)]
pub struct PendingSlot {
    inner: Mutex<Option<PendingUnlock>>,
    epoch: AtomicU64,
}

impl PendingSlot {
    fn put(&self, p: PendingUnlock) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *self.inner.lock().unwrap() = Some(p);
    }

    /// Retire le déverrouillage en attente (expiré : effacé, `None`).
    fn take(&self) -> Option<PendingUnlock> {
        self.inner.lock().unwrap().take().filter(|p| !p.expired())
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Remet l'attente en place après un échec, sauf si elle a été abandonnée entre-temps.
    fn put_back(&self, p: PendingUnlock, epoch: u64) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.is_none() && self.epoch() == epoch && !p.expired() {
            *g = Some(p);
            return true;
        }
        false
    }

    /// Abandon (verrouillage, nouvelle tentative, annulation) : le coffre ouvert est effacé.
    /// L'époque change sous le verrou de l'emplacement (atomique avec [`Self::install_if_current`]).
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.epoch.fetch_add(1, Ordering::SeqCst);
        g.take();
    }

    /// Installe le coffre vérifié (`install`) seulement si aucun abandon n'a eu lieu depuis
    /// `epoch` ; le contrôle et l'installation se font sous le verrou de l'emplacement, qu'un
    /// verrouillage concurrent (`clear` puis verrouillage du coffre) prend aussi.
    fn install_if_current(&self, epoch: u64, install: impl FnOnce()) -> bool {
        let _g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if self.epoch() != epoch {
            return false;
        }
        install();
        true
    }

    fn expire(&self, id: Uuid) {
        let mut g = self.inner.lock().unwrap();
        if g.as_ref().is_some_and(|p| p.id == id) {
            *g = None;
        }
    }

    #[cfg(test)]
    fn is_pending(&self) -> bool {
        self.inner.lock().unwrap().as_ref().is_some_and(|p| !p.expired())
    }
}

/// Ouvre le coffre partagé ; si `gated`, le coffre ouvert en est retiré (l'état partagé reste
/// verrouillé, sous le même verrou : aucune autre commande ne le voit ouvert) et renvoyé.
pub(crate) fn open_vault(shared: &Mutex<Vault>, path: &Path, password: &str, gated: bool) -> CmdResult<Option<Vault>> {
    let mut v = shared.lock().unwrap();
    v.unlock(password)?;
    if !gated {
        return Ok(None);
    }
    Ok(Some(std::mem::replace(&mut *v, Vault::new(path))))
}

/// Facteurs proposés pour le second facteur.
pub(crate) fn usable_factors(list: Vec<FactorInfo>, backup_only: bool) -> Vec<FactorInfo> {
    list.into_iter()
        .filter(|f| if f.kind == FactorKind::Backup { f.remaining.unwrap_or(0) > 0 } else { !backup_only })
        .collect()
}

/// Garde de l'activation (testée) : un facteur réel et des codes de secours (recours en cas de
/// perte) sont indispensables.
pub(crate) fn check_can_require(list: &[FactorInfo]) -> CmdResult<()> {
    if !list.iter().any(|f| f.kind != FactorKind::Backup) {
        return Err(CoreError::Other("Enrôlez d'abord un facteur (application TOTP, clé FIDO2 ou Windows Hello).".into()));
    }
    if !list.iter().any(|f| f.kind == FactorKind::Backup && f.remaining.unwrap_or(0) > 0) {
        return Err(CoreError::Other("Générez d'abord des codes de secours : ils sont le recours en cas de perte du facteur.".into()));
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorPrompt {
    /// Facteurs utilisables (sans secret).
    factors: Vec<FactorInfo>,
    /// Seuls les codes de secours sont acceptés.
    backup_only: bool,
    /// La clé de sécurité surveillée est absente.
    key_absent: bool,
    expires_in_secs: u64,
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockOutcome {
    /// `Some` : coffre encore verrouillé, second facteur attendu.
    second_factor: Option<SecondFactorPrompt>,
}

/// Fin commune d'un déverrouillage effectif.
async fn finish_unlock(app: &AppHandle, state: &AppState, break_glass: bool) {
    security::refresh_masker(state);
    state.security.touch();
    state.security.keywatch.set_suspended(break_glass);
    keywatch::refresh_cache(app, state).await;
}

/// Déverrouillage par mot de passe maître (commande `vault_unlock`).
pub async fn vault_unlock(app: &AppHandle, state: &AppState, password: String) -> CmdResult<UnlockOutcome> {
    let pw = Zeroizing::new(password);
    state.security.pending.clear();
    let settings = state.security.settings();
    let watch = settings.lock_on_key_removal && !settings.watched_keys.is_empty();
    let key_absent = watch && !keywatch::key_present_now(settings.watched_keys.clone()).await;
    let gated = settings.require_2fa_unlock || key_absent;

    let shared = state.vault.clone();
    let path = state.data_dir.join("vault.json");
    let opened = blocking(move || open_vault(&shared, &path, &pw, gated)).await;
    let opened = match opened {
        Ok(o) => o,
        Err(e) => {
            security::refresh_masker(state);
            return Err(e);
        }
    };
    let Some(mut vault) = opened else {
        finish_unlock(app, state, false).await;
        return Ok(UnlockOutcome { second_factor: None });
    };

    let dir = state.data_dir.clone();
    let (vault, list, locked_until) = blocking(move || {
        let r = with_store_of(&mut vault, &dir, 0, |s| Ok((s.list(), s.locked_until())));
        r.map(|(l, t)| (vault, l, t))
    })
    .await?;
    let factors = usable_factors(list, key_absent);
    if factors.is_empty() {
        drop(vault);
        state.audit.log("coffre", "déverrouillage", "refusé : second facteur exigé mais aucun facteur utilisable");
        return Err(CoreError::Other(if key_absent {
            "Insérez votre clé de sécurité pour déverrouiller le coffre (aucun code de secours disponible).".into()
        } else {
            "Double authentification exigée au déverrouillage, mais aucun facteur n'est utilisable (fichier des facteurs supprimé ?). Restaurez factors.json depuis une sauvegarde.".into()
        }));
    }
    let id = Uuid::new_v4();
    state.security.pending.put(PendingUnlock { vault, id, started: Instant::now(), backup_only: key_absent });
    // Le coffre ouvert ne doit pas survivre en mémoire à l'expiration.
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(PENDING_TTL).await;
        handle.state::<AppState>().security.pending.expire(id);
    });
    state.audit.log("coffre", "déverrouillage", if key_absent { "clé de sécurité absente : code de secours demandé" } else { "mot de passe accepté, second facteur demandé" });
    Ok(UnlockOutcome {
        second_factor: Some(SecondFactorPrompt { factors, backup_only: key_absent, key_absent, expires_in_secs: PENDING_TTL.as_secs(), locked_until }),
    })
}

/// Second facteur du déverrouillage. Fido2 / Hello : dialogue système côté Rust.
#[tauri::command]
pub async fn vault_unlock_second_factor(app: AppHandle, state: State<'_, AppState>, response: FactorResponse) -> CmdResult<()> {
    let slot = &state.security.pending;
    let epoch = slot.epoch();
    let Some(p) = slot.take() else {
        return Err(CoreError::Other("Demande de déverrouillage expirée : ressaisissez le mot de passe maître.".into()));
    };
    if p.backup_only && !matches!(response, FactorResponse::Backup { .. }) {
        slot.put_back(p, epoch);
        return Err(CoreError::Other("Clé de sécurité absente : insérez-la et recommencez, ou saisissez un code de secours.".into()));
    }
    let dir = state.data_dir.clone();
    let hwnd = parent_window(&app);
    let (mut p, r) = blocking(move || {
        let mut p = p;
        let ch = Challenge::new(PURPOSE, p.id.as_bytes(), CHALLENGE_TTL_SECS);
        let r = with_store_of(&mut p.vault, &dir, hwnd, |s| {
            let v = s.verify(&response, &ch);
            Ok((v, s.locked_until()))
        });
        Ok((p, r))
    })
    .await?;
    let (verified, locked_until) = match r {
        Ok(x) => x,
        Err(e) => (Err(e), None),
    };
    match verified {
        Ok(v) => {
            let break_glass = p.backup_only;
            let vault = std::mem::replace(&mut p.vault, Vault::new(state.data_dir.join("vault.json")));
            let installed = slot.install_if_current(epoch, || *state.vault.lock().unwrap() = vault);
            if !installed {
                return Err(CoreError::Other("Coffre verrouillé pendant la vérification : recommencez.".into()));
            }
            state.audit.log(
                "coffre",
                "déverrouillage",
                &if break_glass {
                    "déverrouillage de secours (code de secours, clé absente) : surveillance de la clé suspendue".to_string()
                } else {
                    format!("déverrouillé avec second facteur ({})", v.kind.as_str())
                },
            );
            finish_unlock(&app, &state, break_glass).await;
            Ok(())
        }
        Err(e) => {
            state.audit.log("coffre", "déverrouillage", "second facteur refusé");
            if locked_until.is_some() || !slot.put_back(p, epoch) {
                return Err(CoreError::Other(format!("{e} — ressaisissez le mot de passe maître.")));
            }
            Err(e)
        }
    }
}

/// Abandon du déverrouillage en attente (bouton Annuler).
#[tauri::command]
pub fn vault_unlock_cancel(state: State<'_, AppState>) {
    state.security.pending.clear();
}

/// Active ou désactive l'A2F au déverrouillage : mot de passe maître + vérification A2F dans les
/// deux sens (mot de passe seul pour désactiver si plus aucun facteur n'existe).
#[tauri::command]
pub async fn security_set_unlock_2fa(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<SecuritySettings> {
    let master = Zeroizing::new(master);
    let r = with_store(&app, &state, move |s, v| {
        v.lock().unwrap().verify_master(&master)?;
        let list = s.list();
        if enabled {
            check_can_require(&list)?;
        } else if list.is_empty() {
            return Ok(());
        }
        let proof = proof.ok_or_else(|| CoreError::Invalid("vérification par un facteur enrôlé requise".into()))?;
        let ch = Challenge::new("security-unlock-2fa", if enabled { b"on" } else { b"off" }, CHALLENGE_TTL_SECS);
        s.verify(&proof, &ch)?;
        Ok(())
    })
    .await;
    if let Err(e) = r {
        state.audit.log("sécurité", "A2F au déverrouillage", "modification refusée");
        return Err(e);
    }
    let s = state.security.update(|x| x.require_2fa_unlock = enabled)?;
    if enabled {
        // Le mot de passe mémorisé pour la CLI contournerait le second facteur.
        if let Ok(true) = shelldeck_core::unlock::remove(&state.data_dir) {
            state.audit.log("sécurité", "cli", "mot de passe mémorisé (DPAPI) supprimé : A2F exigée au déverrouillage");
        }
    }
    state.audit.log("sécurité", "A2F au déverrouillage", if enabled { "activée" } else { "désactivée" });
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    const PW: &str = "Maître-correct-123";

    /// Dossier temporaire effacé à la fin du test.
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("shelldeck-unlock2fa-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn info(kind: FactorKind, remaining: Option<usize>) -> FactorInfo {
        FactorInfo { id: Uuid::new_v4(), kind, label: "x".into(), created: Utc::now(), strong: kind.is_strong(), device: None, remaining, user_verification: None }
    }

    #[test]
    fn pending_unlock_keeps_shared_vault_locked_until_second_factor() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        Vault::new(&path).create(PW).unwrap();
        let shared = Mutex::new(Vault::new(&path));

        // Mauvais mot de passe : rien en attente.
        assert!(open_vault(&shared, &path, "faux-mot-de-passe", true).is_err());
        assert!(!shared.lock().unwrap().is_unlocked());

        // Second facteur exigé : le coffre partagé reste verrouillé.
        let mut opened = open_vault(&shared, &path, PW, true).unwrap().expect("coffre en attente");
        assert!(!shared.lock().unwrap().is_unlocked(), "les autres commandes voient le coffre verrouillé");
        assert!(shared.lock().unwrap().list().is_err());
        assert!(opened.is_unlocked());

        // Codes de secours dans le magasin scellé par la sous-clé du coffre en attente.
        let codes = with_store_of(&mut opened, dir.path(), 0, |s| s.backup_generate()).unwrap();
        let slot = PendingSlot::default();
        let id = Uuid::new_v4();
        slot.put(PendingUnlock { vault: opened, id, started: Instant::now(), backup_only: false });
        assert!(slot.is_pending());

        // Échec : remis en attente, toujours verrouillé.
        let epoch = slot.epoch();
        let mut p = slot.take().unwrap();
        let ch = Challenge::new(PURPOSE, id.as_bytes(), 60);
        let bad = FactorResponse::Backup { code: "AAAAA-AAAAA".into() };
        assert!(with_store_of(&mut p.vault, dir.path(), 0, |s| s.verify(&bad, &ch)).is_err());
        assert!(slot.put_back(p, epoch));
        assert!(!shared.lock().unwrap().is_unlocked());

        // Succès : installation du coffre.
        let mut p = slot.take().unwrap();
        let ch = Challenge::new(PURPOSE, id.as_bytes(), 60);
        let good = FactorResponse::Backup { code: codes[0].clone() };
        with_store_of(&mut p.vault, dir.path(), 0, |s| s.verify(&good, &ch)).unwrap();
        *shared.lock().unwrap() = p.vault;
        assert!(shared.lock().unwrap().is_unlocked());
        assert!(!slot.is_pending());

        // Sans A2F : déverrouillage direct.
        shared.lock().unwrap().lock();
        assert!(open_vault(&shared, &path, PW, false).unwrap().is_none());
        assert!(shared.lock().unwrap().is_unlocked());
    }

    #[test]
    fn lock_during_verification_prevents_reinstall_and_expiry_drops() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        Vault::new(&path).create(PW).unwrap();
        let shared = Mutex::new(Vault::new(&path));
        let slot = PendingSlot::default();
        let v = open_vault(&shared, &path, PW, true).unwrap().unwrap();
        slot.put(PendingUnlock { vault: v, id: Uuid::new_v4(), started: Instant::now(), backup_only: false });
        let epoch = slot.epoch();
        let p = slot.take().unwrap();
        slot.clear(); // verrouillage pendant la vérification
        assert_ne!(slot.epoch(), epoch);
        assert!(!slot.put_back(p, epoch), "abandonné : pas de remise en attente");
        assert!(!slot.is_pending());

        let v = open_vault(&shared, &path, PW, true).unwrap().unwrap();
        slot.put(PendingUnlock { vault: v, id: Uuid::new_v4(), started: Instant::now() - PENDING_TTL, backup_only: false });
        assert!(!slot.is_pending());
        assert!(slot.take().is_none(), "expiré après 2 minutes");
    }

    #[test]
    fn install_is_atomic_with_a_concurrent_lock() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        Vault::new(&path).create(PW).unwrap();
        let shared = Mutex::new(Vault::new(&path));
        let slot = PendingSlot::default();
        // Verrouillage avant l'installation : refusée, le coffre partagé reste verrouillé.
        let v = open_vault(&shared, &path, PW, true).unwrap().unwrap();
        let epoch = slot.epoch();
        slot.clear();
        assert!(!slot.install_if_current(epoch, || *shared.lock().unwrap() = v));
        assert!(!shared.lock().unwrap().is_unlocked());
        // Installation puis verrouillage : le verrouillage voit le coffre installé et le verrouille.
        let v = open_vault(&shared, &path, PW, true).unwrap().unwrap();
        let epoch = slot.epoch();
        assert!(slot.install_if_current(epoch, || *shared.lock().unwrap() = v));
        slot.clear();
        shared.lock().unwrap().lock();
        assert!(!shared.lock().unwrap().is_unlocked());
        // Concurrence : quelle que soit l'issue, jamais de coffre ouvert après le verrouillage.
        for _ in 0..8 {
            let v = open_vault(&shared, &path, PW, true).unwrap().unwrap();
            let epoch = slot.epoch();
            std::thread::scope(|s| {
                s.spawn(|| slot.install_if_current(epoch, || *shared.lock().unwrap() = v));
                s.spawn(|| {
                    slot.clear();
                    shared.lock().unwrap().lock();
                });
            });
            assert!(!shared.lock().unwrap().is_unlocked());
        }
    }

    #[test]
    fn usable_factors_and_require_guard() {
        let list = vec![info(FactorKind::Totp, None), info(FactorKind::Fido2, None), info(FactorKind::Backup, Some(3))];
        assert_eq!(usable_factors(list.clone(), false).len(), 3);
        let bg = usable_factors(list.clone(), true);
        assert_eq!(bg.len(), 1, "clé absente : codes de secours seulement");
        assert_eq!(bg[0].kind, FactorKind::Backup);
        assert!(usable_factors(vec![info(FactorKind::Backup, Some(0))], false).is_empty(), "codes épuisés");

        assert!(check_can_require(&list).is_ok());
        assert!(check_can_require(&[]).is_err());
        assert!(check_can_require(&[info(FactorKind::Totp, None)]).is_err(), "codes de secours exigés");
        assert!(check_can_require(&[info(FactorKind::Backup, Some(10))]).is_err(), "facteur réel exigé");
    }
}
