//! Verrouillage au retrait de la clé de sécurité FIDO2 (F7 b).
//!
//! * Réglage `lock_on_key_removal` (désactivé par défaut) : activable seulement si une clé FIDO2
//!   enrôlée est associée à un périphérique USB ; l'activer exige le mot de passe maître et une
//!   vérification A2F, le désactiver le mot de passe maître (une session laissée ouverte ne suffit
//!   pas à couper la protection en silence).
//! * Les identités USB des clés (VID, PID, numéro de série : non secrètes) sont copiées dans
//!   `security.json` : la surveillance fonctionne sans relire le magasin des facteurs (scellé).
//! * Surveillance par interrogation (≈ 0,8 s) de l'énumération HID tant que le coffre est ouvert.
//!   Anti-rebond : absence constatée à 2 interrogations consécutives (≈ 1,6 s). Échec fermé :
//!   3 erreurs d'énumération consécutives valent un retrait. Retrait ⇒ `lock_all(KeyRemoved)`
//!   (coffre, tâches, sessions, pont agent, audit) et écran de verrouillage de l'interface.
//! * Le retour de la clé ne déverrouille jamais rien.
//! * Au déverrouillage, clé absente ⇒ seul un code de secours ouvre le coffre (bris de glace, voir
//!   `unlock2fa`) ; la surveillance est alors suspendue jusqu'au prochain verrouillage.
//! * Hors périmètre : clés NFC / Bluetooth (aucun signal fiable de retrait). Un « bail de
//!   présence » (toucher la clé toutes les N minutes) serait l'alternative ; non livré.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use shelldeck_core::factors::{self, Challenge, FactorResponse, KeyPresence, CHALLENGE_TTL_SECS};
use shelldeck_core::CoreError;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::factors::{blocking, with_store};
use crate::security::{lock_all, LockReason, SecuritySettings};
use crate::{AppState, CmdResult};

/// Période d'interrogation de l'énumération HID.
pub const POLL: Duration = Duration::from_millis(800);
/// Absences consécutives avant verrouillage (anti-rebond d'un mauvais contact).
pub const ABSENT_POLLS: u32 = 2;
/// Interrogations consécutives sans preuve de présence (absence ou erreur) avant verrouillage :
/// une énumération qui échoue en boucle vaut un retrait (échec fermé).
pub const MISSED_POLLS: u32 = 3;

/// Verdict d'une interrogation après anti-rebond.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Present,
    /// Absence ou erreur pas encore confirmée.
    Doubtful,
    Removed,
}

/// Anti-rebond et échec fermé, indépendants du matériel (testés).
#[derive(Debug, Default)]
pub struct Debouncer {
    absent_run: u32,
    missed: u32,
}

impl Debouncer {
    pub fn reset(&mut self) {
        *self = Debouncer::default();
    }

    /// `poll` : `Ok(true)` une clé surveillée est présente, `Ok(false)` aucune, `Err` énumération
    /// impossible.
    pub fn step<E>(&mut self, poll: &Result<bool, E>) -> Verdict {
        match poll {
            Ok(true) => {
                self.reset();
                return Verdict::Present;
            }
            Ok(false) => self.absent_run += 1,
            Err(_) => self.absent_run = 0,
        }
        self.missed += 1;
        if self.absent_run >= ABSENT_POLLS || self.missed >= MISSED_POLLS {
            Verdict::Removed
        } else {
            Verdict::Doubtful
        }
    }
}

/// Vrai si l'une des clés surveillées figure dans l'énumération fournie.
pub fn any_present<E>(enumerate: impl FnOnce() -> Result<Vec<KeyPresence>, E>, watched: &[KeyPresence]) -> Result<bool, E> {
    let present = enumerate()?;
    Ok(present.iter().any(|p| watched.iter().any(|w| w.matches(p))))
}

/// Présence immédiate (fil bloquant) ; une erreur d'énumération vaut une absence.
pub async fn key_present_now(watched: Vec<KeyPresence>) -> bool {
    blocking(move || Ok(any_present(factors::try_fido_devices, &watched).unwrap_or(false))).await.unwrap_or(false)
}

/// État d'exécution de la surveillance (non persistant).
#[derive(Default)]
pub struct Runtime {
    /// Surveillance suspendue jusqu'au prochain verrouillage (déverrouillage de secours sans clé).
    suspended: AtomicBool,
    /// Dernière erreur d'énumération (affichage).
    last_error: Mutex<Option<String>>,
}

impl Runtime {
    pub fn set_suspended(&self, v: bool) {
        self.suspended.store(v, Ordering::SeqCst);
    }
    pub fn suspended(&self) -> bool {
        self.suspended.load(Ordering::SeqCst)
    }
}

/// Réglage effectif : activé et au moins une clé connue.
fn watching(s: &SecuritySettings) -> bool {
    s.lock_on_key_removal && !s.watched_keys.is_empty()
}

/// Tâche de surveillance (démarrée une fois au lancement).
pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut deb = Debouncer::default();
        loop {
            tokio::time::sleep(POLL).await;
            let state = app.state::<AppState>();
            let s = state.security.settings();
            // Coffre occupé (dérivation Argon2 en cours) : tour suivant, sans rien conclure.
            let unlocked = match state.vault.try_lock() {
                Ok(v) => v.is_unlocked(),
                Err(std::sync::TryLockError::WouldBlock) => continue,
                // Verrou empoisonné (panique pendant une opération sur le coffre) : état incertain,
                // traité comme un retrait de la clé (échec fermé).
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    tracing::warn!("verrou du coffre empoisonné : traité comme un retrait de la clé");
                    if watching(&s) && !state.security.keywatch.suspended() {
                        deb.reset();
                        lock_all(&app, &state, LockReason::KeyRemoved);
                    }
                    continue;
                }
            };
            if !watching(&s) || !unlocked || state.security.keywatch.suspended() {
                deb.reset();
                continue;
            }
            let watched = s.watched_keys.clone();
            let poll: Result<bool, String> = tauri::async_runtime::spawn_blocking(move || {
                any_present(factors::try_fido_devices, &watched).map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            *state.security.keywatch.last_error.lock().unwrap() = poll.as_ref().err().cloned();
            if deb.step(&poll) == Verdict::Removed {
                deb.reset();
                if let Err(e) = &poll {
                    tracing::warn!("énumération des clés FIDO impossible ({e}) : traitée comme un retrait");
                }
                lock_all(&app, &state, LockReason::KeyRemoved);
            }
        }
    });
}

/// Recopie les identités des clés enrôlées dans `security.json` (coffre ouvert). Plus aucune clé
/// associée ⇒ le réglage est désactivé (et journalisé) : il ne pourrait plus rien surveiller.
pub async fn refresh_cache(app: &AppHandle, state: &AppState) {
    let Ok(devs) = with_store(app, state, |s, _| Ok(s.enrolled_devices())).await else { return };
    let s = state.security.settings();
    if !s.lock_on_key_removal {
        return;
    }
    if devs.is_empty() {
        if state.security.update(|x| {
            x.lock_on_key_removal = false;
            x.watched_keys.clear();
        })
        .is_ok()
        {
            state.audit.log("sécurité", "retrait de clé", "verrouillage au retrait désactivé : plus aucune clé FIDO2 associée");
        }
    } else if devs != s.watched_keys {
        let _ = state.security.update(|x| x.watched_keys = devs);
    }
}

/// Garde de l'activation (testée) : au moins une clé enrôlée associée à un périphérique USB.
pub fn check_can_enable(enrolled: &[KeyPresence]) -> CmdResult<()> {
    if enrolled.is_empty() {
        return Err(CoreError::Other(
            "Aucune clé FIDO2 USB associée : enrôlez d'abord une clé dans « Double authentification ».".into(),
        ));
    }
    Ok(())
}

// ───────────────────────────── Commandes ─────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchedKey {
    key: KeyPresence,
    present: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeywatchStatus {
    enabled: bool,
    /// Surveillance effective en ce moment (coffre ouvert, non suspendue).
    active: bool,
    /// Suspendue après un déverrouillage de secours (clé absente).
    suspended: bool,
    watched: Vec<WatchedKey>,
    /// Clés FIDO2 enrôlées associées à un périphérique USB (`null` coffre verrouillé).
    enrolled: Option<Vec<KeyPresence>>,
    error: Option<String>,
}

#[tauri::command]
pub async fn keywatch_status(app: AppHandle, state: State<'_, AppState>) -> CmdResult<KeywatchStatus> {
    let unlocked = state.vault.lock().unwrap().is_unlocked();
    let enrolled = if unlocked {
        refresh_cache(&app, &state).await;
        with_store(&app, &state, |s, _| Ok(s.enrolled_devices())).await.ok()
    } else {
        None
    };
    let s = state.security.settings();
    let keys = s.watched_keys.clone();
    let (present, error) = blocking(move || {
        Ok(match factors::try_fido_devices() {
            Ok(p) => (keys.iter().map(|w| p.iter().any(|d| w.matches(d))).collect::<Vec<_>>(), None),
            Err(e) => (vec![false; keys.len()], Some(e.to_string())),
        })
    })
    .await?;
    let suspended = state.security.keywatch.suspended();
    Ok(KeywatchStatus {
        enabled: s.lock_on_key_removal,
        active: watching(&s) && unlocked && !suspended,
        suspended,
        watched: s.watched_keys.into_iter().zip(present).map(|(key, present)| WatchedKey { key, present }).collect(),
        enrolled,
        error: error.or_else(|| state.security.keywatch.last_error.lock().unwrap().clone()),
    })
}

/// Active (mot de passe maître + A2F, clé branchée) ou désactive (mot de passe maître) le
/// verrouillage au retrait de la clé.
#[tauri::command]
pub async fn security_set_key_removal_lock(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
    master: String,
    proof: Option<FactorResponse>,
) -> CmdResult<SecuritySettings> {
    let master = Zeroizing::new(master);
    if !enabled {
        let vault = state.vault.clone();
        blocking(move || vault.lock().unwrap().verify_master(&master)).await?;
        let s = state.security.update(|x| x.lock_on_key_removal = false)?;
        state.audit.log("sécurité", "retrait de clé", "verrouillage au retrait de la clé désactivé");
        return Ok(s);
    }
    let r = with_store(&app, &state, move |s, v| {
        v.lock().unwrap().verify_master(&master)?;
        let devs = s.enrolled_devices();
        check_can_enable(&devs)?;
        if !any_present(factors::try_fido_devices, &devs).unwrap_or(false) {
            return Err(CoreError::Other("Branchez la clé de sécurité avant d'activer le verrouillage au retrait.".into()));
        }
        let proof = proof.ok_or_else(|| CoreError::Invalid("vérification par un facteur enrôlé requise".into()))?;
        let ch = Challenge::new("security-key-removal-lock", b"on", CHALLENGE_TTL_SECS);
        s.verify(&proof, &ch)?;
        Ok(devs)
    })
    .await;
    let devs = match r {
        Ok(d) => d,
        Err(e) => {
            state.audit.log("sécurité", "retrait de clé", "activation du verrouillage au retrait refusée");
            return Err(e);
        }
    };
    let n = devs.len();
    let s = state.security.update(|x| {
        x.lock_on_key_removal = true;
        x.watched_keys = devs;
    })?;
    state.security.keywatch.set_suspended(false);
    state.audit.log("sécurité", "retrait de clé", &format!("verrouillage au retrait de la clé activé ({n} clé(s) surveillée(s))"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(vid: u16, pid: u16, serial: Option<&str>) -> KeyPresence {
        KeyPresence { vid, pid, serial: serial.map(Into::into), product: None, path: String::new() }
    }

    #[test]
    fn short_glitch_is_ignored_persistent_removal_locks() {
        let mut d = Debouncer::default();
        let ok: Result<bool, ()> = Ok(true);
        let gone: Result<bool, ()> = Ok(false);
        assert_eq!(d.step(&ok), Verdict::Present);
        assert_eq!(d.step(&gone), Verdict::Doubtful, "une absence isolée (mauvais contact) est ignorée");
        assert_eq!(d.step(&ok), Verdict::Present);
        assert_eq!(d.step(&gone), Verdict::Doubtful);
        assert_eq!(d.step(&gone), Verdict::Removed, "2 absences consécutives");
    }

    #[test]
    fn enumeration_errors_fail_closed() {
        let mut d = Debouncer::default();
        let err: Result<bool, &str> = Err("hid");
        assert_eq!(d.step(&err), Verdict::Doubtful);
        assert_eq!(d.step(&err), Verdict::Doubtful);
        assert_eq!(d.step(&err), Verdict::Removed, "3 erreurs consécutives = retrait");
        d.reset();
        // Erreurs et absences mêlées : aucune preuve de présence pendant 3 tours.
        assert_eq!(d.step(&Ok::<bool, &str>(false)), Verdict::Doubtful);
        assert_eq!(d.step(&err), Verdict::Doubtful);
        assert_eq!(d.step(&Ok::<bool, &str>(false)), Verdict::Removed);
        // Une présence remet tout à zéro.
        d.reset();
        assert_eq!(d.step(&err), Verdict::Doubtful);
        assert_eq!(d.step(&err), Verdict::Doubtful);
        assert_eq!(d.step(&Ok::<bool, &str>(true)), Verdict::Present);
        assert_eq!(d.step(&err), Verdict::Doubtful);
    }

    #[test]
    fn presence_matches_vid_pid_serial() {
        let watched = vec![key(0x1050, 0x0407, Some("123"))];
        assert_eq!(any_present(|| Ok::<_, ()>(vec![key(0x1050, 0x0407, Some("123"))]), &watched), Ok(true));
        assert_eq!(any_present(|| Ok::<_, ()>(vec![key(0x1050, 0x0407, Some("999"))]), &watched), Ok(false), "autre clé du même modèle");
        assert_eq!(any_present(|| Ok::<_, ()>(vec![]), &watched), Ok(false));
        assert_eq!(any_present(|| Err::<Vec<KeyPresence>, _>("hid"), &watched), Err("hid"));
        // Sans numéro de série : VID:PID suffit (clés identiques indiscernables, documenté).
        assert_eq!(any_present(|| Ok::<_, ()>(vec![key(0x1050, 0x0407, None)]), &watched), Ok(true));
    }

    #[test]
    fn cannot_enable_without_enrolled_key() {
        assert!(check_can_enable(&[]).is_err());
        assert!(check_can_enable(&[key(1, 2, None)]).is_ok());
        let s = SecuritySettings { lock_on_key_removal: true, ..Default::default() };
        assert!(!watching(&s), "activé sans clé connue : rien à surveiller");
    }
}
