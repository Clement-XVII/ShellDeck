//! Ancres anti-retour arrière (L1) des fichiers scellés hors du coffre : facteurs A2F
//! (`factors.json`), politique (`agent-policy.json`) et jetons (`agent-tokens.json`) de l'agent.
//!
//! Le scellement ([`crate::vault::seal_with_key`]) empêche de **modifier** ces fichiers, pas de
//! **remettre une copie plus ancienne** (jeton révoqué redevenu valide, politique plus large,
//! verrou TOTP effacé, facteur retiré revenu). Le coffre — qui n'est réécrit que par ShellDeck,
//! avec la clé maître — garde donc l'empreinte SHA-256 du dernier contenu écrit de chacun
//! ([`crate::vault::Anchor`]).
//!
//! Écriture en deux temps : annonce de la nouvelle empreinte (coffre enregistré), écriture du
//! fichier, confirmation (coffre enregistré). Un arrêt brutal entre les deux laisse deux empreintes
//! acceptables (l'ancienne et la nouvelle), la suivante ouverture confirme celle trouvée.
//!
//! À la lecture : empreinte attendue ⇒ accepté ; aucune ancre (premier lancement d'une version qui
//! les gère, coffre restauré) ⇒ ancre créée, sans alerte ; sinon (copie ancienne, fichier supprimé
//! ou remplacé) ⇒ erreur : l'appelant traite le fichier comme altéré (échec fermé).
//!
//! Limite (documentée) : restaurer **aussi** une copie ancienne du coffre lui-même ramène des
//! ancres cohérentes avec les vieux fichiers. Cela suppose de remettre en arrière le coffre entier
//! (identifiants compris) ; aucun compteur matériel monotone n'est utilisé.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use crate::error::{CoreError, Result};
use crate::fsutil::{atomic_write, restrict_to_owner};
use crate::vault::{Anchor, Vault};

/// Noms des ancres.
pub const FACTORS: &str = "factors";
pub const AGENT_POLICY: &str = "agent-policy";
pub const AGENT_TOKENS: &str = "agent-tokens";

/// Accès aux ancres (le coffre en pratique ; une table en mémoire dans les tests).
pub trait Anchors: Send + Sync {
    fn anchor(&self, name: &str) -> Result<Anchor>;
    fn begin(&self, name: &str, sha: &str) -> Result<()>;
    fn commit(&self, name: &str, sha: &str) -> Result<()>;
}

impl Anchors for Mutex<Vault> {
    fn anchor(&self, name: &str) -> Result<Anchor> {
        self.lock().unwrap_or_else(|p| p.into_inner()).anchor(name)
    }
    fn begin(&self, name: &str, sha: &str) -> Result<()> {
        self.lock().unwrap_or_else(|p| p.into_inner()).anchor_begin(name, sha)
    }
    fn commit(&self, name: &str, sha: &str) -> Result<()> {
        self.lock().unwrap_or_else(|p| p.into_inner()).anchor_commit(name, sha)
    }
}

/// Ancres en mémoire (tests, outils sans coffre).
#[derive(Default)]
pub struct MemoryAnchors(Mutex<BTreeMap<String, Anchor>>);

impl MemoryAnchors {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Anchors for MemoryAnchors {
    fn anchor(&self, name: &str) -> Result<Anchor> {
        Ok(self.0.lock().unwrap_or_else(|p| p.into_inner()).get(name).cloned().unwrap_or_default())
    }
    fn begin(&self, name: &str, sha: &str) -> Result<()> {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let a = m.entry(name.to_string()).or_default();
        a.pending = Some(sha.to_string());
        a.seq += 1;
        Ok(())
    }
    fn commit(&self, name: &str, sha: &str) -> Result<()> {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let a = m.entry(name.to_string()).or_default();
        a.current = Some(sha.to_string());
        a.pending = None;
        a.seq += 1;
        Ok(())
    }
}

/// Prête un coffre détenu par `&mut` (déverrouillage en attente du second facteur, CLI) sous forme
/// d'ancres partagées le temps de `f`, puis le rend.
pub fn with_vault<T>(vault: &mut Vault, f: impl FnOnce(std::sync::Arc<dyn Anchors>) -> T) -> T {
    let path = vault.path().to_path_buf();
    let shared = std::sync::Arc::new(Mutex::new(std::mem::replace(vault, Vault::new(&path))));
    let out = f(shared.clone());
    *vault = std::mem::replace(&mut *shared.lock().unwrap_or_else(|p| p.into_inner()), Vault::new(&path));
    out
}

fn rollback(name: &str, what: &str) -> CoreError {
    tracing::warn!("ancre anti-retour arrière : {name} {what}");
    CoreError::Invalid(format!(
        "fichier scellé « {name} » {what} hors de ShellDeck (copie plus ancienne remise en place ?) : refusé par sécurité"
    ))
}

/// Lit `path` et vérifie son ancre `name`. `Ok(None)` : fichier absent et jamais écrit.
pub fn read_checked(anchors: &dyn Anchors, name: &str, path: &Path) -> Result<Option<Vec<u8>>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let a = anchors.anchor(name)?;
    match &bytes {
        None => {
            if a.current.is_some() {
                return Err(rollback(name, "supprimé"));
            }
        }
        Some(b) => {
            let sha = crate::agent::sha256_hex(b);
            let is_current = a.current.as_deref() == Some(sha.as_str());
            let is_pending = a.pending.as_deref() == Some(sha.as_str());
            if is_pending || (is_current && a.pending.is_some()) || (a.current.is_none() && a.pending.is_none()) {
                // Écriture interrompue, ou première ouverture : l'empreinte trouvée est confirmée.
                anchors.commit(name, &sha)?;
            } else if !is_current {
                return Err(rollback(name, "remplacé ou revenu à une version antérieure"));
            }
        }
    }
    Ok(bytes)
}

/// Écrit `bytes` dans `path` (atomique, réservé au propriétaire) en mettant l'ancre à jour.
pub fn write(anchors: &dyn Anchors, name: &str, path: &Path, bytes: &[u8]) -> Result<()> {
    let sha = crate::agent::sha256_hex(bytes);
    anchors.begin(name, &sha)?;
    atomic_write(path, bytes)?;
    restrict_to_owner(path);
    anchors.commit(name, &sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_deletion_and_interrupted_write() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.json");
        let a = MemoryAnchors::new();
        // Absent et jamais écrit : rien.
        assert!(read_checked(&a, "f", &p).unwrap().is_none());
        write(&a, "f", &p, b"v1").unwrap();
        let old = std::fs::read(&p).unwrap();
        write(&a, "f", &p, b"v2").unwrap();
        assert_eq!(read_checked(&a, "f", &p).unwrap().unwrap(), b"v2");
        // Copie plus ancienne remise en place : refus.
        std::fs::write(&p, &old).unwrap();
        assert!(read_checked(&a, "f", &p).is_err());
        // Fichier supprimé : refus.
        std::fs::remove_file(&p).unwrap();
        assert!(read_checked(&a, "f", &p).is_err());
        // Écriture interrompue après l'annonce : l'ancien et le nouveau contenu sont acceptés.
        std::fs::write(&p, b"v2").unwrap();
        a.begin("f", &crate::agent::sha256_hex(b"v3")).unwrap();
        assert!(read_checked(&a, "f", &p).is_ok(), "arrêt avant l'écriture");
        a.begin("f", &crate::agent::sha256_hex(b"v3")).unwrap();
        std::fs::write(&p, b"v3").unwrap();
        assert!(read_checked(&a, "f", &p).is_ok(), "arrêt avant la confirmation");
        assert!(a.anchor("f").unwrap().pending.is_none());
        std::fs::write(&p, b"v2").unwrap();
        assert!(read_checked(&a, "f", &p).is_err(), "plus de retour possible une fois confirmé");
    }

    #[test]
    fn vault_anchors_survive_reopen_and_are_merged_across_instances() {
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join("vault.json");
        let pw = "Mot-de-passe-maitre-tres-long";
        let mut v = Vault::new(&vp);
        v.create(pw).unwrap();
        let app = Mutex::new(v);
        let p = dir.path().join("f.json");
        // Premier lancement : ancre créée sans alerte.
        std::fs::write(&p, b"legacy").unwrap();
        assert!(read_checked(&app, "f", &p).is_ok());
        write(&app, "f", &p, b"v1").unwrap();
        // Une autre instance (CLI) écrit une nouvelle version.
        let mut cli = Vault::new(&vp);
        cli.unlock(pw).unwrap();
        let cli = Mutex::new(cli);
        write(&cli, "f", &p, b"v2").unwrap();
        // L'application relit l'ancre sur le disque : pas de faux positif.
        assert!(read_checked(&app, "f", &p).is_ok());
        // Une modification du coffre par l'application ne ramène pas l'ancienne ancre.
        app.lock().unwrap().add_password("x".into(), None, crate::vault::Secret::new("abcdef".into())).unwrap();
        let mut again = Vault::new(&vp);
        again.unlock(pw).unwrap();
        assert_eq!(again.anchor("f").unwrap().current.unwrap(), crate::agent::sha256_hex(b"v2"));
        // Retour arrière vers v1 : refusé.
        std::fs::write(&p, b"v1").unwrap();
        assert!(read_checked(&Mutex::new(again), "f", &p).is_err());
        // Coffre verrouillé : échec fermé.
        let locked = Mutex::new(Vault::new(&vp));
        assert!(read_checked(&locked, "f", &p).is_err());
    }
}
