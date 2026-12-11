//! Sauvegarde complète de la configuration (réinstallation, changement de poste).
//!
//! Contenu : inventaire (dossiers, hôtes et réglages), clés d'hôte connues, corrections du
//! moniteur réseau, préférences de l'interface et, en option, le coffre.
//!
//! **Format v2** (écrit par cette version) : tout le contenu est chiffré et authentifié dans une
//! seule enveloppe (Argon2id + XChaCha20-Poly1305, en-tête KDF en données associées, comme le
//! coffre). Le mot de passe de sauvegarde est obligatoire. Un octet modifié fait échouer la
//! lecture sans rien modifier.
//!
//! **Format v1** (anciennes sauvegardes) : lisible, mais ni chiffré ni authentifié hors coffre.
//! Il est signalé (`authenticated = false`) et ses changements sensibles ne sont appliqués
//! qu'après confirmation.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;
use crate::inventory::{sensitive_changes, Inventory, InventoryData, SensitiveChange};
use crate::known_hosts::{KnownHost, KnownHosts};
use crate::netscan::{Corrections, NetState};
use crate::vault::{open_envelope, seal_envelope, Vault};

pub const FORMAT: &str = "shelldeck-backup";
pub const VERSION: u32 = 2;

/// Contenu d'une sauvegarde (en clair en mémoire uniquement).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default)]
    pub version: u32,
    pub app_version: String,
    pub created: chrono::DateTime<chrono::Utc>,
    pub inventory: InventoryData,
    #[serde(default)]
    pub known_hosts: BTreeMap<String, KnownHost>,
    #[serde(default)]
    pub scan_corrections: Corrections,
    #[serde(default)]
    pub ui_prefs: serde_json::Value,
    /// Copie chiffrée du coffre (format `shelldeck-vault`), absente si non incluse.
    #[serde(default)]
    pub vault: Option<serde_json::Value>,
    /// Faux pour une sauvegarde v1 (contenu non authentifié).
    #[serde(skip, default = "yes")]
    pub authenticated: bool,
}

fn default_format() -> String {
    FORMAT.into()
}
fn yes() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSummary {
    pub created: chrono::DateTime<chrono::Utc>,
    pub app_version: String,
    pub version: u32,
    pub authenticated: bool,
    pub folders: usize,
    pub hosts: usize,
    pub known_hosts: usize,
    pub has_vault: bool,
    pub has_prefs: bool,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub folders: usize,
    pub hosts: usize,
    pub known_hosts: usize,
    /// Entrées du coffre ajoutées (None : coffre absent de la sauvegarde ou non restauré).
    pub credentials: Option<usize>,
    /// Préférences d'interface à réappliquer par le frontend.
    pub ui_prefs: serde_json::Value,
    /// Changements sensibles détectés sur des hôtes existants.
    pub changes: Vec<SensitiveChange>,
    /// Vrai si ces changements ont été appliqués (sinon les valeurs locales sont conservées).
    pub applied_sensitive: bool,
}

/// En-tête commun aux deux versions (pour savoir comment lire le fichier).
#[derive(Deserialize)]
struct Head {
    format: String,
    version: u32,
}

impl Backup {
    /// `vault` : copie chiffrée produite par [`Vault::export_bytes`] avec le même mot de passe.
    pub fn new(
        inventory: InventoryData,
        known_hosts: BTreeMap<String, KnownHost>,
        scan_corrections: Corrections,
        ui_prefs: serde_json::Value,
        vault: Option<Vec<u8>>,
    ) -> Result<Self> {
        Ok(Backup {
            format: FORMAT.into(),
            version: VERSION,
            app_version: env!("CARGO_PKG_VERSION").into(),
            created: chrono::Utc::now(),
            inventory,
            known_hosts,
            scan_corrections,
            ui_prefs,
            vault: vault.map(|b| serde_json::from_slice(&b)).transpose()?,
            authenticated: true,
        })
    }

    /// Écrit la sauvegarde chiffrée (v2). Le mot de passe est obligatoire (10 caractères minimum).
    pub fn write_encrypted(&self, path: &Path, password: &str) -> Result<()> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(self)?);
        atomic_write(path, &seal_envelope(FORMAT, VERSION, &plain, password)?)?;
        Ok(())
    }

    /// Lit une sauvegarde : v2 exige le mot de passe ; v1 est lue sans, marquée non authentifiée.
    pub fn open(path: &Path, password: Option<&str>) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        let head: Head = serde_json::from_slice(&bytes)
            .map_err(|_| CoreError::Invalid("ce fichier n'est pas une sauvegarde ShellDeck".into()))?;
        if head.format != FORMAT {
            return Err(CoreError::Invalid("ce fichier n'est pas une sauvegarde ShellDeck".into()));
        }
        match head.version {
            1 => {
                let mut b: Backup = serde_json::from_slice(&bytes)
                    .map_err(|_| CoreError::Invalid("sauvegarde v1 illisible".into()))?;
                b.authenticated = false;
                Ok(b)
            }
            2 => {
                let pw = password
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| CoreError::Invalid("passwordRequired: mot de passe de la sauvegarde requis".into()))?;
                let plain = open_envelope(FORMAT, VERSION, &bytes, pw)?;
                let mut b: Backup = serde_json::from_slice(&plain).map_err(|_| CoreError::BadPassword)?;
                b.authenticated = true;
                Ok(b)
            }
            v => Err(CoreError::Invalid(format!(
                "sauvegarde au format {v}, créée par une version plus récente de ShellDeck : mettez l'application à jour"
            ))),
        }
    }

    pub fn summary(&self) -> BackupSummary {
        BackupSummary {
            created: self.created,
            app_version: self.app_version.clone(),
            version: if self.authenticated { VERSION } else { 1 },
            authenticated: self.authenticated,
            folders: self.inventory.folders.len(),
            hosts: self.inventory.hosts.len(),
            known_hosts: self.known_hosts.len(),
            has_vault: self.vault.is_some(),
            has_prefs: !self.ui_prefs.is_null(),
        }
    }

    /// Changements sensibles que la restauration apporterait à l'inventaire actuel.
    pub fn changes_against(&self, current: &InventoryData) -> Vec<SensitiveChange> {
        sensitive_changes(current, &self.inventory)
    }

    pub fn vault_bytes(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.vault.as_ref().map(serde_json::to_vec).transpose()?)
    }

    /// Étape 1 de la restauration (à faire en premier : un mauvais mot de passe arrête tout
    /// avant la moindre modification). Coffre absent du poste : la copie devient le coffre ;
    /// coffre existant : fusion (il doit être déverrouillé).
    pub fn restore_vault(&self, vault: &mut Vault, password: &str) -> Result<Option<usize>> {
        let Some(bytes) = self.vault_bytes()? else { return Ok(None) };
        if vault.exists() && !vault.is_unlocked() {
            return Err(CoreError::VaultLocked);
        }
        vault.restore_bytes(&bytes, password).map(Some)
    }

    /// Étape 2 : inventaire, clés d'hôte, corrections. `replace` remplace l'existant au lieu de
    /// fusionner. Les changements sensibles sur des hôtes existants ne sont appliqués que si
    /// `apply_sensitive` est vrai. Une sauvegarde non authentifiée (v1) ne remplace jamais les
    /// clés d'hôte connues (fusion uniquement).
    pub fn restore_config(
        self,
        replace: bool,
        apply_sensitive: bool,
        inventory: &mut Inventory,
        known: &mut KnownHosts,
        net: &NetState,
    ) -> Result<RestoreReport> {
        let changes = self.changes_against(&inventory.data);
        let (folders, hosts) = inventory.import(self.inventory, replace, !apply_sensitive)?;
        let known_hosts = known.import(self.known_hosts, replace && self.authenticated)?;
        net.import_corrections(self.scan_corrections, replace)?;
        Ok(RestoreReport {
            folders,
            hosts,
            known_hosts,
            credentials: None,
            ui_prefs: self.ui_prefs,
            applied_sensitive: apply_sensitive && !changes.is_empty(),
            changes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, Host};
    use crate::vault::Secret;
    use uuid::Uuid;

    const PW: &str = "mot de passe sauvegarde";

    fn sample_inventory(dir: &Path) -> (Inventory, Uuid) {
        let mut inv = Inventory::load(dir.join("inventory.json")).unwrap();
        let f = inv
            .upsert_folder(Folder { id: Uuid::new_v4(), name: "Serveurs".into(), parent_id: None })
            .unwrap();
        let mut h: Host = serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(), "name": "srv-01", "address": "10.0.0.1"
        }))
        .unwrap();
        h.folder_id = Some(f.id);
        h.ssh.extra_options = "-o HostKeyAlgorithms=+ssh-rsa".into();
        inv.upsert_host(h).unwrap();
        (inv, f.id)
    }

    #[test]
    fn full_roundtrip_on_fresh_install() {
        let old = tempfile::tempdir().unwrap();
        let (inv, folder) = sample_inventory(old.path());
        let mut known = KnownHosts::load(old.path().join("known_hosts.json")).unwrap();
        known.add("10.0.0.1:22", "ssh-ed25519", "SHA256:x", "ssh-ed25519 AAAA").unwrap();
        let net = NetState::load(old.path());
        net.correct("BC:24:11:00:00:01", "linux").unwrap();
        let mut vault = Vault::new(old.path().join("vault.json"));
        vault.create("mot de passe maître").unwrap();
        let cred = vault
            .add_password("root".into(), Some("root".into()), Secret::new("s3cret".into()))
            .unwrap();

        let b = Backup::new(
            inv.data.clone(),
            known.entries(),
            net.corrections.read().unwrap().clone(),
            serde_json::json!({ "theme": "light" }),
            Some(vault.export_bytes(PW).unwrap()),
        )
        .unwrap();
        let file = old.path().join("sauvegarde.json");
        b.write_encrypted(&file, PW).unwrap();
        let raw = std::fs::read_to_string(&file).unwrap();
        assert!(!raw.contains("s3cret") && !raw.contains("10.0.0.1") && !raw.contains("srv-01"), "tout est chiffré");

        // Nouveau poste : rien n'existe.
        let new = tempfile::tempdir().unwrap();
        assert!(Backup::open(&file, None).is_err(), "v2 : mot de passe obligatoire");
        assert!(matches!(Backup::open(&file, Some("faux mot de passe")), Err(CoreError::BadPassword)));
        let b = Backup::open(&file, Some(PW)).unwrap();
        let s = b.summary();
        assert!(s.authenticated);
        assert_eq!((s.folders, s.hosts, s.known_hosts, s.has_vault), (1, 1, 1, true));
        let mut vault2 = Vault::new(new.path().join("vault.json"));
        assert_eq!(b.restore_vault(&mut vault2, PW).unwrap(), Some(1));
        assert!(vault2.get(cred.id).is_ok(), "identifiants conservés : les hôtes restent liés");

        let mut inv2 = Inventory::load(new.path().join("inventory.json")).unwrap();
        let mut known2 = KnownHosts::load(new.path().join("known_hosts.json")).unwrap();
        let net2 = NetState::load(new.path());
        let r = b.restore_config(false, false, &mut inv2, &mut known2, &net2).unwrap();
        assert_eq!((r.folders, r.hosts, r.known_hosts), (1, 1, 1));
        assert!(r.changes.is_empty(), "poste vierge : aucun conflit");
        assert_eq!(r.ui_prefs["theme"], "light");
        let h = &inv2.data.hosts[0];
        assert_eq!(h.folder_id, Some(folder));
        assert_eq!(h.ssh.extra_options, "-o HostKeyAlgorithms=+ssh-rsa");
        assert_eq!(net2.corrections.read().unwrap().by_mac.len(), 1);
        assert_eq!(Inventory::load(new.path().join("inventory.json")).unwrap().data.hosts.len(), 1);
    }

    #[test]
    fn tampered_v2_fails_without_modifying_anything() {
        let a = tempfile::tempdir().unwrap();
        let (inv, _) = sample_inventory(a.path());
        let b = Backup::new(inv.data.clone(), BTreeMap::new(), Corrections::default(), serde_json::Value::Null, None)
            .unwrap();
        let file = a.path().join("s.json");
        b.write_encrypted(&file, PW).unwrap();
        // Un octet du texte chiffré modifié.
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let ct = v["ciphertext"].as_str().unwrap().to_string();
        let mut chars: Vec<char> = ct.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        v["ciphertext"] = serde_json::Value::String(chars.into_iter().collect());
        std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(matches!(Backup::open(&file, Some(PW)), Err(CoreError::BadPassword)));
        // En-tête KDF modifié : rejeté aussi (données associées).
        b.write_encrypted(&file, PW).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        v["kdf"]["tCost"] = serde_json::json!(4);
        std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(Backup::open(&file, Some(PW)).is_err());
    }

    #[test]
    fn tampered_v1_address_change_is_flagged_and_not_applied() {
        let a = tempfile::tempdir().unwrap();
        let (mut local, _) = sample_inventory(a.path());
        let host_id = local.data.hosts[0].id;
        // Sauvegarde v1 (ancien format, en clair) modifiée par un tiers : nouvelle adresse + clé d'hôte.
        let mut tampered = local.data.clone();
        tampered.hosts[0].address = "203.0.113.66".into();
        let mut kh = BTreeMap::new();
        kh.insert(
            "203.0.113.66:22".to_string(),
            KnownHost { algorithm: "ssh-ed25519".into(), fingerprint: "SHA256:pirate".into(), key: "ssh-ed25519 AAAA".into(), added: chrono::Utc::now() },
        );
        let v1 = serde_json::json!({
            "format": FORMAT, "version": 1, "appVersion": "0.1.3", "created": chrono::Utc::now(),
            "inventory": tampered, "knownHosts": kh
        });
        let file = a.path().join("v1.json");
        std::fs::write(&file, serde_json::to_vec(&v1).unwrap()).unwrap();

        let b = Backup::open(&file, None).unwrap();
        assert!(!b.authenticated);
        let changes = b.changes_against(&local.data);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].field, "adresse");
        assert_eq!(changes[0].new, "203.0.113.66");

        let mut known = KnownHosts::load(a.path().join("k.json")).unwrap();
        let net = NetState::load(a.path());
        let r = b.restore_config(false, false, &mut local, &mut known, &net).unwrap();
        assert!(!r.applied_sensitive);
        assert_eq!(local.host(host_id).unwrap().address, "10.0.0.1", "adresse locale conservée sans confirmation");

        // Après confirmation explicite : appliqué.
        let b = Backup::open(&file, None).unwrap();
        let r = b.restore_config(false, true, &mut local, &mut known, &net).unwrap();
        assert!(r.applied_sensitive);
        assert_eq!(local.host(host_id).unwrap().address, "203.0.113.66");
    }

    #[test]
    fn merge_keeps_local_and_replace_overwrites() {
        let a = tempfile::tempdir().unwrap();
        let (inv, _) = sample_inventory(a.path());
        let b = Backup::new(inv.data.clone(), BTreeMap::new(), Corrections::default(), serde_json::Value::Null, None)
            .unwrap();
        let file = a.path().join("s.json");
        b.write_encrypted(&file, PW).unwrap();

        let c = tempfile::tempdir().unwrap();
        let (mut local, _) = sample_inventory(c.path());
        let mut known = KnownHosts::load(c.path().join("k.json")).unwrap();
        let net = NetState::load(c.path());
        let r = Backup::open(&file, Some(PW)).unwrap().restore_config(false, false, &mut local, &mut known, &net).unwrap();
        assert_eq!(r.hosts, 1);
        assert_eq!(local.data.hosts.len(), 2, "fusion : l'hôte local est conservé");
        assert_eq!(Backup::open(&file, Some(PW)).unwrap().restore_vault(&mut Vault::new(c.path().join("v")), "x").unwrap(), None);

        Backup::open(&file, Some(PW)).unwrap().restore_config(true, false, &mut local, &mut known, &net).unwrap();
        assert_eq!(local.data.hosts.len(), 1, "remplacement");

        std::fs::write(&file, b"{\"format\":\"autre\",\"version\":2}").unwrap();
        assert!(Backup::open(&file, Some(PW)).is_err());
    }
}
