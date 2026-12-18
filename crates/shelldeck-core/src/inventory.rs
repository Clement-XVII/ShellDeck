//! Inventaire des dossiers et hôtes, persisté en JSON (aucun secret ici).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;
use crate::model::{Folder, Host};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct InventoryData {
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub hosts: Vec<Host>,
}

/// Crochet appelé avec le contenu exact du fichier juste **avant** chaque écriture légitime
/// (intégrité de l'inventaire, C5 : voir `agent::integrity`).
pub type SaveHook = std::sync::Arc<dyn Fn(&[u8]) + Send + Sync>;

pub struct Inventory {
    path: PathBuf,
    pub data: InventoryData,
    save_hook: Option<SaveHook>,
}

impl Inventory {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data = if path.exists() {
            let bytes = std::fs::read(&path)?;
            serde_json::from_slice(&bytes)?
        } else {
            InventoryData::default()
        };
        Ok(Self { path, data, save_hook: None })
    }

    /// Inventaire en mémoire seulement (jamais enregistré) : instantané pour des vérifications.
    pub fn detached(data: InventoryData) -> Self {
        Self { path: PathBuf::new(), data, save_hook: None }
    }

    /// Branche le crochet d'écriture (empreinte d'intégrité, C5).
    pub fn set_save_hook(&mut self, hook: SaveHook) {
        self.save_hook = Some(hook);
    }

    /// Chemin du fichier.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Err(CoreError::Invalid("inventaire détaché : enregistrement impossible".into()));
        }
        let bytes = serde_json::to_vec_pretty(&self.data)?;
        if let Some(h) = &self.save_hook {
            h(&bytes);
        }
        atomic_write(&self.path, &bytes)?;
        Ok(())
    }

    /// Restauration : `replace` remplace tout l'inventaire ; sinon fusion par identifiant
    /// (les dossiers et hôtes de la sauvegarde écrasent ceux de même identifiant, les autres
    /// sont conservés). Renvoie (dossiers, hôtes) importés.
    pub fn import(&mut self, mut src: InventoryData, replace: bool, keep_sensitive: bool) -> Result<(usize, usize)> {
        let counts = (src.folders.len(), src.hosts.len());
        // Champs sensibles (adresse, port, protocole, rebond, identifiants, options SSH) d'un hôte
        // existant : conservés tant que l'utilisateur n'a pas confirmé leur modification.
        if keep_sensitive {
            for h in &mut src.hosts {
                if let Some(local) = self.data.hosts.iter().find(|x| x.id == h.id) {
                    copy_sensitive(local, h);
                }
            }
        }
        if replace {
            self.data = src;
        } else {
            for f in src.folders {
                match self.data.folders.iter_mut().find(|x| x.id == f.id) {
                    Some(x) => *x = f,
                    None => self.data.folders.push(f),
                }
            }
            for h in src.hosts {
                match self.data.hosts.iter_mut().find(|x| x.id == h.id) {
                    Some(x) => *x = h,
                    None => self.data.hosts.push(h),
                }
            }
        }
        // Références orphelines (dossier absent) remontées à la racine.
        let ids: HashSet<Uuid> = self.data.folders.iter().map(|f| f.id).collect();
        for f in &mut self.data.folders {
            if f.parent_id.is_some_and(|p| p == f.id || !ids.contains(&p)) {
                f.parent_id = None;
            }
        }
        for h in &mut self.data.hosts {
            if h.folder_id.is_some_and(|p| !ids.contains(&p)) {
                h.folder_id = None;
            }
        }
        self.save()?;
        Ok(counts)
    }

    pub fn host(&self, id: Uuid) -> Result<&Host> {
        self.data
            .hosts
            .iter()
            .find(|h| h.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("hôte {id}")))
    }

    pub fn folder_exists(&self, id: Uuid) -> bool {
        self.data.folders.iter().any(|f| f.id == id)
    }

    pub fn upsert_host(&mut self, mut host: Host) -> Result<Host> {
        if host.name.trim().is_empty() {
            host.name = host.address.clone();
        }
        if host.protocol == crate::model::Protocol::Local {
            return Err(CoreError::Invalid("protocole « local » réservé aux shells locaux".into()));
        }
        if host.address.trim().is_empty() && host.protocol != crate::model::Protocol::Serial {
            return Err(CoreError::Invalid("l'adresse de l'hôte est obligatoire".into()));
        }
        if let Some(f) = host.folder_id {
            if !self.folder_exists(f) {
                return Err(CoreError::NotFound(format!("dossier {f}")));
            }
        }
        crate::ssh::options::parse(&host.ssh.extra_options)?;
        if host.ssh.jump_host_id == Some(host.id) {
            return Err(CoreError::Invalid("un hôte ne peut pas être son propre rebond".into()));
        }
        host.tags = normalize_tags(&host.tags);
        match self.data.hosts.iter_mut().find(|h| h.id == host.id) {
            Some(existing) => *existing = host.clone(),
            None => self.data.hosts.push(host.clone()),
        }
        self.save()?;
        Ok(host)
    }

    /// Range `ids` dans `folder`, dans cet ordre (glisser-déposer). Les autres hôtes ne bougent pas.
    pub fn reorder_hosts(&mut self, folder: Option<Uuid>, ids: &[Uuid]) -> Result<()> {
        if let Some(f) = folder {
            if !self.folder_exists(f) {
                return Err(CoreError::NotFound(format!("dossier {f}")));
            }
        }
        for (i, id) in ids.iter().enumerate() {
            let h = self.data.hosts.iter_mut().find(|h| h.id == *id).ok_or_else(|| CoreError::NotFound(format!("hôte {id}")))?;
            h.folder_id = folder;
            h.order = Some(i as u32);
        }
        self.save()
    }

    pub fn delete_host(&mut self, id: Uuid) -> Result<()> {
        self.data.hosts.retain(|h| h.id != id);
        for h in &mut self.data.hosts {
            if h.ssh.jump_host_id == Some(id) {
                h.ssh.jump_host_id = None;
            }
        }
        self.save()
    }

    pub fn upsert_folder(&mut self, folder: Folder) -> Result<Folder> {
        if folder.name.trim().is_empty() {
            return Err(CoreError::Invalid("le nom du dossier est obligatoire".into()));
        }
        if let Some(p) = folder.parent_id {
            if p == folder.id || self.is_descendant(p, folder.id) {
                return Err(CoreError::Invalid("déplacement cyclique de dossier".into()));
            }
            if !self.folder_exists(p) {
                return Err(CoreError::NotFound(format!("dossier parent {p}")));
            }
        }
        match self.data.folders.iter_mut().find(|f| f.id == folder.id) {
            Some(existing) => *existing = folder.clone(),
            None => self.data.folders.push(folder.clone()),
        }
        self.save()?;
        Ok(folder)
    }

    /// Supprime un dossier : ses sous-dossiers et hôtes remontent d'un niveau
    /// (on ne supprime jamais d'hôtes implicitement).
    pub fn delete_folder(&mut self, id: Uuid) -> Result<()> {
        let parent = self
            .data
            .folders
            .iter()
            .find(|f| f.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("dossier {id}")))?
            .parent_id;
        for f in &mut self.data.folders {
            if f.parent_id == Some(id) {
                f.parent_id = parent;
            }
        }
        for h in &mut self.data.hosts {
            if h.folder_id == Some(id) {
                h.folder_id = parent;
            }
        }
        self.data.folders.retain(|f| f.id != id);
        self.save()
    }

    /// `candidate` est-il un descendant de `ancestor` ?
    fn is_descendant(&self, candidate: Uuid, ancestor: Uuid) -> bool {
        let mut seen = HashSet::new();
        let mut cur = Some(candidate);
        while let Some(c) = cur {
            if c == ancestor {
                return true;
            }
            if !seen.insert(c) {
                return false;
            }
            cur = self
                .data
                .folders
                .iter()
                .find(|f| f.id == c)
                .and_then(|f| f.parent_id);
        }
        false
    }

    /// Retrouve ou crée une hiérarchie de dossiers à partir d'un chemin `A/B/C`
    /// (séparateurs `/` ou `\`) sous `root`. Ne sauvegarde pas.
    pub fn ensure_folder_path(&mut self, path: &str, root: Option<Uuid>) -> Option<Uuid> {
        let mut parent = root;
        for part in path
            .split(['/', '\\'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let found = self
                .data
                .folders
                .iter()
                .find(|f| f.parent_id == parent && f.name.eq_ignore_ascii_case(part))
                .map(|f| f.id);
            parent = Some(match found {
                Some(id) => id,
                None => {
                    let id = Uuid::new_v4();
                    self.data.folders.push(Folder {
                        id,
                        name: part.to_string(),
                        parent_id: parent,
                    });
                    id
                }
            });
        }
        parent
    }
}

/// Différence sur un champ sensible entre l'hôte local et celui d'une sauvegarde.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SensitiveChange {
    pub host_id: Uuid,
    pub host_name: String,
    pub field: &'static str,
    pub old: String,
    pub new: String,
}

fn sensitive_fields(h: &Host) -> [(&'static str, String); 7] {
    let opt = |v: Option<Uuid>| v.map(|u| u.to_string()).unwrap_or_else(|| "—".into());
    [
        ("adresse", h.address.clone()),
        ("port", h.port.map(|p| p.to_string()).unwrap_or_else(|| "défaut".into())),
        ("protocole", format!("{:?}", h.protocol).to_lowercase()),
        ("hôte de rebond", opt(h.ssh.jump_host_id)),
        ("clé SSH", opt(h.key_id)),
        ("mot de passe", opt(h.password_id)),
        ("options SSH", h.ssh.extra_options.clone()),
    ]
}

/// Copie les champs sensibles de `from` vers `to`.
fn copy_sensitive(from: &Host, to: &mut Host) {
    to.address = from.address.clone();
    to.port = from.port;
    to.protocol = from.protocol;
    to.ssh.jump_host_id = from.ssh.jump_host_id;
    to.key_id = from.key_id;
    to.password_id = from.password_id;
    to.ssh.extra_options = from.ssh.extra_options.clone();
}

/// Changements sensibles qu'apporterait `incoming` aux hôtes existants de `current`.
pub fn sensitive_changes(current: &InventoryData, incoming: &InventoryData) -> Vec<SensitiveChange> {
    let mut out = Vec::new();
    for h in &incoming.hosts {
        let Some(local) = current.hosts.iter().find(|x| x.id == h.id) else { continue };
        for ((field, old), (_, new)) in sensitive_fields(local).into_iter().zip(sensitive_fields(h)) {
            if old != new {
                out.push(SensitiveChange { host_id: h.id, host_name: local.name.clone(), field, old, new });
            }
        }
    }
    out
}

pub fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim().to_lowercase();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_path_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = Inventory::load(dir.path().join("inv.json")).unwrap();
        let a = inv.ensure_folder_path("Site A/Bâtiment A", None);
        let b = inv.ensure_folder_path("site a\\Bâtiment A", None);
        assert_eq!(a, b);
        assert_eq!(inv.data.folders.len(), 2);
    }

    #[test]
    fn deleting_folder_keeps_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = Inventory::load(dir.path().join("inv.json")).unwrap();
        let f = inv.ensure_folder_path("X/Y", None).unwrap();
        let parent = inv.data.folders.iter().find(|x| x.id == f).unwrap().parent_id;
        let h = Host {
            id: Uuid::new_v4(),
            folder_id: Some(f),
            name: "pc".into(),
            address: "10.0.0.1".into(),
            protocol: Default::default(),
            port: None,
            username: None,
            key_id: None,
            password_id: None,
            paste_secret_ids: vec![],
            paste_folder_ids: vec![],
            mac: None,
            production: false,
            expected_ports: vec![],
            custom: Default::default(),
            doc_url: String::new(),
            web_url: String::new(),
            rdp_target: String::new(),
            icon: String::new(),
            order: None,
            machine_type: Default::default(),
            tags: vec![],
            favorite: false,
            notes: String::new(),
            winrm: Default::default(),
            ssh: Default::default(),
            serial: Default::default(),
            term: Default::default(),
            files: Default::default(),
        };
        inv.upsert_host(h.clone()).unwrap();
        inv.delete_folder(f).unwrap();
        assert_eq!(inv.host(h.id).unwrap().folder_id, parent);
    }
}
