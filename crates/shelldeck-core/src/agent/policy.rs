//! Politique de l'agent, scellée (F1).
//!
//! Fichier `<données>/agent-policy.json` scellé par [`crate::vault::seal_with_key`] (format
//! `shelldeck-agent-policy`, version 1, sous-clé `shelldeck-agent-policy-v1` du coffre). Échec
//! fermé : fichier absent, illisible, altéré, scellé par une autre clé ou d'une version inconnue ⇒
//! aucune autorisation.
//!
//! Le fichier contient la politique **active** et, éventuellement, une politique **en attente** :
//! toute modification qui élargit les droits de l'agent (périmètre, mode, liste blanche, limites,
//! dossier d'identifiants, runbooks, retrait d'un hôte-piège ou d'un hôte épinglé production) ne
//! prend effet qu'après [`WIDEN_DELAY_SECS`] ; une modification qui restreint s'applique tout de suite.
//!
//! `expose_prod_readonly_facts` existe pour la compatibilité du format mais ne peut pas être activé :
//! les hôtes de production restent invisibles pour l'agent (décision du demandeur).
//!
//! Production « par l'adresse » : un hôte (ou un rebond de sa chaîne) dont l'adresse normalisée
//! (casse, espaces, point final, forme canonique d'une IP littérale) est celle d'un hôte de
//! production (drapeau, épinglé, ou adresse épinglée à l'enregistrement) est traité comme de
//! production : une seconde entrée d'inventaire vers la même machine ne contourne pas I2. Aucune
//! résolution DNS n'est faite (un alias DNS différent de l'adresse de production n'est pas
//! reconnu : voir SECURITY.md).
//!
//! Empreinte du périmètre : à l'enregistrement, chaque hôte du périmètre reçoit une empreinte
//! SHA-256 de ce qui décide où et avec quoi l'agent se connecte (adresse, port, protocole, chaîne de
//! rebonds et leurs adresses / ports / identifiants, dossiers du coffre de ces identifiants, options
//! SSH et WinRM), et le contenu du dossier d'identifiants de l'agent est empreinté aussi. Toute
//! différence à l'appel ([`scope_drift`]) ⇒ refus jusqu'au ré-enregistrement de la politique (mot de
//! passe maître + A2F, délai d'élargissement) : modifier un hôte du périmètre ou glisser un
//! identifiant dans le dossier de l'agent ne contourne ni l'A2F ni le délai.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::anchor::{self, Anchors};
use crate::error::{CoreError, Result};
use crate::inventory::{Inventory, InventoryData};
use crate::model::{Host, Protocol, MAX_JUMP_HOPS};
use crate::vault::{open_with_key, seal_with_key, Vault};
use crate::winrm::WinrmAuth;

use super::rules::{validate_rule, AllowRule};
use super::runbooks::Runbook;

pub const POLICY_FILE: &str = "agent-policy.json";
pub const POLICY_KEY_PURPOSE: &str = "shelldeck-agent-policy-v1";
const FORMAT: &str = "shelldeck-agent-policy";
const VERSION: u32 = 1;
/// Délai avant effet d'une modification qui élargit les droits.
pub const WIDEN_DELAY_SECS: i64 = 60;

/// Mode d'autorisation des commandes. Chaque mode inclut le précédent :
/// - `readOnly` (défaut) : seules les règles de liste blanche « lecture seule » et les runbooks
///   marqués lecture seule s'exécutent ; tout le reste est refusé ;
/// - `approveEach` : idem, et toute autre commande attend une approbation A2F liée à son empreinte ;
/// - `autoAllowlist` : toutes les règles de la liste blanche (y compris « écriture ») s'exécutent
///   sans approbation ; le reste attend une approbation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum AgentMode {
    #[default]
    ReadOnly,
    ApproveEach,
    AutoAllowlist,
}

impl AgentMode {
    fn rank(self) -> u8 {
        match self {
            AgentMode::ReadOnly => 0,
            AgentMode::ApproveEach => 1,
            AgentMode::AutoAllowlist => 2,
        }
    }
}

/// Limites de l'agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Limits {
    /// Hôtes par appel : toujours 1 (jamais « all »).
    pub hosts_per_call: u32,
    pub calls_per_minute: u32,
    /// Taille maximale de la sortie renvoyée à l'agent (octets, après masquage).
    pub max_output_bytes: u32,
    /// Délai d'exécution maximal d'une commande (secondes).
    pub max_timeout_secs: u32,
    /// Durée maximale du bail d'activation (minutes).
    pub lease_minutes: u32,
    /// Durée de validité d'une demande d'approbation (secondes).
    pub approval_ttl_secs: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { hosts_per_call: 1, calls_per_minute: 20, max_output_bytes: 64 * 1024, max_timeout_secs: 300, lease_minutes: 30, approval_ttl_secs: 60 }
    }
}

impl Limits {
    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(CoreError::Invalid(format!("limite invalide : {m}")));
        if self.hosts_per_call != 1 {
            return bad("un seul hôte par appel");
        }
        if !(1..=120).contains(&self.calls_per_minute) {
            return bad("appels par minute entre 1 et 120");
        }
        if !(1024..=512 * 1024).contains(&self.max_output_bytes) {
            return bad("taille de sortie entre 1 Kio et 512 Kio");
        }
        if !(1..=3600).contains(&self.max_timeout_secs) {
            return bad("délai d'exécution entre 1 et 3600 s");
        }
        if !(1..=480).contains(&self.lease_minutes) {
            return bad("bail entre 1 et 480 minutes");
        }
        if !(15..=300).contains(&self.approval_ttl_secs) {
            return bad("validité d'une approbation entre 15 et 300 s");
        }
        Ok(())
    }

    fn wider_than(&self, o: &Limits) -> bool {
        self.calls_per_minute > o.calls_per_minute
            || self.max_output_bytes > o.max_output_bytes
            || self.max_timeout_secs > o.max_timeout_secs
            || self.lease_minutes > o.lease_minutes
            || self.approval_ttl_secs > o.approval_ttl_secs
            || self.hosts_per_call > o.hosts_per_call
    }
}

/// Runbook autorisé sans approbation (lecture seule) : nom + empreinte du script au moment de
/// l'enregistrement (un script modifié sous le même nom perd ce statut).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct RunbookPin {
    pub name: String,
    pub sha256: String,
}

/// Politique effective (scellée).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentPolicy {
    /// Hôtes autorisés (UUID), résolus à l'enregistrement. Un nouvel hôte n'y entre jamais seul.
    pub scope: Vec<Uuid>,
    /// Origine du périmètre (affichage) : étiquettes et dossiers résolus à l'enregistrement.
    #[serde(default)]
    pub scope_tags: Vec<String>,
    #[serde(default)]
    pub scope_folders: Vec<Uuid>,
    /// Hôtes considérés production au moment de l'enregistrement (en plus de `Host.production`).
    pub pinned_production: Vec<Uuid>,
    pub mode: AgentMode,
    #[serde(default)]
    pub allowlist: Vec<AllowRule>,
    pub limits: Limits,
    /// Dossier du coffre dont l'agent peut utiliser les identifiants (aucun = hôtes sans identifiant).
    pub credential_folder: Option<Uuid>,
    /// Hôtes-pièges : tout accès coupe le pont.
    #[serde(default)]
    pub decoys: Vec<Uuid>,
    /// Empreintes SHA-256 des clés dont les runbooks signés sont acceptés.
    #[serde(default)]
    pub runbook_signers: Vec<String>,
    #[serde(default)]
    pub read_only_runbooks: Vec<RunbookPin>,
    /// Toujours faux : non pris en charge (production invisible).
    #[serde(default)]
    pub expose_prod_readonly_facts: bool,
    /// Adresses normalisées des hôtes de production au moment de l'enregistrement : changer
    /// l'adresse d'un hôte de production dans l'inventaire ne libère pas l'ancienne.
    #[serde(default)]
    pub pinned_production_addresses: Vec<String>,
    /// Empreinte de chaque hôte du périmètre à l'enregistrement (voir [`host_fingerprint`]).
    #[serde(default)]
    pub scope_fingerprints: BTreeMap<Uuid, String>,
    /// Empreinte du contenu du dossier d'identifiants de l'agent (voir [`folder_fingerprint`]).
    #[serde(default)]
    pub credential_folder_fingerprint: Option<String>,
    pub saved_at: DateTime<Utc>,
    pub effective_at: DateTime<Utc>,
}

/// Index sans secret des identifiants du coffre : dossiers existants et dossier de chaque
/// identifiant.
#[derive(Debug, Clone, Default)]
pub struct CredIndex {
    pub folders: Vec<Uuid>,
    pub cred_folder: BTreeMap<Uuid, Option<Uuid>>,
}

impl CredIndex {
    /// Index du coffre (déverrouillé).
    pub fn from_vault(v: &Vault) -> Result<Self> {
        Ok(CredIndex {
            folders: v.folders()?.into_iter().map(|f| f.id).collect(),
            cred_folder: v.list()?.into_iter().map(|c| (c.id, c.folder_id)).collect(),
        })
    }
}

/// Adresse normalisée : espaces, casse, crochets IPv6 et point final retirés ; IP littérale sous
/// forme canonique (IPv4 projetée en IPv6 ramenée en IPv4).
pub fn normalize_address(a: &str) -> String {
    let t = a.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    match t.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        Ok(ip) => ip.to_string(),
        Err(_) => t,
    }
}

/// Adresses normalisées considérées comme de production : drapeau de l'inventaire, hôtes épinglés,
/// adresses épinglées dans la politique.
fn production_addresses(inv: &InventoryData, policy: &AgentPolicy) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = policy.pinned_production_addresses.iter().map(|a| normalize_address(a)).collect();
    for h in inv.hosts.iter().filter(|h| h.production || policy.pinned_production.contains(&h.id)) {
        set.insert(normalize_address(&h.address));
    }
    set.retain(|a| !a.is_empty());
    set
}

/// Raison pour laquelle un hôte WinRM n'est jamais confié à l'agent, ou `None`.
pub fn winrm_unsafe(h: &Host) -> Option<&'static str> {
    if h.protocol != Protocol::Winrm {
        return None;
    }
    if h.winrm.auth == WinrmAuth::Credssp {
        return Some("WinRM avec CredSSP (délégation des identifiants)");
    }
    if h.winrm.skip_cert_check {
        return Some("WinRM sans vérification du certificat");
    }
    if h.winrm.auth == WinrmAuth::Basic && !h.winrm.https {
        return Some("WinRM en authentification Basic sur HTTP");
    }
    None
}

/// Empreinte (SHA-256 hex) de ce qui décide où et avec quoi l'agent se connecte à `id` : pour
/// l'hôte et chaque rebond, adresse, port effectif, protocole, type, utilisateur, identifiants et
/// leur dossier du coffre, options SSH (rebond, options supplémentaires…) et WinRM.
pub fn host_fingerprint(inv: &InventoryData, creds: &CredIndex, id: Uuid) -> String {
    let Some(chain) = chain_ids(inv, id) else { return "chaîne-invalide".into() };
    let hops: Vec<serde_json::Value> = chain
        .iter()
        .map(|hid| match inv.hosts.iter().find(|h| h.id == *hid) {
            None => serde_json::json!({ "id": hid, "absent": true }),
            Some(h) => {
                let cred = |c: Option<Uuid>| c.map(|c| serde_json::json!({ "id": c, "folder": creds.cred_folder.get(&c).copied().flatten(), "exists": creds.cred_folder.contains_key(&c) }));
                serde_json::json!({
                    "id": h.id,
                    "address": normalize_address(&h.address),
                    "rawAddress": h.address,
                    "port": h.effective_port(),
                    "protocol": h.protocol,
                    "machineType": h.machine_type,
                    "username": h.username,
                    "key": cred(h.key_id),
                    "password": cred(h.password_id),
                    "enable": cred(h.ssh.enable_password_id),
                    "ssh": serde_json::to_value(&h.ssh).unwrap_or(serde_json::Value::Null),
                    "winrm": serde_json::to_value(&h.winrm).unwrap_or(serde_json::Value::Null),
                })
            }
        })
        .collect();
    super::sha256_hex(serde_json::Value::Array(hops).to_string().as_bytes())
}

/// Empreinte de l'ensemble des identifiants du dossier de l'agent.
pub fn folder_fingerprint(creds: &CredIndex, folder: Option<Uuid>) -> String {
    let Some(f) = folder else { return "aucun-dossier".into() };
    let ids: BTreeSet<Uuid> = creds.cred_folder.iter().filter(|(_, d)| **d == Some(f)).map(|(id, _)| *id).collect();
    super::sha256_hex(serde_json::to_string(&ids).unwrap_or_default().as_bytes())
}

/// Différence entre l'état actuel (inventaire, coffre) et les empreintes enregistrées avec la
/// politique : description de la première différence, ou `None`. Un hôte supprimé n'est pas une
/// différence (il devient simplement inconnu).
pub fn scope_drift(inv: &InventoryData, creds: &CredIndex, p: &AgentPolicy) -> Option<String> {
    if !p.scope.is_empty() && p.scope_fingerprints.is_empty() {
        return Some("politique enregistrée par une version précédente (sans empreinte du périmètre)".into());
    }
    for id in &p.scope {
        let Some(h) = inv.hosts.iter().find(|h| h.id == *id) else { continue };
        if p.scope_fingerprints.get(id).map(String::as_str) != Some(host_fingerprint(inv, creds, *id).as_str()) {
            return Some(format!("hôte « {} » modifié (adresse, port, rebond, identifiants ou réglages de connexion)", super::short(&h.name, 80)));
        }
    }
    if p.credential_folder.is_some() && p.credential_folder_fingerprint.as_deref() != Some(folder_fingerprint(creds, p.credential_folder).as_str()) {
        return Some("dossier d'identifiants de l'agent modifié (identifiant ajouté ou retiré)".into());
    }
    None
}

/// Politique saisie dans l'interface (avant résolution).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyInput {
    pub hosts: Vec<Uuid>,
    pub tags: Vec<String>,
    pub folders: Vec<Uuid>,
    /// Hôtes à retirer explicitement de la liste épinglée production (s'ils ne sont plus marqués
    /// production dans l'inventaire).
    pub unpin: Vec<Uuid>,
    pub mode: AgentMode,
    pub allowlist: Vec<AllowRule>,
    pub limits: Limits,
    pub credential_folder: Option<Uuid>,
    pub decoys: Vec<Uuid>,
    pub runbook_signers: Vec<String>,
    /// Noms des runbooks autorisés sans approbation.
    pub read_only_runbooks: Vec<String>,
    pub expose_prod_readonly_facts: bool,
}

/// Contenu du fichier scellé.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PolicyFile {
    active: Option<AgentPolicy>,
    pending: Option<AgentPolicy>,
}

/// État du fichier de politique.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum PolicyState {
    /// Aucun fichier : rien n'est autorisé.
    Missing,
    /// Politique effective et, le cas échéant, élargissement en attente (date d'effet).
    Ok { policy: AgentPolicy, pending_at: Option<DateTime<Utc>> },
    /// Fichier illisible, altéré, d'une autre clé ou d'une version inconnue.
    Tampered(String),
}

impl PolicyState {
    pub fn policy(&self) -> Option<&AgentPolicy> {
        match self {
            PolicyState::Ok { policy, .. } => Some(policy),
            _ => None,
        }
    }
}

/// Lit le fichier scellé (ancre anti-retour arrière vérifiée) et renvoie la politique effective
/// à `now`.
pub fn load(dir: &Path, key: &[u8; 32], now: DateTime<Utc>, anchors: &dyn Anchors) -> PolicyState {
    match read_file(dir, key, anchors) {
        Ok(None) => PolicyState::Missing,
        Ok(Some(f)) => effective(f, now),
        Err(e) => PolicyState::Tampered(e.to_string()),
    }
}

fn effective(f: PolicyFile, now: DateTime<Utc>) -> PolicyState {
    match (f.active, f.pending) {
        (_, Some(p)) if p.effective_at <= now => PolicyState::Ok { policy: p, pending_at: None },
        (Some(a), p) => PolicyState::Ok { policy: a, pending_at: p.map(|p| p.effective_at) },
        // Élargissement en attente sans politique active : rien n'est autorisé avant l'échéance.
        (None, Some(p)) => {
            let mut empty = p.clone();
            empty.scope.clear();
            empty.allowlist.clear();
            empty.read_only_runbooks.clear();
            empty.mode = AgentMode::ReadOnly;
            PolicyState::Ok { policy: empty, pending_at: Some(p.effective_at) }
        }
        (None, None) => PolicyState::Missing,
    }
}

fn read_file(dir: &Path, key: &[u8; 32], anchors: &dyn Anchors) -> Result<Option<PolicyFile>> {
    let Some(bytes) = anchor::read_checked(anchors, anchor::AGENT_POLICY, &dir.join(POLICY_FILE))? else { return Ok(None) };
    let plain = open_with_key(FORMAT, VERSION, &bytes, key)?;
    let f: PolicyFile = serde_json::from_slice(&plain).map_err(|_| CoreError::Invalid("politique de l'agent illisible".into()))?;
    for p in f.active.iter().chain(f.pending.iter()) {
        if p.expose_prod_readonly_facts || p.limits.validate().is_err() {
            return Err(CoreError::Invalid("politique de l'agent incohérente".into()));
        }
    }
    Ok(Some(f))
}

fn write_file(dir: &Path, key: &[u8; 32], f: &PolicyFile, anchors: &dyn Anchors) -> Result<()> {
    let plain = Zeroizing::new(serde_json::to_vec(f)?);
    let sealed = seal_with_key(FORMAT, VERSION, &plain, key)?;
    anchor::write(anchors, anchor::AGENT_POLICY, &dir.join(POLICY_FILE), &sealed)
}

/// Hôtes de la chaîne de rebonds de `id` (lui compris), comme `ssh::build_chain`. `None` : chaîne
/// introuvable, cyclique ou trop longue (échec fermé).
pub fn chain_ids(inv: &InventoryData, id: Uuid) -> Option<Vec<Uuid>> {
    let mut out = Vec::new();
    let mut cur = id;
    for _ in 0..=MAX_JUMP_HOPS {
        if out.contains(&cur) {
            return None;
        }
        let h = inv.hosts.iter().find(|h| h.id == cur)?;
        out.push(cur);
        match h.ssh.jump_host_id.filter(|_| h.protocol == Protocol::Ssh) {
            Some(next) => cur = next,
            None => return Some(out),
        }
    }
    None
}

/// Production au sens de l'agent : drapeau `production` sur la chaîne (inventaire) OU hôte épinglé
/// production dans la politique sur la chaîne OU adresse (normalisée) d'un hôte de la chaîne égale
/// à celle d'un hôte de production. Échec fermé.
pub fn is_production_for_agent(inv: &Inventory, policy: &AgentPolicy, id: Uuid) -> bool {
    if crate::model::is_production_chain(inv, id) {
        return true;
    }
    let Some(chain) = chain_ids(&inv.data, id) else { return true };
    if chain.iter().any(|h| policy.pinned_production.contains(h)) {
        return true;
    }
    let prod = production_addresses(&inv.data, policy);
    chain.iter().any(|hid| match inv.data.hosts.iter().find(|h| h.id == *hid) {
        Some(h) => prod.contains(&normalize_address(&h.address)),
        None => true,
    })
}

/// Vrai si `new` donne à l'agent un droit que `old` ne donnait pas.
pub fn widens(old: &AgentPolicy, new: &AgentPolicy) -> bool {
    let sub = |a: &[Uuid], b: &[Uuid]| a.iter().all(|x| b.contains(x));
    !sub(&new.scope, &old.scope)
        || new.mode.rank() > old.mode.rank()
        || new.allowlist.iter().any(|r| !old.allowlist.contains(r))
        || new.limits.wider_than(&old.limits)
        || new.credential_folder != old.credential_folder
        || !sub(&old.decoys, &new.decoys)
        || !sub(&old.pinned_production, &new.pinned_production)
        || new.runbook_signers.iter().any(|s| !old.runbook_signers.contains(s))
        || new.read_only_runbooks.iter().any(|r| !old.read_only_runbooks.contains(r))
        || old.pinned_production_addresses.iter().any(|a| !new.pinned_production_addresses.contains(a))
        // Hôte du périmètre modifié (nouvelle empreinte acceptée) ou dossier d'identifiants changé.
        || new.scope_fingerprints.iter().any(|(id, fp)| old.scope_fingerprints.get(id).is_some_and(|o| o != fp))
        || (old.scope_fingerprints.is_empty() && !new.scope.is_empty())
        || new.credential_folder_fingerprint != old.credential_folder_fingerprint
}

/// Résultat d'un enregistrement.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveOutcome {
    pub policy: AgentPolicy,
    /// Vrai si la politique élargit les droits : effet différé.
    pub widened: bool,
    pub effective_at: DateTime<Utc>,
    pub warnings: Vec<String>,
}

/// Dossiers d'inventaire `roots` et leurs sous-dossiers.
fn folder_tree(inv: &InventoryData, roots: &[Uuid]) -> BTreeSet<Uuid> {
    let mut all: BTreeSet<Uuid> = roots.iter().copied().collect();
    loop {
        let more: Vec<Uuid> = inv
            .folders
            .iter()
            .filter(|f| f.parent_id.is_some_and(|p| all.contains(&p)) && !all.contains(&f.id))
            .map(|f| f.id)
            .collect();
        if more.is_empty() {
            return all;
        }
        all.extend(more);
    }
}

/// Construit la politique à partir de la saisie : résolution des étiquettes et dossiers en UUID,
/// épinglage production (précédent ∪ hôtes actuellement production − retraits explicites d'hôtes
/// qui ne sont plus production), retrait des hôtes production et pièges du périmètre, validation.
pub fn resolve(
    input: &PolicyInput,
    inv: &Inventory,
    previous: Option<&AgentPolicy>,
    creds: &CredIndex,
    runbooks: &[Runbook],
    now: DateTime<Utc>,
) -> Result<(AgentPolicy, Vec<String>)> {
    let vault_folders = &creds.folders;
    let mut warnings = Vec::new();
    if input.expose_prod_readonly_facts {
        return Err(CoreError::Invalid(
            "l'exposition des informations des hôtes de production à l'agent n'est pas prise en charge : la production reste invisible".into(),
        ));
    }
    input.limits.validate()?;
    let data = &inv.data;
    let exists = |id: &Uuid| data.hosts.iter().any(|h| h.id == *id);

    // Production épinglée.
    let mut pinned: BTreeSet<Uuid> = previous.map(|p| p.pinned_production.iter().copied().collect()).unwrap_or_default();
    for h in data.hosts.iter().filter(|h| h.production) {
        pinned.insert(h.id);
    }
    for id in &input.unpin {
        if data.hosts.iter().any(|h| h.id == *id && h.production) {
            warnings.push("un hôte encore marqué production dans l'inventaire reste épinglé".into());
        } else {
            pinned.remove(id);
        }
    }

    // Périmètre.
    let mut scope: BTreeSet<Uuid> = BTreeSet::new();
    for id in &input.hosts {
        if exists(id) {
            scope.insert(*id);
        } else {
            warnings.push(format!("hôte {id} introuvable : ignoré"));
        }
    }
    let tags: Vec<String> = input.tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    for h in data.hosts.iter().filter(|h| h.tags.iter().any(|t| tags.iter().any(|x| x.eq_ignore_ascii_case(t)))) {
        scope.insert(h.id);
    }
    let folders = folder_tree(data, &input.folders);
    for h in data.hosts.iter().filter(|h| h.folder_id.is_some_and(|f| folders.contains(&f))) {
        scope.insert(h.id);
    }
    let decoys: BTreeSet<Uuid> = input.decoys.iter().copied().filter(exists).collect();
    // Adresses de production : celles d'avant (jamais oubliées sans retrait explicite de l'hôte
    // épinglé) et celles des hôtes épinglés actuels.
    let mut prod_addrs: BTreeSet<String> = previous.map(|p| p.pinned_production_addresses.iter().cloned().collect()).unwrap_or_default();
    // Retrait explicite d'un épinglage : l'adresse actuelle de l'hôte retiré est libérée (sauf si
    // un autre hôte épinglé la porte : ré-ajoutée juste après).
    for h in data.hosts.iter().filter(|h| input.unpin.contains(&h.id) && !pinned.contains(&h.id)) {
        prod_addrs.remove(&normalize_address(&h.address));
    }
    for h in data.hosts.iter().filter(|h| pinned.contains(&h.id)) {
        let a = normalize_address(&h.address);
        if !a.is_empty() {
            prod_addrs.insert(a);
        }
    }
    let probe = AgentPolicy {
        scope: vec![],
        scope_tags: vec![],
        scope_folders: vec![],
        pinned_production: pinned.iter().copied().collect(),
        mode: AgentMode::ReadOnly,
        allowlist: vec![],
        limits: Limits::default(),
        credential_folder: None,
        decoys: vec![],
        runbook_signers: vec![],
        read_only_runbooks: vec![],
        expose_prod_readonly_facts: false,
        pinned_production_addresses: prod_addrs.iter().cloned().collect(),
        scope_fingerprints: BTreeMap::new(),
        credential_folder_fingerprint: None,
        saved_at: now,
        effective_at: now,
    };
    let before = scope.len();
    scope.retain(|id| !is_production_for_agent(inv, &probe, *id));
    if scope.len() < before {
        warnings.push(format!("{} hôte(s) de production (ou joint(s) par un rebond de production) exclu(s) du périmètre", before - scope.len()));
    }
    let before = scope.len();
    scope.retain(|id| !decoys.contains(id));
    if scope.len() < before {
        warnings.push("les hôtes-pièges ne peuvent pas faire partie du périmètre".into());
    }
    let protocols_ok = |id: &Uuid| data.hosts.iter().any(|h| h.id == *id && matches!(h.protocol, Protocol::Ssh | Protocol::Winrm));
    let before = scope.len();
    scope.retain(protocols_ok);
    if scope.len() < before {
        warnings.push("seuls les hôtes SSH et WinRM peuvent être confiés à l'agent".into());
    }
    // WinRM risqué (CredSSP, certificat non vérifié, Basic sur HTTP), cible ou rebond : exclu.
    let mut unsafe_winrm: Vec<String> = Vec::new();
    scope.retain(|id| {
        let chain = chain_ids(data, *id).unwrap_or_else(|| vec![*id]);
        let bad = chain.iter().filter_map(|hid| data.hosts.iter().find(|h| h.id == *hid)).find_map(|h| winrm_unsafe(h).map(|why| (h.name.clone(), why)));
        if let Some((name, why)) = bad {
            unsafe_winrm.push(format!("« {} » ({why})", super::short(&name, 80)));
            return false;
        }
        true
    });
    if !unsafe_winrm.is_empty() {
        warnings.push(format!("hôte(s) exclu(s) du périmètre, connexion WinRM non sûre pour l'agent : {}", unsafe_winrm.join(", ")));
    }

    // Liste blanche.
    let mut allowlist: Vec<AllowRule> = Vec::new();
    for r in &input.allowlist {
        validate_rule(r).map_err(CoreError::Invalid)?;
        let r = AllowRule { pattern: super::rules::normalize(&r.pattern), ..r.clone() };
        if !allowlist.contains(&r) {
            allowlist.push(r);
        }
    }
    if allowlist.len() > 500 {
        return Err(CoreError::Invalid("liste blanche trop longue (500 règles au plus)".into()));
    }

    if let Some(f) = input.credential_folder {
        if !vault_folders.contains(&f) {
            return Err(CoreError::Invalid("dossier d'identifiants introuvable dans le coffre".into()));
        }
    } else {
        warnings.push("aucun dossier d'identifiants : seuls les hôtes sans identifiant du coffre seront joignables".into());
    }

    let mut signers: Vec<String> = Vec::new();
    for s in &input.runbook_signers {
        let s = s.trim();
        if !s.starts_with("SHA256:") || s.len() > 100 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CoreError::Invalid("empreinte de signataire invalide (format « SHA256:… » attendu)".into()));
        }
        if !signers.iter().any(|x| x == s) {
            signers.push(s.to_string());
        }
    }
    let mut pins = Vec::new();
    for name in &input.read_only_runbooks {
        let rb = runbooks
            .iter()
            .find(|r| r.name == *name)
            .ok_or_else(|| CoreError::Invalid(format!("runbook « {} » introuvable ou non signé par un signataire approuvé", super::short(name, 80))))?;
        if !super::rules::backdoor_findings(&rb.script).is_empty() {
            return Err(CoreError::Invalid(format!("runbook « {} » : motif sensible, ne peut pas être en lecture seule", super::short(name, 80))));
        }
        pins.push(RunbookPin { name: rb.name.clone(), sha256: rb.sha256.clone() });
    }
    pins.sort();
    pins.dedup();

    let scope_fingerprints: BTreeMap<Uuid, String> = scope.iter().map(|id| (*id, host_fingerprint(data, creds, *id))).collect();
    let mut policy = AgentPolicy {
        scope_fingerprints,
        credential_folder_fingerprint: Some(folder_fingerprint(creds, input.credential_folder)),
        pinned_production_addresses: prod_addrs.into_iter().collect(),
        scope: scope.into_iter().collect(),
        scope_tags: tags,
        scope_folders: input.folders.clone(),
        pinned_production: pinned.into_iter().collect(),
        mode: input.mode,
        allowlist,
        limits: input.limits.clone(),
        credential_folder: input.credential_folder,
        decoys: decoys.into_iter().collect(),
        runbook_signers: signers,
        read_only_runbooks: pins,
        expose_prod_readonly_facts: false,
        saved_at: now,
        effective_at: now,
    };
    let widened = previous.is_none_or(|p| widens(p, &policy));
    if widened {
        policy.effective_at = now + Duration::seconds(WIDEN_DELAY_SECS);
    }
    Ok((policy, warnings))
}

/// Enregistre une politique résolue : élargissement ⇒ en attente jusqu'à `effective_at` (la
/// politique active reste en vigueur) ; sinon effet immédiat et abandon de toute attente.
pub fn save(dir: &Path, key: &[u8; 32], policy: AgentPolicy, previous_effective: Option<&AgentPolicy>, warnings: Vec<String>, anchors: &dyn Anchors) -> Result<SaveOutcome> {
    let widened = policy.effective_at > policy.saved_at;
    // Fichier actuel : altéré ⇒ on repart de zéro (la nouvelle politique, saisie avec mot de passe
    // maître et A2F, remplace un fichier illisible).
    let mut file = read_file(dir, key, anchors).ok().flatten().unwrap_or_default();
    // La politique effective devient la politique active (promotion d'une attente échue).
    file.active = previous_effective.cloned();
    if widened {
        file.pending = Some(policy.clone());
    } else {
        file.active = Some(policy.clone());
        file.pending = None;
    }
    write_file(dir, key, &file, anchors)?;
    Ok(SaveOutcome { effective_at: policy.effective_at, widened, policy, warnings })
}

/// Annule un élargissement en attente (restreindre ne demande pas d'A2F).
pub fn cancel_pending(dir: &Path, key: &[u8; 32], anchors: &dyn Anchors) -> Result<bool> {
    let Some(mut file) = read_file(dir, key, anchors)? else { return Ok(false) };
    if file.pending.take().is_none() {
        return Ok(false);
    }
    write_file(dir, key, &file, anchors)?;
    Ok(true)
}

/// Politique en attente (affichage).
pub fn pending(dir: &Path, key: &[u8; 32], anchors: &dyn Anchors) -> Option<AgentPolicy> {
    read_file(dir, key, anchors).ok().flatten().and_then(|f| f.pending)
}

/// Ancres partagées d'un coffre derrière un `Mutex` (application).
pub fn vault_anchors(v: Arc<std::sync::Mutex<Vault>>) -> Arc<dyn Anchors> {
    v
}
