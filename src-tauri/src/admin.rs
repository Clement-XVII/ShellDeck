//! Commandes Tauri des phases 2 et 4 : actions de masse, journal, moniteur réseau.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use shelldeck_core::history::HistoryEntry;
use shelldeck_core::mass::{self, MassAction, MassContext, MassEvent, PreparedTarget};
use shelldeck_core::model::Protocol;
use shelldeck_core::netscan::{self, ports, HostResult, LocalSubnet, RangeCheck, SweepEvent, SweepOptions};
use shelldeck_core::ssh;
use shelldeck_core::CoreError;
use tauri::ipc::Channel;
use tauri::State;
use uuid::Uuid;

use crate::{AppState, CmdResult};

/// Lance une tâche annulable et l'enregistre (le verrou évite la course avec sa fin rapide).
fn spawn_job(state: &AppState, fut: impl std::future::Future<Output = ()> + Send + 'static) -> Uuid {
    spawn_job_with_id(state, Uuid::new_v4(), fut)
}

/// Variante avec identifiant imposé (le même sert à l'historique et à l'annulation).
fn spawn_job_with_id(state: &AppState, id: Uuid, fut: impl std::future::Future<Output = ()> + Send + 'static) -> Uuid {
    let jobs = state.jobs.clone();
    let mut guard = state.jobs.lock().unwrap();
    // Runtime Tauri : utilisable aussi depuis une commande synchrone (thread principal).
    let handle = tauri::async_runtime::spawn(async move {
        fut.await;
        jobs.lock().unwrap().remove(&id);
    });
    guard.insert(id, handle);
    id
}

#[tauri::command]
pub fn job_cancel(state: State<'_, AppState>, id: Uuid) {
    if let Some(h) = state.jobs.lock().unwrap().remove(&id) {
        h.abort();
    }
}

// ───────────────────────────── Actions de masse ─────────────────────────────

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn mass_run(
    state: State<'_, AppState>,
    host_ids: Vec<Uuid>,
    mut action: MassAction,
    limit: usize,
    trust_unknown: bool,
    max_auth_failures: Option<usize>,
    waves: Option<mass::WavePlan>,
    on_event: Channel<MassEvent>,
    confirm_production: Option<bool>,
) -> CmdResult<Uuid> {
    if host_ids.is_empty() {
        return Err(CoreError::Invalid("aucun hôte sélectionné".into()));
    }
    // Production (C3) : barrière côté Rust, indépendante des garde-fous de l'interface.
    let production = {
        let inv = state.inventory.lock().unwrap();
        check_production(&inv, &host_ids, &action, confirm_production == Some(true))?
    };
    match &mut action {
        // L'interface transmet le jeton du fichier / dossier choisi, jamais un chemin (S11).
        MassAction::Upload { local_path, remote_dir } => {
            let p = state.grants.path(local_path, false)?;
            if !p.exists() {
                return Err(CoreError::NotFound(p.to_string_lossy().into_owned()));
            }
            *local_path = p.to_string_lossy().into_owned();
            if remote_dir.trim().is_empty() {
                return Err(CoreError::Invalid("dossier distant obligatoire".into()));
            }
        }
        MassAction::Command { script, .. } if script.trim().is_empty() => {
            return Err(CoreError::Invalid("commande vide".into()))
        }
        _ => {}
    }
    // Clés SSH (F7) : clé publique, clé privée de vérification et empreintes connues, depuis le coffre.
    let mut verify_key = None;
    let mut vault_fingerprints = Vec::new();
    if let MassAction::Keys { op, key_id, public_key, verify, .. } = &mut action {
        let vault = state.vault.lock().unwrap();
        vault_fingerprints = vault
            .list()?
            .into_iter()
            .filter_map(|c| c.fingerprint.map(|fp| (fp, c.name)))
            .collect();
        if *op != mass::KeyOp::Audit {
            let id = key_id.ok_or_else(|| CoreError::Invalid("choisissez une clé du coffre".into()))?;
            let summary = vault.list()?.into_iter().find(|c| c.id == id).ok_or_else(|| CoreError::NotFound("clé du coffre".into()))?;
            *public_key = summary.public_key.ok_or_else(|| CoreError::Invalid("cette entrée du coffre n'est pas une clé SSH".into()))?;
            if *verify && *op == mass::KeyOp::Deploy {
                if let shelldeck_core::vault::CredentialSecret::SshKey { private_key, passphrase, .. } = &vault.get(id)?.secret {
                    verify_key = Some(Arc::new(ssh::keys::decode(private_key.expose(), passphrase.as_ref())?));
                }
            }
        }
    }
    let targets: Vec<PreparedTarget> = {
        let inv = state.inventory.lock().unwrap();
        let vault = state.vault.lock().unwrap();
        mass::prepare_targets(&inv, &vault, &host_ids, &action, trust_unknown)
    };
    let ctx = MassContext {
        known: state.known.clone(),
        history: state.history.clone(),
        // Redémarrages Windows Update : concurrence plafonnée pour ne pas tout redémarrer d'un coup.
        limit: match &action {
            MassAction::WindowsUpdate { reboot: true, .. } => limit.min(8),
            _ => limit,
        },
        max_auth_failures: max_auth_failures.unwrap_or(3),
        configs_dir: Some(state.configs_dir.clone()),
        verify_key,
        vault_fingerprints,
        facts_dir: Some(state.data_dir.clone()),
        waves: waves.clone(),
        wave_gate: None,
    };
    // Masquage par valeur (C4) de ce qui part vers l'interface.
    let masker = state.masker.clone();
    let sink: mass::MassSink = Arc::new(move |e| {
        let _ = on_event.send(crate::security::mask_event(&masker, e));
    });
    let confirmed = if production > 0 { format!(" [production confirmée : {production} hôte(s)]") } else { String::new() };
    state.audit.log("action de masse", &format!("{} hôte(s)", targets.len()), &format!("{}{confirmed}", action_label(&action)));
    let job = Uuid::new_v4();
    let mut ctx = ctx;
    if waves.is_some() {
        let gate = Arc::new(tokio::sync::Notify::new());
        state.wave_gates.lock().unwrap().insert(job, gate.clone());
        ctx.wave_gate = Some(gate);
    }
    let gates = state.wave_gates.clone();
    Ok(spawn_job_with_id(&state, job, async move {
        mass::run(job, targets, action, ctx, sink).await;
        gates.lock().unwrap().remove(&job);
    }))
}

/// Vrai si l'action agit sur l'hôte (exécution, transfert, mises à jour, clés). Les actions en
/// lecture seule (sauvegarde de configuration, collecte, audit des clés) et le réveil seul n'en
/// font pas partie ; un réveil suivi d'une action est jugé sur cette action.
fn acts_on_host(a: &MassAction) -> bool {
    match a {
        MassAction::Command { .. } | MassAction::Playbook { .. } | MassAction::Cli { .. } | MassAction::Upload { .. } | MassAction::WindowsUpdate { .. } => true,
        MassAction::Keys { op, .. } => *op != mass::KeyOp::Audit,
        MassAction::Wake { then, .. } => then.as_deref().is_some_and(acts_on_host),
        MassAction::ConfigBackup | MassAction::Collect => false,
    }
}

/// Refuse une action sur des hôtes de production (directement ou via un rebond de production)
/// sans confirmation explicite. Renvoie le nombre d'hôtes de production concernés.
fn check_production(inv: &shelldeck_core::inventory::Inventory, host_ids: &[Uuid], action: &MassAction, confirmed: bool) -> CmdResult<usize> {
    if !acts_on_host(action) {
        return Ok(0);
    }
    let prod: Vec<String> = host_ids
        .iter()
        .filter(|id| shelldeck_core::model::is_production_chain(inv, **id))
        .map(|id| inv.host(*id).map(|h| h.name.clone()).unwrap_or_else(|_| id.to_string()))
        .collect();
    if !prod.is_empty() && !confirmed {
        let mut names = prod.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        if prod.len() > 5 {
            names.push('…');
        }
        return Err(CoreError::Invalid(format!(
            "production : action refusée sur {} hôte(s) de production ou joint(s) par un rebond de production ({names}) sans confirmation renforcée",
            prod.len()
        )));
    }
    Ok(prod.len())
}

#[tauri::command]
pub fn history_list(state: State<'_, AppState>, host_id: Option<Uuid>, limit: Option<usize>) -> CmdResult<Vec<HistoryEntry>> {
    state.history.list(host_id, limit.unwrap_or(500))
}

// ───────────────────────────── Moniteur réseau ─────────────────────────────

#[tauri::command]
pub fn net_local_subnets() -> Vec<LocalSubnet> {
    netscan::local_subnets()
}

#[tauri::command]
pub fn net_check_range(state: State<'_, AppState>, cidr: String) -> CmdResult<RangeCheck> {
    state.net.check_range(&cidr)
}

#[tauri::command]
pub fn net_sweep(
    state: State<'_, AppState>,
    cidr: String,
    options: SweepOptions,
    allow_public: bool,
    on_event: Channel<SweepEvent>,
) -> CmdResult<Uuid> {
    // Validation synchrone pour renvoyer immédiatement les refus (taille, plage publique).
    let check = state.net.check_range(&cidr)?;
    if check.hosts > netscan::MAX_HOSTS {
        return Err(CoreError::Invalid(format!("plage trop grande ({} hôtes, maximum un /20)", check.hosts)));
    }
    if !check.private && !allow_public {
        return Err(CoreError::Invalid("plage non privée : confirmation explicite requise".into()));
    }
    let net = state.net.clone();
    let ch = on_event.clone();
    let sink: Arc<dyn Fn(SweepEvent) + Send + Sync> = Arc::new(move |e| {
        let _ = ch.send(e);
    });
    Ok(spawn_job(&state, async move {
        if let Err(e) = netscan::sweep(&cidr, options, allow_public, net, sink).await {
            tracing::warn!("balayage {cidr} : {e}");
        }
    }))
}

#[derive(Serialize, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PortScanEvent {
    Open { port: ports::PortResult },
    Progress { done: usize, total: usize },
    #[serde(rename_all = "camelCase")]
    Done { open: usize, total: usize, elapsed_ms: u64 },
}

#[tauri::command]
pub fn net_port_scan(
    state: State<'_, AppState>,
    ip: String,
    ports_spec: String,
    timeout_ms: u64,
    concurrency: usize,
    banner: bool,
    on_event: Channel<PortScanEvent>,
) -> CmdResult<Uuid> {
    let addr: Ipv4Addr = ip
        .trim()
        .parse()
        .map_err(|_| CoreError::Invalid(format!("adresse IPv4 invalide : {ip}")))?;
    let list = ports::parse_ports(&ports_spec)?;
    if list.is_empty() {
        return Err(CoreError::Invalid("aucun port à scanner".into()));
    }
    let total = list.len();
    let (c1, c2, c3) = (on_event.clone(), on_event.clone(), on_event);
    Ok(spawn_job(&state, async move {
        let started = Instant::now();
        let open = ports::scan(
            addr,
            list,
            Duration::from_millis(timeout_ms.clamp(100, 10_000)),
            concurrency,
            banner,
            Arc::new(move |p| {
                let _ = c1.send(PortScanEvent::Open { port: p });
            }),
            Arc::new(move |done, total| {
                let _ = c2.send(PortScanEvent::Progress { done, total });
            }),
        )
        .await;
        let _ = c3.send(PortScanEvent::Done {
            open: open.len(),
            total,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }))
}

#[tauri::command]
pub fn net_export(state: State<'_, AppState>, token: String, hosts: Vec<HostResult>) -> CmdResult<()> {
    netscan::export(&state.grants.path(&token, true)?, &hosts)
}

/// Enregistre une correction manuelle du type (par MAC et par constructeur).
#[tauri::command]
pub fn net_correct(state: State<'_, AppState>, mac: String, kind: String) -> CmdResult<()> {
    state.net.correct(&mac, &kind)
}

/// Recalcule constructeur et estimation (après correction ou import OUI).
#[tauri::command]
pub fn net_reclassify(state: State<'_, AppState>, mut hosts: Vec<HostResult>) -> Vec<HostResult> {
    for h in &mut hosts {
        state.net.finish(h);
    }
    hosts
}

#[tauri::command]
pub fn net_oui_info(state: State<'_, AppState>) -> String {
    state.net.oui_info()
}

#[tauri::command]
pub fn net_oui_import(state: State<'_, AppState>, token: String) -> CmdResult<String> {
    state.net.import_oui(&state.grants.path(&token, false)?)
}

// ───────────────────────────── État des hôtes (pastilles) ─────────────────────────────

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub host_id: Uuid,
    /// "up", "down" ou "skipped" (hôte série, ou joignable uniquement via un rebond).
    pub state: &'static str,
    pub method: String,
    pub rtt_ms: Option<f64>,
}

/// Vérifie si les hôtes répondent (ICMP puis TCP si l'ICMP est filtré). Un évènement par hôte.
#[tauri::command]
pub fn hosts_probe(
    state: State<'_, AppState>,
    host_ids: Option<Vec<Uuid>>,
    timeout_ms: Option<u64>,
    on_event: Channel<HostStatus>,
) -> CmdResult<Uuid> {
    let hosts: Vec<_> = {
        let inv = state.inventory.lock().unwrap();
        inv.data
            .hosts
            .iter()
            .filter(|h| host_ids.as_ref().is_none_or(|ids| ids.contains(&h.id)))
            .cloned()
            .collect()
    };
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(1000).clamp(200, 5000));
    Ok(spawn_job(&state, async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(48));
        let mut set = tokio::task::JoinSet::new();
        for h in hosts {
            let ch = on_event.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let skip = if h.protocol == Protocol::Serial {
                    Some("liaison série")
                } else if h.ssh.jump_host_id.is_some() && h.protocol == Protocol::Ssh {
                    Some("via un hôte de rebond")
                } else {
                    None
                };
                let ev = match skip {
                    Some(why) => HostStatus { host_id: h.id, state: "skipped", method: why.into(), rtt_ms: None },
                    None => {
                        let _permit = sem.acquire().await;
                        let r = netscan::reach::check(&h.address, Some(h.effective_port()), timeout).await;
                        HostStatus {
                            host_id: h.id,
                            state: if r.up { "up" } else { "down" },
                            method: r.method,
                            rtt_ms: r.rtt_ms,
                        }
                    }
                };
                let _ = ch.send(ev);
            });
        }
        while set.join_next().await.is_some() {}
    }))
}

/// Réglages du journal des actions : sortie journalisée (tronquée à 8 Ko) et masquage des secrets.
#[tauri::command]
pub fn history_set_options(state: State<'_, AppState>, log_output: bool, redact: bool) {
    state.history.set_options(log_output, redact);
}

/// Page de code OEM des sorties Windows qui ne sont pas en UTF-8 (0 = automatique).
/// Renvoie la page effectivement utilisée.
#[tauri::command]
pub fn oem_codepage_set(cp: u16) -> CmdResult<u16> {
    shelldeck_core::textdec::set_oem_codepage(cp)?;
    Ok(shelldeck_core::textdec::oem_codepage())
}

/// Adresse MAC d'un hôte du réseau local (ping pour remplir la table ARP, puis lecture).
#[tauri::command]
pub async fn host_lookup_mac(address: String) -> CmdResult<Option<String>> {
    let ip: Ipv4Addr = match address.trim().parse() {
        Ok(ip) => ip,
        Err(_) => match tokio::net::lookup_host((address.trim(), 0)).await.ok().and_then(|mut a| a.find(|s| s.is_ipv4())) {
            Some(std::net::SocketAddr::V4(s)) => *s.ip(),
            _ => return Ok(None),
        },
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _ = netscan::probe::ping(ip, 800);
        netscan::probe::arp(ip)
    })
    .await
    .map_err(|e| CoreError::Other(e.to_string()))
}

/// Envoie immédiatement un paquet Wake-on-LAN à un hôte.
#[tauri::command]
pub async fn host_wake(state: State<'_, AppState>, host_id: Uuid) -> CmdResult<()> {
    let (mac, addr) = {
        let inv = state.inventory.lock().unwrap();
        let h = inv.host(host_id)?;
        (h.mac.clone().filter(|m| !m.trim().is_empty()).ok_or_else(|| CoreError::Invalid("adresse MAC inconnue pour cet hôte".into()))?, h.address.clone())
    };
    shelldeck_core::wol::wake(&mac, shelldeck_core::wol::guess_broadcast(&addr)).await
}

// ───────────────────────────── Panneaux de mosaïque (F3) ─────────────────────────────

#[derive(Serialize, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PanelEvent {
    #[serde(rename_all = "camelCase")]
    Ping { ok: bool, ms: Option<f64>, method: String },
    #[serde(rename_all = "camelCase")]
    Line { text: String },
    #[serde(rename_all = "camelCase")]
    Ended { message: String },
}

/// Ping continu d'une cible (ICMP, repli TCP), un résultat par intervalle. Annulable (job_cancel).
#[tauri::command]
pub fn panel_ping(state: State<'_, AppState>, target: String, interval_ms: Option<u64>, on_event: Channel<PanelEvent>) -> CmdResult<Uuid> {
    let target = target.trim().to_string();
    if target.is_empty() || target.starts_with('-') {
        return Err(CoreError::Invalid("cible invalide".into()));
    }
    let every = Duration::from_millis(interval_ms.unwrap_or(1000).clamp(500, 60_000));
    Ok(spawn_job(&state, async move {
        loop {
            let r = netscan::reach::check(&target, None, Duration::from_millis(1500)).await;
            if on_event.send(PanelEvent::Ping { ok: r.up, ms: r.rtt_ms, method: r.method }).is_err() {
                break;
            }
            tokio::time::sleep(every).await;
        }
    }))
}

/// Chemin de fichier distant sûr pour une commande de suivi (aucune métacaractère de shell).
fn safe_remote_path(p: &str) -> CmdResult<String> {
    let p = p.trim();
    let ok = !p.is_empty()
        && p.len() <= 400
        && !p.starts_with('-')
        && p.chars().all(|c| c.is_alphanumeric() || " /\\:._-()~+".contains(c));
    if !ok {
        return Err(CoreError::Invalid(format!("chemin « {p} » refusé (caractères autorisés : lettres, chiffres, espace / \\ : . _ - ( ) ~ +)")));
    }
    Ok(p.to_string())
}

/// Suivi d'un fichier distant (`tail -F` ou `Get-Content -Wait`), ligne par ligne. Annulable.
#[tauri::command]
pub fn panel_tail(state: State<'_, AppState>, host_id: Uuid, path: String, on_event: Channel<PanelEvent>) -> CmdResult<Uuid> {
    let path = safe_remote_path(&path)?;
    let windows = {
        let inv = state.inventory.lock().unwrap();
        let h = inv.host(host_id)?;
        if h.protocol != Protocol::Ssh {
            return Err(CoreError::Invalid(format!("{} n'est pas un hôte SSH", h.name)));
        }
        h.machine_type == shelldeck_core::model::MachineType::Windows || path.contains('\\') || path.chars().nth(1) == Some(':')
    };
    let chain = {
        let inv = state.inventory.lock().unwrap();
        let vault = state.vault.lock().unwrap();
        ssh::build_chain(&inv, &vault, host_id, None, None)?
    };
    let known = state.known.clone();
    let masker = state.masker.clone();
    Ok(spawn_job(&state, async move {
        let conn = match ssh::connect(chain, known).await {
            Ok(c) => c,
            Err(e) => {
                let _ = on_event.send(PanelEvent::Ended { message: e.to_string() });
                return;
            }
        };
        let cmd = if windows {
            let script = format!("Get-Content -LiteralPath '{}' -Tail 200 -Wait", path.replace('\'', "''"));
            format!("powershell -NoProfile -NonInteractive -EncodedCommand {}", ssh::exec::encode_ps(&script))
        } else {
            format!("tail -n 200 -F '{}'", path.replace('\'', "'\\''"))
        };
        let mut pending = String::new();
        let ch = on_event.clone();
        let r = ssh::exec::exec_stream(&conn, &cmd, Duration::from_secs(24 * 3600), |b, _| {
            pending.push_str(&String::from_utf8_lossy(b));
            while let Some(i) = pending.find('\n') {
                let line: String = pending.drain(..=i).collect();
                let text: String = line.trim_end_matches(['\r', '\n']).chars().take(2000).collect();
                let text = masker.read().unwrap_or_else(|p| p.into_inner()).mask_exact(&text);
                let _ = ch.send(PanelEvent::Line { text });
            }
            if pending.len() > 64 * 1024 {
                pending.clear();
            }
        })
        .await;
        let _ = on_event.send(PanelEvent::Ended { message: match r { Ok(_) => "suivi terminé".into(), Err(e) => e.to_string() } });
        conn.disconnect().await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_paths_reject_shell_metacharacters() {
        assert!(safe_remote_path("/var/log/syslog").is_ok());
        assert!(safe_remote_path(r"C:\ProgramData\ssh\logs\sshd.log").is_ok());
        for bad in ["/var/log/x; rm -rf /", "$(id)", "a`b`", "x | nc", "-n 1 /etc/shadow", "a' b", "x\ny"] {
            assert!(safe_remote_path(bad).is_err(), "« {bad} » aurait dû être refusé");
        }
    }

    fn host(name: &str, production: bool, jump: Option<Uuid>) -> shelldeck_core::model::Host {
        let mut h: shelldeck_core::model::Host =
            serde_json::from_value(serde_json::json!({ "id": Uuid::new_v4(), "name": name, "address": "10.0.0.1" })).unwrap();
        h.production = production;
        h.ssh.jump_host_id = jump;
        h
    }

    #[test]
    fn mass_run_refuses_production_without_confirmation() {
        let dir = std::env::temp_dir().join(format!("shelldeck-prod-{}", Uuid::new_v4()));
        let mut inv = shelldeck_core::inventory::Inventory::load(dir.join("inventory.json")).unwrap();
        let prod = host("prod-db", true, None);
        let behind = host("app", false, Some(prod.id));
        let lab = host("lab", false, None);
        let (p, b, l) = (prod.id, behind.id, lab.id);
        inv.data.hosts = vec![prod, behind, lab];
        let cmd: MassAction = serde_json::from_value(serde_json::json!({ "kind": "command", "interpreter": "raw", "script": "id", "timeoutSecs": 30 })).unwrap();
        // Refus sans confirmation : hôte prod direct et hôte joint via un rebond prod.
        let e = check_production(&inv, &[l, p], &cmd, false).unwrap_err().to_string();
        assert!(e.contains("production") && e.contains("prod-db"), "{e}");
        assert!(check_production(&inv, &[b], &cmd, false).is_err());
        // Accepté avec confirmation, ou sans hôte prod.
        assert_eq!(check_production(&inv, &[l, p, b], &cmd, true).unwrap(), 2);
        assert_eq!(check_production(&inv, &[l], &cmd, false).unwrap(), 0);
        // Lecture seule : pas de confirmation exigée ; réveil suivi d'une commande : exigée.
        assert_eq!(check_production(&inv, &[p], &MassAction::Collect, false).unwrap(), 0);
        let wake: MassAction = serde_json::from_value(serde_json::json!({ "kind": "wake", "waitSecs": 60, "then": { "kind": "command", "interpreter": "raw", "script": "id", "timeoutSecs": 30 } })).unwrap();
        assert!(check_production(&inv, &[p], &wake, false).is_err());
    }
}

/// Mot de passe du coffre (entrée de type mot de passe), effacé de la mémoire après usage.
pub(crate) use shelldeck_core::mass::vault_password;

// ───────────────────────────── Configurations d'équipements (F5) ─────────────────────────────

#[tauri::command]
pub fn config_versions(state: State<'_, AppState>, host_id: Uuid) -> Vec<shelldeck_core::configs::ConfigVersion> {
    shelldeck_core::configs::list(&state.configs_dir, host_id)
}

/// Contenu d'une version, secrets masqués (affichage).
#[tauri::command]
pub fn config_read(state: State<'_, AppState>, host_id: Uuid, id: String) -> CmdResult<String> {
    Ok(shelldeck_core::configs::mask_secrets(&shelldeck_core::configs::read(&state.configs_dir, host_id, &id)?))
}

/// Comparaison de deux versions, secrets masqués.
#[tauri::command]
pub fn config_diff(state: State<'_, AppState>, host_id: Uuid, a: String, b: String) -> CmdResult<Vec<shelldeck_core::configs::DiffLine>> {
    use shelldeck_core::configs as c;
    let (x, y) = (c::mask_secrets(&c::read(&state.configs_dir, host_id, &a)?), c::mask_secrets(&c::read(&state.configs_dir, host_id, &b)?));
    Ok(c::diff(&x, &y))
}

/// Export d'une version (secrets masqués) vers un fichier choisi dans une boîte de dialogue.
#[tauri::command]
pub fn config_export(state: State<'_, AppState>, host_id: Uuid, id: String, token: String) -> CmdResult<()> {
    let text = shelldeck_core::configs::mask_secrets(&shelldeck_core::configs::read(&state.configs_dir, host_id, &id)?);
    shelldeck_core::fsutil::atomic_write(&state.grants.path(&token, true)?, text.as_bytes())?;
    Ok(())
}


/// Lance la vague suivante d'un job en pause (F8).
#[tauri::command]
pub fn job_next_wave(state: State<'_, AppState>, id: Uuid) {
    if let Some(g) = state.wave_gates.lock().unwrap().get(&id) {
        g.notify_one();
    }
}

// ───────────────────────────── Dérives réseau (F10) ─────────────────────────────

/// Compare un balayage à l'inventaire et à l'historique IP ↔ MAC.
#[tauri::command]
pub fn net_drift(state: State<'_, AppState>, hosts: Vec<HostResult>, cidr: Option<String>) -> CmdResult<shelldeck_core::drift::DriftReport> {
    let inv = state.inventory.lock().unwrap().data.clone();
    state.arp.compare(&hosts, &inv, cidr.as_deref())
}

/// Enregistre les ports ouverts actuels comme référence de l'hôte.
#[tauri::command]
pub fn host_set_expected_ports(state: State<'_, AppState>, host_id: Uuid, ports: Vec<u16>) -> CmdResult<()> {
    let mut inv = state.inventory.lock().unwrap();
    let mut h = inv.host(host_id)?.clone();
    let mut p = ports;
    p.sort_unstable();
    p.dedup();
    h.expected_ports = p;
    inv.upsert_host(h)?;
    Ok(())
}


// ───────────────────────────── Inventaire enrichi (F9) ─────────────────────────────

#[tauri::command]
pub fn facts_list(state: State<'_, AppState>) -> std::collections::BTreeMap<Uuid, shelldeck_core::facts::Facts> {
    shelldeck_core::facts::load_all(&state.data_dir)
}

/// Export CSV (neutre vis-à-vis des formules) de l'inventaire collecté.
#[tauri::command]
pub fn facts_export(state: State<'_, AppState>, token: String) -> CmdResult<()> {
    let all = shelldeck_core::facts::load_all(&state.data_dir);
    let inv = state.inventory.lock().unwrap();
    let safe = netscan::csv_safe;
    let mut out = String::from("\u{feff}Hôte;Adresse;Système;Version;Modèle;N° de série;Processeur;Cœurs;Mémoire (Go);Disques;Disponible depuis (h);Dernier correctif;Utilisateur;BitLocker;Antivirus;OpenSSH;Collecté le\r\n");
    for h in &inv.data.hosts {
        let Some(f) = all.get(&h.id) else { continue };
        let disks = f.disks.iter().map(|d| format!("{} {}/{} Go", d.name, d.free_gb, d.size_gb)).collect::<Vec<_>>().join(", ");
        let cols = [
            safe(&h.name), safe(&h.address), safe(&f.os), safe(&f.version), safe(&f.model), safe(&f.serial), safe(&f.cpu),
            f.cores.map(|c| c.to_string()).unwrap_or_default(), f.memory_gb.map(|m| m.to_string()).unwrap_or_default(), safe(&disks),
            f.uptime_hours.map(|u| u.to_string()).unwrap_or_default(), safe(&f.last_hotfix), safe(&f.logged_user), safe(&f.bitlocker),
            safe(&f.antivirus), safe(&f.openssh), f.collected_at.map(|d| d.to_rfc3339()).unwrap_or_default(),
        ];
        out.push_str(&cols.iter().map(|c| format!("\"{}\"", c.replace('"', "\"\""))).collect::<Vec<_>>().join(";"));
        out.push_str("\r\n");
    }
    shelldeck_core::fsutil::atomic_write(&state.grants.path(&token, true)?, out.as_bytes())?;
    Ok(())
}

// ───────────────────────────── Modèles signés (F13) ─────────────────────────────

/// Exporte des modèles dans un fichier signé avec une clé SSH du coffre.
#[tauri::command]
pub fn templates_export_signed(state: State<'_, AppState>, token: String, templates: serde_json::Value, key_id: Uuid) -> CmdResult<String> {
    let key = {
        let vault = state.vault.lock().unwrap();
        match &vault.get(key_id)?.secret {
            shelldeck_core::vault::CredentialSecret::SshKey { private_key, passphrase, .. } => ssh::keys::decode(private_key.expose(), passphrase.as_ref())?,
            _ => return Err(CoreError::Invalid("choisissez une clé SSH du coffre pour signer".into())),
        }
    };
    let text = shelldeck_core::templates::sign(&templates, &key)?;
    shelldeck_core::fsutil::atomic_write(&state.grants.path(&token, true)?, text.as_bytes())?;
    Ok(shelldeck_core::templates::fingerprint(&key))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplatesImport {
    #[serde(flatten)]
    verified: shelldeck_core::templates::Verified,
    /// Nom de la clé du coffre correspondant au signataire (signataire de confiance).
    trusted_as: Option<String>,
}

/// Lit et vérifie un fichier de modèles (signature contrôlée avant tout import).
#[tauri::command]
pub fn templates_import(state: State<'_, AppState>, token: String) -> CmdResult<TemplatesImport> {
    let p = state.grants.path(&token, false)?;
    if std::fs::metadata(&p)?.len() > 5 * 1024 * 1024 {
        return Err(CoreError::Invalid("fichier trop volumineux".into()));
    }
    let verified = shelldeck_core::templates::verify(&std::fs::read_to_string(&p)?)?;
    let trusted_as = verified.signer_fingerprint.as_ref().and_then(|fp| {
        state.vault.lock().unwrap().list().ok()?.into_iter().find(|c| c.fingerprint.as_deref() == Some(fp)).map(|c| c.name)
    });
    Ok(TemplatesImport { verified, trusted_as })
}


fn action_label(a: &MassAction) -> String {
    match a {
        MassAction::Command { script, .. } => format!("commande : {}", script.chars().take(500).collect::<String>()),
        MassAction::Playbook { steps, .. } => format!("playbook : {}", steps.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(" → ")),
        MassAction::Upload { remote_dir, .. } => format!("transfert vers {remote_dir}"),
        MassAction::WindowsUpdate { install, reboot } => format!("Windows Update (installation {install}, redémarrage {reboot})"),
        MassAction::Wake { .. } => "réveil Wake-on-LAN".into(),
        MassAction::Cli { lines, .. } => format!("CLI : {}", lines.join(" ; ")),
        MassAction::ConfigBackup => "sauvegarde de configuration".into(),
        MassAction::Collect => "collecte d'inventaire".into(),
        MassAction::Keys { op, .. } => format!("clés SSH : {op:?}"),
    }
}

// ───────────────────────────── Audit et enregistrements (F14) ─────────────────────────────

#[tauri::command]
pub fn audit_list(state: State<'_, AppState>, limit: Option<usize>) -> Vec<shelldeck_core::audit::AuditEntry> {
    state.audit.list(limit.unwrap_or(500))
}

#[tauri::command]
pub fn audit_verify(state: State<'_, AppState>) -> shelldeck_core::audit::Verification {
    state.audit.verify()
}

/// Export du journal (signé avec une clé SSH du coffre si `key_id`).
#[tauri::command]
pub fn audit_export(state: State<'_, AppState>, token: String, key_id: Option<Uuid>) -> CmdResult<()> {
    let key = match key_id {
        Some(id) => {
            let vault = state.vault.lock().unwrap();
            match &vault.get(id)?.secret {
                shelldeck_core::vault::CredentialSecret::SshKey { private_key, passphrase, .. } => Some(ssh::keys::decode(private_key.expose(), passphrase.as_ref())?),
                _ => return Err(CoreError::Invalid("choisissez une clé SSH pour signer".into())),
            }
        }
        None => None,
    };
    let text = state.audit.export(key.as_ref())?;
    shelldeck_core::fsutil::atomic_write(&state.grants.path(&token, true)?, text.as_bytes())?;
    Ok(())
}

#[tauri::command]
pub fn recordings_list(state: State<'_, AppState>) -> Vec<shelldeck_core::recording::RecordingInfo> {
    shelldeck_core::recording::list(&state.data_dir.join("recordings"))
}

#[tauri::command]
pub fn recording_read(state: State<'_, AppState>, name: String) -> CmdResult<String> {
    shelldeck_core::recording::read(&state.data_dir.join("recordings"), &name)
}

#[tauri::command]
pub fn recording_delete(state: State<'_, AppState>, name: String) -> CmdResult<()> {
    state.audit.log("enregistrement", &name, "suppression");
    shelldeck_core::recording::delete(&state.data_dir.join("recordings"), &name)
}
