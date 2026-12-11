//! Moniteur réseau : balayage ICMP d'une plage CIDR avec enrichissement (DNS, NetBIOS, MAC,
//! constructeur, ports, estimation du type), scan de ports, garde-fous d'usage responsable.

pub mod classify;
pub mod oui;
pub mod ports;
pub mod probe;
pub mod reach;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;
use classify::{Estimate, Inputs};
use oui::OuiDb;
use ports::PortResult;

/// Taille maximale d'un balayage (équivalent /20).
pub const MAX_HOSTS: usize = 4096;
/// Ports sondés rapidement pendant le balayage quand la détection des services est active.
pub const QUICK_PORTS: &[u16] = &[22, 23, 80, 102, 135, 443, 445, 502, 515, 554, 631, 3389, 5060, 8080, 9100];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HostResult {
    pub ip: String,
    pub alive_by: String,
    pub ttl: Option<u8>,
    pub latency_ms: Option<f64>,
    pub hostname: Option<String>,
    pub netbios: Option<String>,
    pub workgroup: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub open_ports: Vec<PortResult>,
    pub estimate: Estimate,
    /// false = résultat préliminaire (ping seul), true = enrichi.
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SweepEvent {
    Host { host: Box<HostResult> },
    Progress { done: usize, total: usize },
    #[serde(rename_all = "camelCase")]
    Done { alive: usize, total: usize, elapsed_ms: u64 },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SweepOptions {
    pub timeout_ms: u32,
    pub concurrency: usize,
    /// Sonde TCP (445/22/3389/80) des hôtes qui ne répondent pas au ping (pare-feu Windows).
    pub tcp_fallback: bool,
    /// Sonde des ports caractéristiques + bannières pour affiner l'estimation.
    pub services: bool,
    pub resolve_names: bool,
    /// Ports supplémentaires vérifiés sur chaque machine pendant le balayage (« 22,3389,8000-8010 »).
    pub ports: String,
    /// `ports` décodé par `sweep` (non transmis par l'interface).
    #[serde(skip)]
    pub extra_ports: Vec<u16>,
}

/// Nombre maximal de ports supplémentaires par machine pendant un balayage.
pub const MAX_SWEEP_PORTS: usize = 256;

impl Default for SweepOptions {
    fn default() -> Self {
        Self { timeout_ms: 800, concurrency: 128, tcp_fallback: true, services: true, resolve_names: true, ports: String::new(), extra_ports: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Corrections {
    pub by_mac: BTreeMap<String, String>,
    pub by_oui: BTreeMap<String, String>,
}

/// État partagé du moniteur réseau (base OUI, corrections, plages déjà utilisées).
pub struct NetState {
    dir: PathBuf,
    pub oui: RwLock<OuiDb>,
    pub corrections: RwLock<Corrections>,
    ranges: RwLock<BTreeSet<String>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeCheck {
    pub cidr: String,
    pub hosts: usize,
    pub private: bool,
    pub known: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSubnet {
    pub interface: String,
    pub ip: String,
    pub cidr: String,
}

pub fn parse_cidr(s: &str) -> Result<Ipv4Net> {
    let s = s.trim();
    let net: Ipv4Net = if s.contains('/') {
        s.parse().map_err(|_| CoreError::Invalid(format!("plage CIDR invalide : « {s} »")))?
    } else {
        let ip: Ipv4Addr = s.parse().map_err(|_| CoreError::Invalid(format!("adresse invalide : « {s} »")))?;
        Ipv4Net::new(ip, 32).unwrap()
    };
    Ok(net.trunc())
}

fn host_list(net: &Ipv4Net) -> Vec<Ipv4Addr> {
    if net.prefix_len() >= 31 {
        net.hosts().collect::<Vec<_>>().into_iter().chain(std::iter::once(net.addr())).collect::<BTreeSet<_>>().into_iter().collect()
    } else {
        net.hosts().collect()
    }
}

pub fn local_subnets() -> Vec<LocalSubnet> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => {
                let net = Ipv4Net::with_netmask(v4.ip, v4.netmask).ok()?.trunc();
                (!v4.ip.is_link_local()).then(|| LocalSubnet { interface: i.name.clone(), ip: v4.ip.to_string(), cidr: net.to_string() })
            }
            _ => None,
        })
        .collect()
}

impl NetState {
    pub fn load(dir: &Path) -> Self {
        let read = |name: &str| std::fs::read(dir.join(name)).ok();
        let oui = OuiDb::load(&dir.join("oui.csv")).unwrap_or_else(|_| OuiDb::seed());
        NetState {
            dir: dir.to_path_buf(),
            oui: RwLock::new(oui),
            corrections: RwLock::new(read("scan_corrections.json").and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()),
            ranges: RwLock::new(read("scan_ranges.json").and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()),
        }
    }

    pub fn check_range(&self, cidr: &str) -> Result<RangeCheck> {
        let net = parse_cidr(cidr)?;
        Ok(RangeCheck {
            cidr: net.to_string(),
            hosts: host_list(&net).len(),
            private: net.addr().is_private() && net.broadcast().is_private() || net.addr().is_loopback(),
            known: self.ranges.read().unwrap().contains(&net.to_string()),
        })
    }

    pub fn remember_range(&self, cidr: &str) -> Result<()> {
        let net = parse_cidr(cidr)?;
        let mut r = self.ranges.write().unwrap();
        r.insert(net.to_string());
        atomic_write(&self.dir.join("scan_ranges.json"), &serde_json::to_vec_pretty(&*r)?)?;
        Ok(())
    }

    pub fn import_oui(&self, src: &Path) -> Result<String> {
        let db = OuiDb::load(src)?;
        std::fs::copy(src, self.dir.join("oui.csv"))?;
        let info = db.source.clone();
        *self.oui.write().unwrap() = db;
        Ok(info)
    }

    pub fn oui_info(&self) -> String {
        self.oui.read().unwrap().source.clone()
    }

    pub fn correct(&self, mac: &str, kind: &str) -> Result<()> {
        let mut c = self.corrections.write().unwrap();
        let mac = mac.to_uppercase();
        if kind.is_empty() {
            c.by_mac.remove(&mac);
        } else {
            c.by_mac.insert(mac.clone(), kind.into());
            if let Some(p) = oui::oui_prefix(&mac) {
                c.by_oui.insert(p, kind.into());
            }
        }
        atomic_write(&self.dir.join("scan_corrections.json"), &serde_json::to_vec_pretty(&*c)?)?;
        Ok(())
    }

    /// Restauration des corrections de type (sauvegarde complète).
    pub fn import_corrections(&self, src: Corrections, replace: bool) -> Result<()> {
        let mut c = self.corrections.write().unwrap();
        if replace {
            *c = src;
        } else {
            for (k, v) in src.by_mac {
                c.by_mac.entry(k).or_insert(v);
            }
            for (k, v) in src.by_oui {
                c.by_oui.entry(k).or_insert(v);
            }
        }
        atomic_write(&self.dir.join("scan_corrections.json"), &serde_json::to_vec_pretty(&*c)?)?;
        Ok(())
    }

    /// Calcule constructeur + estimation pour un résultat (utilisé aussi après correction).
    pub fn finish(&self, h: &mut HostResult) {
        if let Some(mac) = &h.mac {
            h.vendor = self.oui.read().unwrap().lookup(mac).map(str::to_string);
        }
        let c = self.corrections.read().unwrap();
        let mac_up = h.mac.as_deref().map(str::to_uppercase);
        let correction = mac_up
            .as_deref()
            .and_then(|m| c.by_mac.get(m).map(|k| (k.as_str(), "cette adresse MAC")))
            .or_else(|| {
                let p = oui::oui_prefix(mac_up.as_deref()?)?;
                c.by_oui.get(&p).map(|k| (k.as_str(), "même constructeur"))
            });
        h.estimate = classify::estimate(&Inputs {
            ttl: h.ttl,
            vendor: h.vendor.as_deref(),
            ports: &h.open_ports,
            netbios: h.netbios.is_some(),
            correction,
        });
    }
}

async fn ping_async(ip: Ipv4Addr, timeout_ms: u32) -> Option<(f64, u8)> {
    tokio::task::spawn_blocking(move || probe::ping(ip, timeout_ms)).await.ok().flatten()
}

async fn arp_async(ip: Ipv4Addr) -> Option<String> {
    tokio::task::spawn_blocking(move || probe::arp(ip)).await.ok().flatten()
}

async fn sweep_one(ip: Ipv4Addr, opts: &SweepOptions, local: bool, state: &NetState, sink: &(dyn Fn(SweepEvent) + Send + Sync)) -> bool {
    let mut h = HostResult { ip: ip.to_string(), ..Default::default() };
    let ping = ping_async(ip, opts.timeout_ms).await;
    let arp = if ping.is_none() && local { arp_async(ip).await } else { None };
    if let Some((ms, ttl)) = ping {
        h.alive_by = "icmp".into();
        h.ttl = Some(ttl);
        h.latency_ms = Some(ms);
    } else if let Some(mac) = arp {
        h.alive_by = "arp".into();
        h.mac = Some(mac);
    } else if opts.tcp_fallback {
        let t = Duration::from_millis(opts.timeout_ms.min(600) as u64);
        let started = Instant::now();
        let mut found = None;
        // Pare-feu : ports classiques puis les premiers ports demandés.
        let mut candidates = vec![445u16, 22, 3389, 80];
        candidates.extend(opts.extra_ports.iter().copied().filter(|p| ![445, 22, 3389, 80].contains(p)).take(8));
        for p in candidates {
            if let Some(r) = ports::probe(ip, p, t, false).await {
                found = Some(r);
                break;
            }
        }
        let Some(r) = found else { return false };
        h.alive_by = format!("tcp/{}", r.port);
        h.latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
        h.open_ports.push(r);
    } else {
        return false;
    }
    // Résultat préliminaire immédiat (affichage temps réel).
    state.finish(&mut h);
    sink(SweepEvent::Host { host: Box::new(h.clone()) });

    if local && h.mac.is_none() {
        h.mac = arp_async(ip).await;
    }
    let (dns, nb, open) = tokio::join!(
        async { if opts.resolve_names { probe::reverse_dns(ip).await } else { None } },
        async { if opts.resolve_names { probe::netbios(ip, Duration::from_millis(700)).await } else { None } },
        async {
            let mut list: Vec<u16> = if opts.services { QUICK_PORTS.to_vec() } else { Vec::new() };
            list.extend(&opts.extra_ports);
            list.sort_unstable();
            list.dedup();
            // 64 connexions simultanées au plus par machine.
            let sem = Arc::new(Semaphore::new(64));
            let wait = Duration::from_millis(opts.timeout_ms.clamp(300, 1500) as u64);
            let mut v = Vec::new();
            let mut set = JoinSet::new();
            for p in list {
                let sem = sem.clone();
                set.spawn(async move {
                    let _g = sem.acquire_owned().await;
                    ports::probe(ip, p, wait, matches!(p, 22 | 23 | 80 | 8080)).await
                });
            }
            while let Some(r) = set.join_next().await {
                if let Ok(Some(pr)) = r {
                    v.push(pr);
                }
            }
            v.sort_by_key(|p| p.port);
            v
        }
    );
    h.hostname = dns;
    if let Some(nb) = nb {
        h.netbios = nb.name;
        h.workgroup = nb.group;
        if h.mac.is_none() {
            h.mac = nb.mac;
        }
    }
    if opts.services || !opts.extra_ports.is_empty() {
        // Le port trouvé par la sonde TCP de repli reste listé.
        let mut all = open;
        for p in std::mem::take(&mut h.open_ports) {
            if !all.iter().any(|x| x.port == p.port) {
                all.push(p);
            }
        }
        all.sort_by_key(|p| p.port);
        h.open_ports = all;
    }
    h.complete = true;
    state.finish(&mut h);
    sink(SweepEvent::Host { host: Box::new(h) });
    true
}

/// Balaye `cidr`. Refuse les plages > /20 ; une plage publique exige `allow_public`.
pub async fn sweep(
    cidr: &str,
    mut opts: SweepOptions,
    allow_public: bool,
    state: Arc<NetState>,
    sink: Arc<dyn Fn(SweepEvent) + Send + Sync>,
) -> Result<()> {
    let net = parse_cidr(cidr)?;
    let check = state.check_range(cidr)?;
    if check.hosts > MAX_HOSTS {
        return Err(CoreError::Invalid(format!("plage trop grande ({} hôtes, maximum {MAX_HOSTS} soit un /20)", check.hosts)));
    }
    if !check.private && !allow_public {
        return Err(CoreError::Invalid("plage non privée (hors RFC 1918) : confirmation explicite requise".into()));
    }
    opts.extra_ports = ports::parse_ports(&opts.ports)?;
    if opts.extra_ports.len() > MAX_SWEEP_PORTS {
        return Err(CoreError::Invalid(format!("trop de ports à vérifier pendant le balayage ({}, maximum {MAX_SWEEP_PORTS}) : utilisez le scan de ports d'une machine", opts.extra_ports.len())));
    }
    state.remember_range(cidr)?;
    let locals: Vec<Ipv4Net> = local_subnets().iter().filter_map(|s| s.cidr.parse().ok()).collect();
    let ips = host_list(&net);
    let total = ips.len();
    let started = Instant::now();
    let sem = Arc::new(Semaphore::new(opts.concurrency.clamp(1, 256)));
    let opts = Arc::new(opts);
    let mut set = JoinSet::new();
    for ip in ips {
        let (sem, opts, state, sink) = (sem.clone(), opts.clone(), state.clone(), sink.clone());
        let local = locals.iter().any(|n| n.contains(&ip));
        set.spawn(async move {
            let _g = sem.acquire_owned().await;
            sweep_one(ip, &opts, local, &state, &*sink).await
        });
    }
    let (mut done, mut alive) = (0, 0);
    while let Some(r) = set.join_next().await {
        done += 1;
        if matches!(r, Ok(true)) {
            alive += 1;
        }
        if done % 8 == 0 || done == total {
            sink(SweepEvent::Progress { done, total });
        }
    }
    sink(SweepEvent::Done { alive, total, elapsed_ms: started.elapsed().as_millis() as u64 });
    Ok(())
}

/// Export CSV (séparateur `;`, compatible Excel FR) ou JSON selon l'extension.
/// Neutralise l'injection de formules dans un tableur (noms DNS, NetBIOS, constructeur… viennent
/// du réseau) : une cellule qui commence par `=`, `+`, `-`, `@`, tabulation ou retour chariot est
/// préfixée d'une apostrophe.
pub fn csv_safe(s: &str) -> String {
    match s.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{s}"),
        _ => s.to_string(),
    }
}

pub fn export(path: &Path, hosts: &[HostResult]) -> Result<()> {
    let is_json = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let bytes = if is_json {
        serde_json::to_vec_pretty(hosts)?
    } else {
        let mut w = csv::WriterBuilder::new().delimiter(b';').from_writer(Vec::new());
        let io = |e: csv::Error| CoreError::Io(e.to_string());
        w.write_record(["IP", "Nom DNS", "NetBIOS", "Groupe", "MAC", "Constructeur", "TTL", "Latence (ms)", "Détecté par", "Ports ouverts", "Type estimé", "Confiance (%)"]).map_err(io)?;
        for h in hosts {
            w.write_record([
                csv_safe(&h.ip),
                csv_safe(h.hostname.as_deref().unwrap_or_default()),
                csv_safe(h.netbios.as_deref().unwrap_or_default()),
                csv_safe(h.workgroup.as_deref().unwrap_or_default()),
                csv_safe(h.mac.as_deref().unwrap_or_default()),
                csv_safe(h.vendor.as_deref().unwrap_or_default()),
                h.ttl.map(|t| t.to_string()).unwrap_or_default(),
                h.latency_ms.map(|l| format!("{l:.1}")).unwrap_or_default(),
                h.alive_by.clone(),
                h.open_ports.iter().map(|p| p.port.to_string()).collect::<Vec<_>>().join(" "),
                csv_safe(&h.estimate.label),
                h.estimate.confidence.to_string(),
            ])
            .map_err(io)?;
        }
        let mut out = vec![0xEF, 0xBB, 0xBF];
        out.extend(w.into_inner().map_err(|e| CoreError::Io(e.to_string()))?);
        out
    };
    atomic_write(path, &bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_formula_safe() {
        assert_eq!(csv_safe("=HYPERLINK(\"http://x\")"), "'=HYPERLINK(\"http://x\")");
        for s in ["+1", "-2+3", "@SUM(A1)", "\tx", "\rx"] {
            assert!(csv_safe(s).starts_with('\''));
        }
        assert_eq!(csv_safe("srv-01.local"), "srv-01.local");
    }

    #[test]
    fn range_checks() {
        let dir = tempfile::tempdir().unwrap();
        let s = NetState::load(dir.path());
        let c = s.check_range("192.168.1.77/24").unwrap();
        assert_eq!((c.cidr.as_str(), c.hosts, c.private, c.known), ("192.168.1.0/24", 254, true, false));
        s.remember_range("192.168.1.0/24").unwrap();
        assert!(NetState::load(dir.path()).check_range("192.168.1.0/24").unwrap().known);
        assert!(!s.check_range("8.8.8.0/24").unwrap().private);
        assert_eq!(s.check_range("10.0.0.5").unwrap().hosts, 1);
    }

    #[tokio::test]
    async fn sweep_refuses_public_and_huge_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let s = Arc::new(NetState::load(dir.path()));
        let sink: Arc<dyn Fn(SweepEvent) + Send + Sync> = Arc::new(|_| {});
        assert!(sweep("8.8.8.0/24", SweepOptions::default(), false, s.clone(), sink.clone()).await.is_err());
        assert!(sweep("10.0.0.0/16", SweepOptions::default(), false, s, sink).await.is_err());
    }

    #[tokio::test]
    async fn sweep_localhost_streams_result() {
        let dir = tempfile::tempdir().unwrap();
        let s = Arc::new(NetState::load(dir.path()));
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g = got.clone();
        let opts = SweepOptions { services: false, resolve_names: false, ..Default::default() };
        sweep("127.0.0.1/32", opts, false, s, Arc::new(move |e| g.lock().unwrap().push(e))).await.unwrap();
        let ev = got.lock().unwrap();
        assert!(ev.iter().any(|e| matches!(e, SweepEvent::Host { host } if host.ip == "127.0.0.1")));
        assert!(matches!(ev.last(), Some(SweepEvent::Done { alive: 1, total: 1, .. })));
    }
}
