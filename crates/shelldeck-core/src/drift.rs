//! Détection d'appareils inconnus et de dérives (F10) : comparaison d'un balayage réseau avec
//! l'inventaire et avec l'historique IP ↔ MAC (changement de MAC = remplacement de matériel,
//! conflit d'adresse ou usurpation ARP).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::fsutil::atomic_write;
use crate::inventory::InventoryData;
use crate::netscan::HostResult;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MacSeen {
    pub mac: String,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DriftReport {
    /// IP actives absentes de l'inventaire (ni par adresse, ni par MAC).
    pub unknown: Vec<String>,
    /// (IP, ancienne MAC, nouvelle MAC).
    pub mac_changed: Vec<(String, String, String)>,
    /// MAC vue sur plusieurs IP dans ce balayage (hors proxy ARP probable : > 2 IP).
    pub mac_on_several_ips: Vec<(String, Vec<String>)>,
    /// Hôtes de l'inventaire dans la plage, absents du balayage.
    pub missing: Vec<String>,
}

pub struct ArpHistory {
    path: PathBuf,
    map: Mutex<BTreeMap<String, MacSeen>>,
}

impl ArpHistory {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("arp-history.json");
        let map = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        ArpHistory { path, map: Mutex::new(map) }
    }

    /// Compare et met à jour l'historique.
    pub fn compare(&self, scan: &[HostResult], inv: &InventoryData, cidr: Option<&str>) -> Result<DriftReport> {
        let now = chrono::Utc::now();
        let mut r = DriftReport::default();
        let norm = |m: &str| m.to_uppercase().replace('-', ":");
        let inv_addr: std::collections::HashSet<String> = inv.hosts.iter().map(|h| h.address.trim().to_lowercase()).collect();
        let inv_mac: std::collections::HashSet<String> = inv.hosts.iter().filter_map(|h| h.mac.as_deref().map(norm)).collect();
        let mut by_mac: BTreeMap<String, Vec<String>> = BTreeMap::new();
        {
            let mut map = self.map.lock().unwrap();
            for h in scan {
                let mac = h.mac.as_deref().map(norm);
                let known = inv_addr.contains(&h.ip) || h.hostname.as_deref().is_some_and(|n| inv_addr.contains(&n.to_lowercase())) || mac.as_ref().is_some_and(|m| inv_mac.contains(m));
                if !known {
                    r.unknown.push(h.ip.clone());
                }
                if let Some(m) = mac {
                    by_mac.entry(m.clone()).or_default().push(h.ip.clone());
                    match map.get_mut(&h.ip) {
                        Some(prev) if prev.mac != m => {
                            r.mac_changed.push((h.ip.clone(), prev.mac.clone(), m.clone()));
                            *prev = MacSeen { mac: m, first_seen: now, last_seen: now };
                        }
                        Some(prev) => prev.last_seen = now,
                        None => {
                            map.insert(h.ip.clone(), MacSeen { mac: m, first_seen: now, last_seen: now });
                        }
                    }
                }
            }
            atomic_write(&self.path, &serde_json::to_vec_pretty(&*map)?)?;
        }
        r.mac_on_several_ips = by_mac.into_iter().filter(|(_, ips)| ips.len() == 2).collect();
        if let Some(net) = cidr.and_then(|c| crate::netscan::parse_cidr(c).ok()) {
            let seen: std::collections::HashSet<&str> = scan.iter().map(|h| h.ip.as_str()).collect();
            for h in &inv.hosts {
                if let Ok(ip) = h.address.trim().parse::<Ipv4Addr>() {
                    if net.contains(&ip) && !seen.contains(h.address.trim()) {
                        r.missing.push(h.name.clone());
                    }
                }
            }
        }
        Ok(r)
    }
}

/// Dérive des ports : (ouverts inattendus, attendus fermés).
pub fn port_drift(expected: &[u16], open: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let new: Vec<u16> = open.iter().filter(|p| !expected.contains(p)).copied().collect();
    let closed: Vec<u16> = expected.iter().filter(|p| !open.contains(p)).copied().collect();
    (new, closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Host;
    use crate::netscan::classify::Estimate;

    fn hr(ip: &str, mac: Option<&str>) -> HostResult {
        HostResult {
            ip: ip.into(),
            alive_by: "icmp".into(),
            ttl: None,
            latency_ms: None,
            hostname: None,
            netbios: None,
            workgroup: None,
            mac: mac.map(str::to_string),
            vendor: None,
            open_ports: vec![],
            estimate: Estimate { kind: "unknown".into(), label: "?".into(), confidence: 0, reasons: vec![] },
            complete: true,
        }
    }

    #[test]
    fn unknown_mac_change_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let hist = ArpHistory::load(dir.path());
        let mut inv = InventoryData::default();
        let h: Host = serde_json::from_value(serde_json::json!({"id": uuid::Uuid::new_v4(), "name": "srv", "address": "10.0.0.1"})).unwrap();
        let gone: Host = serde_json::from_value(serde_json::json!({"id": uuid::Uuid::new_v4(), "name": "absent", "address": "10.0.0.9"})).unwrap();
        inv.hosts.push(h);
        inv.hosts.push(gone);
        let r = hist.compare(&[hr("10.0.0.1", Some("aa:aa:aa:00:00:01")), hr("10.0.0.50", Some("bb:bb:bb:00:00:02"))], &inv, Some("10.0.0.0/24")).unwrap();
        assert_eq!(r.unknown, vec!["10.0.0.50".to_string()]);
        assert_eq!(r.missing, vec!["absent".to_string()]);
        assert!(r.mac_changed.is_empty());
        // L'IP 10.0.0.1 répond maintenant avec une autre MAC.
        let r2 = ArpHistory::load(dir.path()).compare(&[hr("10.0.0.1", Some("cc:cc:cc:00:00:03"))], &inv, None).unwrap();
        assert_eq!(r2.mac_changed, vec![("10.0.0.1".into(), "AA:AA:AA:00:00:01".into(), "CC:CC:CC:00:00:03".into())]);
        assert_eq!(port_drift(&[22, 3389], &[22, 445]), (vec![445], vec![3389]));
    }
}
