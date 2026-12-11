//! État « allumé / éteint » d'un hôte de l'inventaire.
//!
//! L'ICMP est souvent bloqué (pare-feu Windows par défaut, équipements durcis) : sans réponse
//! au ping, on tente des connexions TCP sur le port de l'hôte puis sur des ports courants.
//! Une connexion acceptée **ou refusée** (RST) prouve que la machine est allumée ; seul un
//! silence complet (paquets ignorés) la fait considérer comme injoignable.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::task::JoinSet;

use super::probe;

/// Ports tentés après le port propre à l'hôte (SSH, RDP, SMB, RPC, WinRM, web, Telnet).
pub const FALLBACK_PORTS: &[u16] = &[22, 3389, 445, 135, 5985, 443, 80, 23];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reach {
    pub up: bool,
    /// Comment l'état a été établi : « ICMP », « TCP 22 », « TCP 3389 (refusé) »…
    pub method: String,
    pub rtt_ms: Option<f64>,
    pub ip: Option<String>,
}

impl Reach {
    fn down(method: impl Into<String>, ip: Option<IpAddr>) -> Self {
        Reach { up: false, method: method.into(), rtt_ms: None, ip: ip.map(|i| i.to_string()) }
    }
}

async fn resolve(address: &str) -> Option<IpAddr> {
    let a = address.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = a.parse::<IpAddr>() {
        return Some(ip);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((a, 0)).await.ok()?.collect();
    addrs.iter().find(|s| s.is_ipv4()).or(addrs.first()).map(|s| s.ip())
}

/// `port` : port configuré de l'hôte (SSH, Telnet…), tenté en premier.
pub async fn check(address: &str, port: Option<u16>, timeout: Duration) -> Reach {
    let Some(ip) = resolve(address).await else {
        return Reach::down("nom introuvable (DNS)", None);
    };

    if let IpAddr::V4(v4) = ip {
        let ms = timeout.as_millis() as u32;
        if let Ok(Some((rtt, _))) = tokio::task::spawn_blocking(move || probe::ping(v4, ms)).await {
            return Reach { up: true, method: "ICMP".into(), rtt_ms: Some(rtt), ip: Some(ip.to_string()) };
        }
    }

    let mut ports: Vec<u16> = port.into_iter().collect();
    for p in FALLBACK_PORTS {
        if !ports.contains(p) {
            ports.push(*p);
        }
    }
    let mut set = JoinSet::new();
    for p in ports {
        set.spawn(async move {
            let t0 = Instant::now();
            let r = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ip, p))).await;
            let rtt = t0.elapsed().as_secs_f64() * 1000.0;
            match r {
                Ok(Ok(_)) => Some((format!("TCP {p}"), rtt)),
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Some((format!("TCP {p} (refusé)"), rtt)),
                _ => None,
            }
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some((method, rtt))) = res {
            set.abort_all();
            return Reach { up: true, method, rtt_ms: Some(rtt), ip: Some(ip.to_string()) };
        }
    }
    Reach::down("aucune réponse (ICMP ni TCP)", Some(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_listener_is_up_and_refused_port_counts() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let r = check("127.0.0.1", Some(port), Duration::from_millis(500)).await;
        assert!(r.up, "{r:?}");
        let r = check("nom-qui-n-existe-pas.invalid", None, Duration::from_millis(300)).await;
        assert!(!r.up);
        assert!(r.method.contains("DNS"));
    }
}
