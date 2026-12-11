//! Scan TCP « connect » (sans privilèges) avec détection de bannière basique.
//! Le scan SYN nécessiterait un pilote de capture (Npcap) et des droits administrateur :
//! il n'est volontairement pas implémenté.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortResult {
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        102 => "s7comm (Siemens)",
        110 => "pop3",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        502 => "modbus",
        515 => "lpd",
        554 => "rtsp",
        631 => "ipp",
        636 => "ldaps",
        993 => "imaps",
        1433 => "mssql",
        1883 => "mqtt",
        3306 => "mysql",
        3389 => "rdp",
        5060 => "sip",
        5061 => "sips",
        5432 => "postgresql",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-https",
        8000 | 8080 | 8081 => "http-alt",
        8443 => "https-alt",
        9100 => "jetdirect",
        20000 => "dnp3",
        44818 => "ethernet/ip",
        _ => "",
    }
}

/// « 22,80,8000-8010 » → liste triée sans doublons (max 65535 ports).
pub fn parse_ports(spec: &str) -> Result<Vec<u16>> {
    let mut v = Vec::new();
    for part in spec.split([',', ' ', ';']).filter(|p| !p.trim().is_empty()) {
        let part = part.trim();
        let bad = || CoreError::Invalid(format!("plage de ports invalide : « {part} »"));
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (a.trim().parse().map_err(|_| bad())?, b.trim().parse().map_err(|_| bad())?);
            if a == 0 || a > b {
                return Err(bad());
            }
            v.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| bad())?;
            if p == 0 {
                return Err(bad());
            }
            v.push(p);
        }
    }
    v.sort_unstable();
    v.dedup();
    Ok(v)
}

fn clean_banner(raw: &[u8], http: bool) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let line = if http {
        text.lines()
            .find(|l| l.to_lowercase().starts_with("server:"))
            .map(|l| l[7..].trim().to_string())
            .or_else(|| text.lines().next().map(str::to_string))
    } else {
        text.lines().find(|l| !l.trim().is_empty()).map(str::to_string)
    }?;
    let clean: String = line
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>()
        .trim()
        .to_string();
    (!clean.is_empty()).then_some(clean)
}

pub async fn probe(ip: Ipv4Addr, port: u16, timeout: Duration, banner: bool) -> Option<PortResult> {
    let mut s = tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::from((ip, port))))
        .await
        .ok()?
        .ok()?;
    let mut result = PortResult { port, service: service_name(port).into(), banner: None };
    if banner && !matches!(port, 443 | 636 | 993 | 5986 | 8443 | 3389 | 445 | 135 | 139) {
        let http = matches!(port, 80 | 8000 | 8080 | 8081 | 631 | 5985);
        if http {
            let _ = s.write_all(format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n").as_bytes()).await;
        }
        let mut buf = vec![0u8; 1024];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1200), s.read(&mut buf)).await {
            result.banner = clean_banner(&buf[..n], http);
        }
    }
    Some(result)
}

pub async fn scan(
    ip: Ipv4Addr,
    ports: Vec<u16>,
    timeout: Duration,
    concurrency: usize,
    banner: bool,
    on_open: Arc<dyn Fn(PortResult) + Send + Sync>,
    on_progress: Arc<dyn Fn(usize, usize) + Send + Sync>,
) -> Vec<PortResult> {
    let total = ports.len();
    let sem = Arc::new(Semaphore::new(concurrency.clamp(1, 1000)));
    let mut set = JoinSet::new();
    for p in ports {
        let sem = sem.clone();
        set.spawn(async move {
            let _g = sem.acquire_owned().await;
            probe(ip, p, timeout, banner).await
        });
    }
    let (mut done, mut open) = (0, Vec::new());
    while let Some(r) = set.join_next().await {
        done += 1;
        if let Ok(Some(pr)) = r {
            on_open(pr.clone());
            open.push(pr);
        }
        if done % 25 == 0 || done == total {
            on_progress(done, total);
        }
    }
    open.sort_by_key(|p| p.port);
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_port_specs() {
        assert_eq!(parse_ports("22, 80,8000-8002;22").unwrap(), vec![22, 80, 8000, 8001, 8002]);
        assert!(parse_ports("10-5").is_err());
        assert!(parse_ports("abc").is_err());
    }

    #[tokio::test]
    async fn detects_open_port_and_banner() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let r = probe(Ipv4Addr::LOCALHOST, port, Duration::from_millis(500), true).await.unwrap();
        assert_eq!(r.banner.as_deref(), Some("SSH-2.0-OpenSSH_for_Windows_9.5"));
    }
}
