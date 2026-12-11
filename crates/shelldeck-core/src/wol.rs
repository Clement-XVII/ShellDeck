//! Wake-on-LAN : paquet magique (6 × 0xFF puis 16 × l'adresse MAC) en diffusion UDP, et
//! « réveiller puis attendre que l'hôte réponde ».

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::error::{CoreError, Result};

/// Lit une adresse MAC (`AA:BB:CC:DD:EE:FF`, `AA-BB-…`, `AABB.CCDD.EEFF`, `AABBCCDDEEFF`).
pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let sep_ok = s.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.' | ' '));
    if hex.len() != 12 || !sep_ok {
        return Err(CoreError::Invalid(format!("adresse MAC invalide : « {s} »")));
    }
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    Ok(mac)
}

pub fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0xFF; 6];
    for _ in 0..16 {
        p.extend_from_slice(&mac);
    }
    p
}

/// Envoie le paquet magique en diffusion (255.255.255.255 et, si fournie, la diffusion du
/// sous-réseau de l'hôte), ports 9 et 7, trois fois.
pub async fn wake(mac: &str, subnet_broadcast: Option<Ipv4Addr>) -> Result<()> {
    let packet = magic_packet(parse_mac(mac)?);
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.set_broadcast(true)?;
    let mut targets = vec![Ipv4Addr::BROADCAST];
    if let Some(b) = subnet_broadcast {
        targets.push(b);
    }
    for _ in 0..3 {
        for ip in &targets {
            for port in [9u16, 7] {
                let _ = sock.send_to(&packet, SocketAddr::from((*ip, port))).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Ok(())
}

/// Diffusion du /24 d'une adresse IPv4 (approximation courante pour les postes de bureau).
pub fn guess_broadcast(address: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = address.trim().parse().ok()?;
    let o = ip.octets();
    Some(Ipv4Addr::new(o[0], o[1], o[2], 255))
}

/// Réveille l'hôte puis attend qu'il réponde (ICMP ou TCP), au plus `wait`.
pub async fn wake_and_wait(mac: &str, address: &str, port: u16, wait: Duration) -> Result<Duration> {
    let start = Instant::now();
    wake(mac, guess_broadcast(address)).await?;
    let mut last_wake = Instant::now();
    loop {
        let r = crate::netscan::reach::check(address, Some(port), Duration::from_millis(1500)).await;
        if r.up {
            return Ok(start.elapsed());
        }
        if start.elapsed() >= wait {
            return Err(CoreError::Connect(format!(
                "{address} ne répond pas {} s après le réveil (Wake-on-LAN désactivé dans le BIOS / la carte réseau, ou routeur qui bloque la diffusion ?)",
                wait.as_secs()
            )));
        }
        // Nouveau paquet toutes les 30 s (certaines cartes ratent le premier).
        if last_wake.elapsed() > Duration::from_secs(30) {
            let _ = wake(mac, guess_broadcast(address)).await;
            last_wake = Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_formats_and_builds_packet() {
        let m = parse_mac("bc:24:11:0a:0B:ff").unwrap();
        assert_eq!(m, [0xBC, 0x24, 0x11, 0x0A, 0x0B, 0xFF]);
        assert_eq!(parse_mac("BC-24-11-0A-0B-FF").unwrap(), m);
        assert_eq!(parse_mac("bc24.110a.0bff").unwrap(), m);
        assert!(parse_mac("bc:24:11:0a:0b").is_err());
        assert!(parse_mac("zz:24:11:0a:0b:ff").is_err());
        let p = magic_packet(m);
        assert_eq!(p.len(), 102);
        assert!(p[..6].iter().all(|b| *b == 0xFF));
        assert_eq!(&p[96..102], &m);
        assert_eq!(guess_broadcast("192.168.10.42"), Some(Ipv4Addr::new(192, 168, 10, 255)));
    }

    #[tokio::test]
    async fn magic_packet_is_received_on_loopback() {
        // Vérifie l'envoi UDP (sur la boucle locale ; la diffusion réelle est testée manuellement).
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = rx.local_addr().unwrap().port();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.send_to(&magic_packet(parse_mac("00:11:22:33:44:55").unwrap()), ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 200];
        let (n, _) = rx.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 102);
    }
}
