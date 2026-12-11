//! Sondes bas niveau : ICMP echo (sans privilèges sous Windows via IcmpSendEcho),
//! résolution ARP, DNS inverse et nom NetBIOS (NBSTAT).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

/// Réponse ICMP : (latence en ms, TTL reçu).
#[cfg(windows)]
pub fn ping(ip: Ipv4Addr, timeout_ms: u32) -> Option<(f64, u8)> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };
    let payload = [0x61u8; 32];
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8 + 64];
    // SAFETY : appels Win32 documentés, tampons dimensionnés selon la doc d'IcmpSendEcho,
    // réponse lue avec read_unaligned (tampon d'octets non aligné).
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let n = IcmpSendEcho(
            h,
            u32::from_ne_bytes(ip.octets()),
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr() as *mut c_void,
            reply.len() as u32,
            timeout_ms,
        );
        let out = if n > 0 {
            let r: ICMP_ECHO_REPLY = std::ptr::read_unaligned(reply.as_ptr() as *const ICMP_ECHO_REPLY);
            (r.Status == 0 && r.Address == u32::from_ne_bytes(ip.octets()))
                .then_some((r.RoundTripTime as f64, r.Options.Ttl))
        } else {
            None
        };
        IcmpCloseHandle(h);
        out
    }
}

/// Repli portable : commande `ping` du système.
#[cfg(not(windows))]
pub fn ping(ip: Ipv4Addr, timeout_ms: u32) -> Option<(f64, u8)> {
    let secs = timeout_ms.div_ceil(1000).max(1).to_string();
    let out = std::process::Command::new("ping")
        .args(["-c", "1", "-W", &secs, &ip.to_string()])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let grab = |key: &str| {
        s.split(key)
            .nth(1)
            .map(|r| r.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect::<String>())
    };
    let ttl = grab("ttl=")?.parse().ok()?;
    let ms = grab("time=").and_then(|t| t.parse().ok()).unwrap_or(0.0);
    Some((ms, ttl))
}

/// Adresse MAC via ARP (uniquement sur le même segment L2).
#[cfg(windows)]
pub fn arp(ip: Ipv4Addr) -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    // SAFETY : tampon de 8 octets, longueur annoncée 6 conformément à la doc SendARP.
    let r = unsafe { SendARP(u32::from_ne_bytes(ip.octets()), 0, mac.as_mut_ptr() as *mut _, &mut len) };
    (r == 0 && len == 6 && mac[..6] != [0; 6]).then(|| format_mac(&mac[..6]))
}

#[cfg(not(windows))]
pub fn arp(ip: Ipv4Addr) -> Option<String> {
    let table = std::fs::read_to_string("/proc/net/arp").ok()?;
    table.lines().skip(1).find_map(|l| {
        let cols: Vec<&str> = l.split_whitespace().collect();
        (cols.first() == Some(&ip.to_string().as_str()) && cols.get(3).is_some_and(|m| *m != "00:00:00:00:00:00"))
            .then(|| cols[3].to_uppercase())
    })
}

pub fn format_mac(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

pub async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let fut = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok());
    let name = tokio::time::timeout(Duration::from_millis(2500), fut).await.ok()?.ok()??;
    (name != ip.to_string()).then_some(name)
}

#[derive(Debug, Clone, Default)]
pub struct NetbiosInfo {
    pub name: Option<String>,
    pub group: Option<String>,
    pub mac: Option<String>,
}

fn nbstat_request(id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    p.push(0x20);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0F));
    }
    p.push(0);
    p.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);
    p
}

pub fn parse_nbstat(buf: &[u8]) -> Option<NetbiosInfo> {
    let mut off = 12usize;
    // Nom de la réponse : pointeur compressé ou suite de labels.
    if buf.get(off)? & 0xC0 == 0xC0 {
        off += 2;
    } else {
        while *buf.get(off)? != 0 {
            off += 1 + *buf.get(off)? as usize;
        }
        off += 1;
    }
    off += 2 + 2 + 4 + 2; // type, classe, TTL, RDLENGTH
    let count = *buf.get(off)? as usize;
    off += 1;
    let mut info = NetbiosInfo::default();
    for _ in 0..count {
        let rec = buf.get(off..off + 18)?;
        let name = String::from_utf8_lossy(&rec[..15]).trim_end().to_string();
        let suffix = rec[15];
        let group = u16::from_be_bytes([rec[16], rec[17]]) & 0x8000 != 0;
        if suffix == 0 && !group && info.name.is_none() {
            info.name = Some(name);
        } else if suffix == 0 && group && info.group.is_none() {
            info.group = Some(name);
        }
        off += 18;
    }
    if let Some(m) = buf.get(off..off + 6) {
        if m != [0; 6] {
            info.mac = Some(format_mac(m));
        }
    }
    Some(info)
}

pub async fn netbios(ip: Ipv4Addr, timeout: Duration) -> Option<NetbiosInfo> {
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let id = (u32::from(ip) & 0xFFFF) as u16;
    sock.send_to(&nbstat_request(id), (ip, 137)).await.ok()?;
    let mut buf = [0u8; 1024];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await.ok()?.ok()?;
    parse_nbstat(&buf[..n]).filter(|i| i.name.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nbstat_roundtrip() {
        let req = nbstat_request(7);
        assert_eq!(req.len(), 50);
        assert_eq!(&req[13..15], b"CK"); // '*' = 0x2A
        // Réponse synthétique : en-tête + nom compressé + 2 noms + MAC.
        let mut r = vec![0u8; 12];
        r.extend_from_slice(&[0xC0, 0x0C, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0]);
        r.push(2);
        let mut n1 = b"PC-ACCUEIL     ".to_vec();
        n1.extend_from_slice(&[0x00, 0x04, 0x00]);
        let mut n2 = b"DOMAINE        ".to_vec();
        n2.extend_from_slice(&[0x00, 0x84, 0x00]);
        r.extend(n1);
        r.extend(n2);
        r.extend_from_slice(&[0x00, 0x15, 0x5D, 0x01, 0x02, 0x03]);
        let i = parse_nbstat(&r).unwrap();
        assert_eq!(i.name.as_deref(), Some("PC-ACCUEIL"));
        assert_eq!(i.group.as_deref(), Some("DOMAINE"));
        assert_eq!(i.mac.as_deref(), Some("00:15:5D:01:02:03"));
    }

    #[test]
    fn loopback_answers_ping() {
        assert!(ping(Ipv4Addr::LOCALHOST, 1000).is_some());
    }
}
