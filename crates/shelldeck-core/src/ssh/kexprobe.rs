//! Diagnostic de négociation : lit la proposition KEXINIT du serveur (en clair, avant tout
//! chiffrement) pour expliquer un échec sans `ssh -vvv`. Aucune donnée n'est envoyée au-delà de
//! la bannière ; la connexion est fermée aussitôt après lecture.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Default)]
pub struct ServerProposal {
    pub banner: String,
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

impl ServerProposal {
    pub fn describe(&self) -> [(&'static str, String); 4] {
        let j = |v: &Vec<String>| v.iter().filter(|n| !n.starts_with("ext-info") && !n.starts_with("kex-strict")).cloned().collect::<Vec<_>>().join(", ");
        [
            ("KexAlgorithms", j(&self.kex)),
            ("HostKeyAlgorithms", j(&self.host_key)),
            ("Ciphers", j(&self.ciphers)),
            ("MACs", j(&self.macs)),
        ]
    }
}

fn name_list(buf: &mut &[u8]) -> Option<Vec<String>> {
    if buf.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + n || n > 64 * 1024 {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[4..4 + n]).into_owned();
    *buf = &buf[4 + n..];
    Some(if s.is_empty() { vec![] } else { s.split(',').map(str::to_string).collect() })
}

/// Analyse le contenu (payload) d'un paquet SSH_MSG_KEXINIT.
pub fn parse_kexinit(payload: &[u8]) -> Option<ServerProposal> {
    if payload.first() != Some(&20) || payload.len() < 17 {
        return None;
    }
    let mut r = &payload[17..]; // type + cookie de 16 octets
    let kex = name_list(&mut r)?;
    let host_key = name_list(&mut r)?;
    let ciphers = name_list(&mut r)?; // client → serveur
    let _ciphers_sc = name_list(&mut r)?;
    let macs = name_list(&mut r)?;
    Some(ServerProposal { banner: String::new(), kex, host_key, ciphers, macs })
}

async fn read_proposal(addr: &str, port: u16) -> Result<ServerProposal> {
    let stream = TcpStream::connect((addr, port)).await?;
    let mut rd = BufReader::new(stream);
    let mut banner = String::new();
    // Des lignes peuvent précéder la bannière (RFC 4253 §4.2).
    for _ in 0..20 {
        banner.clear();
        if rd.read_line(&mut banner).await? == 0 {
            return Err(CoreError::Connect("connexion fermée avant la bannière SSH".into()));
        }
        if banner.starts_with("SSH-") {
            break;
        }
    }
    if !banner.starts_with("SSH-") {
        return Err(CoreError::Connect("bannière SSH introuvable".into()));
    }
    rd.get_mut().write_all(b"SSH-2.0-ShellDeck_diagnostic\r\n").await?;
    let mut len = [0u8; 4];
    rd.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=256 * 1024).contains(&len) {
        return Err(CoreError::Connect("paquet KEXINIT invalide".into()));
    }
    let mut pkt = vec![0u8; len];
    rd.read_exact(&mut pkt).await?;
    let pad = pkt[0] as usize;
    let payload = pkt.get(1..len.saturating_sub(pad)).unwrap_or(&[]);
    let mut p = parse_kexinit(payload).ok_or_else(|| CoreError::Connect("KEXINIT illisible".into()))?;
    p.banner = banner.trim().to_string();
    Ok(p)
}

/// Lit la proposition du serveur (délai de 8 s).
pub async fn server_proposal(addr: &str, port: u16) -> Result<ServerProposal> {
    let p = tokio::time::timeout(Duration::from_secs(8), read_proposal(addr, port))
        .await
        .map_err(|_| CoreError::Connect("délai dépassé pendant le diagnostic".into()))??;
    tracing::debug!(
        "KEXINIT de {addr}:{port} ({}) : kex={:?} hostkey={:?} ciphers={:?} macs={:?}",
        p.banner,
        p.kex,
        p.host_key,
        p.ciphers,
        p.macs
    );
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nl(v: &[&str]) -> Vec<u8> {
        let s = v.join(",");
        let mut out = (s.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn parses_sg220_like_kexinit() {
        let mut p = vec![20u8];
        p.extend_from_slice(&[0u8; 16]);
        p.extend(nl(&["ecdh-sha2-nistp256", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1"]));
        p.extend(nl(&["ssh-rsa", "ssh-dss"]));
        p.extend(nl(&["aes128-ctr", "aes256-gcm@openssh.com"]));
        p.extend(nl(&["aes128-ctr"]));
        p.extend(nl(&["umac-64-etm@openssh.com", "hmac-sha2-256"]));
        p.extend(nl(&["hmac-sha2-256"]));
        let r = parse_kexinit(&p).unwrap();
        assert_eq!(r.kex.len(), 3);
        assert_eq!(r.host_key, vec!["ssh-rsa", "ssh-dss"]);
        assert_eq!(r.macs[1], "hmac-sha2-256");
        assert!(parse_kexinit(&[21, 0]).is_none());
        assert!(parse_kexinit(&p[..30]).is_none(), "paquet tronqué rejeté");
    }
}
