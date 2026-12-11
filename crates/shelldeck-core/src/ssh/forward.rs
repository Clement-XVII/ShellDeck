//! Redirections de ports attachées à une session SSH : locale (-L) et dynamique SOCKS5 (-D).
//!
//! Par défaut l'écoute est limitée à la boucle locale ; une autre adresse exige l'option
//! explicite `allow_non_loopback` de la redirection. Le proxy SOCKS5 borne la durée de la
//! négociation (10 s) et le nombre de connexions simultanées (64).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::error::{CoreError, Result};
use crate::model::{ForwardKind, PortForward};
use crate::ssh::Connection;

pub type Log = Arc<dyn Fn(String) + Send + Sync>;

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_MAX_CONNECTIONS: usize = 64;

fn is_loopback(addr: &str) -> bool {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    a.eq_ignore_ascii_case("localhost") || a.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Adresse d'écoute validée (boucle locale par défaut).
pub fn check_bind(fwd: &PortForward) -> Result<String> {
    let bind_addr = fwd.bind_address.clone().filter(|a| !a.trim().is_empty()).unwrap_or_else(|| "127.0.0.1".into());
    if !is_loopback(&bind_addr) && !fwd.allow_non_loopback {
        return Err(CoreError::Invalid(format!(
            "écoute sur {bind_addr} refusée : le tunnel serait accessible depuis le réseau. \
             Cochez « Autoriser l'écoute hors boucle locale » sur la redirection si c'est voulu."
        )));
    }
    if fwd.kind == ForwardKind::Local && (fwd.dest_host.as_deref().unwrap_or("").is_empty() || fwd.dest_port.is_none()) {
        return Err(CoreError::Invalid("redirection locale : destination incomplète".into()));
    }
    let host = if bind_addr.contains(':') && !bind_addr.starts_with('[') { format!("[{bind_addr}]") } else { bind_addr };
    Ok(format!("{host}:{}", fwd.bind_port))
}

/// Démarre l'écoute locale ; la tâche renvoyée doit être annulée à la fermeture de la session.
pub async fn start(conn: Arc<Connection>, fwd: PortForward, log: Log) -> Result<JoinHandle<()>> {
    Ok(start_bound(conn, fwd, log).await?.0)
}

/// Comme [`start`], en renvoyant aussi le port local réellement ouvert (port 0 = automatique).
pub async fn start_bound(conn: Arc<Connection>, fwd: PortForward, log: Log) -> Result<(JoinHandle<()>, u16)> {
    let bind = check_bind(&fwd)?;
    let listener = TcpListener::bind(&bind)
        .await
        .map_err(|e| CoreError::Io(format!("écoute sur {bind} impossible : {e}")))?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(fwd.bind_port);
    let bind = bind.rsplit_once(':').map(|(h, _)| format!("{h}:{port}")).unwrap_or(bind);
    log(match fwd.kind {
        ForwardKind::Local => format!(
            "Redirection locale {bind} → {}:{}",
            fwd.dest_host.as_deref().unwrap_or(""),
            fwd.dest_port.unwrap_or(0)
        ),
        ForwardKind::Dynamic => format!("Proxy SOCKS5 sur {bind}"),
    });
    if fwd.allow_non_loopback && !is_loopback(&bind) {
        log(format!("⚠ {bind} écoute hors de la boucle locale : accessible depuis le réseau"));
    }
    let slots = Arc::new(Semaphore::new(SOCKS_MAX_CONNECTIONS));
    let task = tokio::spawn(async move {
        loop {
            let Ok((sock, peer)) = listener.accept().await else { break };
            let (conn, fwd, log) = (conn.clone(), fwd.clone(), log.clone());
            let permit = if fwd.kind == ForwardKind::Dynamic {
                match slots.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        log(format!("SOCKS5 {} : {SOCKS_MAX_CONNECTIONS} connexions déjà ouvertes, connexion refusée", fwd.bind_port));
                        drop(sock);
                        continue;
                    }
                }
            } else {
                None
            };
            tokio::spawn(async move {
                let _permit = permit;
                let r = match fwd.kind {
                    ForwardKind::Local => {
                        let host = fwd.dest_host.clone().unwrap_or_default();
                        tunnel(&conn, sock, host, fwd.dest_port.unwrap_or(0), peer).await
                    }
                    ForwardKind::Dynamic => socks5(&conn, sock, peer).await,
                };
                if let Err(e) = r {
                    log(format!("redirection {} : {e}", fwd.bind_port));
                }
            });
        }
    });
    Ok((task, port))
}

async fn tunnel(conn: &Connection, mut sock: TcpStream, host: String, port: u16, peer: std::net::SocketAddr) -> Result<()> {
    let ch = conn
        .handle
        .channel_open_direct_tcpip(host, port as u32, peer.ip().to_string(), peer.port() as u32)
        .await?;
    let mut stream = ch.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
    Ok(())
}

/// Négociation SOCKS5 (sans authentification, commande CONNECT) : renvoie la destination.
async fn socks5_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(sock: &mut S) -> Result<(String, u16)> {
    let mut head = [0u8; 2];
    sock.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(CoreError::Invalid("client non SOCKS5".into()));
    }
    let mut methods = vec![0u8; head[1] as usize];
    sock.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        sock.write_all(&[5, 0xFF]).await?;
        return Err(CoreError::Invalid("SOCKS5 : aucune méthode sans authentification".into()));
    }
    sock.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    if req[1] != 1 {
        sock.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(CoreError::Invalid("SOCKS5 : seule la commande CONNECT est gérée".into()));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            sock.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            sock.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            sock.read_exact(&mut a).await?;
            Ipv6Addr::from(a).to_string()
        }
        _ => return Err(CoreError::Invalid("SOCKS5 : type d'adresse inconnu".into())),
    };
    let mut p = [0u8; 2];
    sock.read_exact(&mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

/// Serveur SOCKS5 minimal ; la négociation est bornée à 10 s.
async fn socks5(conn: &Connection, mut sock: TcpStream, peer: std::net::SocketAddr) -> Result<()> {
    let (host, port) = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, socks5_handshake(&mut sock))
        .await
        .map_err(|_| CoreError::Invalid("SOCKS5 : négociation trop longue (10 s), connexion fermée".into()))??;
    match conn
        .handle
        .channel_open_direct_tcpip(host.clone(), port as u32, peer.ip().to_string(), peer.port() as u32)
        .await
    {
        Ok(ch) => {
            sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut stream = ch.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
            Ok(())
        }
        Err(e) => {
            sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Err(CoreError::Connect(format!("{host}:{port} : {e}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(addr: Option<&str>, allow: bool) -> PortForward {
        PortForward {
            kind: ForwardKind::Dynamic,
            bind_address: addr.map(str::to_string),
            bind_port: 1080,
            allow_non_loopback: allow,
            ..Default::default()
        }
    }

    #[test]
    fn non_loopback_bind_requires_explicit_option() {
        assert_eq!(check_bind(&fwd(None, false)).unwrap(), "127.0.0.1:1080");
        assert!(check_bind(&fwd(Some("localhost"), false)).is_ok());
        assert_eq!(check_bind(&fwd(Some("::1"), false)).unwrap(), "[::1]:1080");
        assert!(check_bind(&fwd(Some("0.0.0.0"), false)).is_err());
        assert!(check_bind(&fwd(Some("192.168.1.10"), false)).is_err());
        assert!(check_bind(&fwd(Some("0.0.0.0"), true)).is_ok());
    }

    #[tokio::test]
    async fn socks_handshake_parses_connect_and_times_out() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let t = tokio::spawn(async move { socks5_handshake(&mut server).await });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [5, 0]);
        client.write_all(&[5, 1, 0, 3, 9]).await.unwrap();
        client.write_all(b"intra.lan").await.unwrap();
        client.write_all(&443u16.to_be_bytes()).await.unwrap();
        assert_eq!(t.await.unwrap().unwrap(), ("intra.lan".to_string(), 443));

        // Client muet : la négociation est abandonnée (délai raccourci pour le test).
        let (_c, mut s) = tokio::io::duplex(64);
        let r = tokio::time::timeout(Duration::from_millis(100), socks5_handshake(&mut s)).await;
        assert!(r.is_err());
    }
}
