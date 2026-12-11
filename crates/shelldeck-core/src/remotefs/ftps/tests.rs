//! Tests FTPS : empreinte, décision de confiance et parcours complet contre un faux serveur FTPS
//! minimal (TLS explicite, EPSV, MLSD, RETR, STOR) écrit avec tokio-rustls.

use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::model::FileAccess;

/// Certificat auto-signé de test (EC P-256, CN=ftps-test) et sa clé PKCS#8.
const CERT_B64: &str = "MIIBgDCCASWgAwIBAgIUaALbDM5UEdPAMco1NeR/XZpV6rgwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJZnRwcy10ZXN0MCAXDTI2MTIxMTEwNTYzMFoYDzIxMjYxMTE3MTA1NjMwWjAUMRIwEAYDVQQDDAlmdHBzLXRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ2sT/Vh0Q9cp29LeW4OJ4IMZAOcRo+IAvc/9RWwOlnfCjHtknca3uG8tFNO/8Ykw+FX1fNtKKMDlAuTeV9AfdTo1MwUTAdBgNVHQ4EFgQUtoaiUeqc+jLkN76gplDXzL3xXmcwHwYDVR0jBBgwFoAUtoaiUeqc+jLkN76gplDXzL3xXmcwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEApob9DWDsSNG5fMmR+toWia+VT7rmMkyrNTO8BCOi3YgCIQDMN2uKcN+R5i2J9M0z3OdXqRAeyEVa/DJ76EY8dgWUog==";
const KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGCfhNokYCBDqhLf9rlpjvNw5DgYOyFVIvY0fYqx69PqhRANCAAQ2sT/Vh0Q9cp29LeW4OJ4IMZAOcRo+IAvc/9RWwOlnfCjHtknca3uG8tFNO/8Ykw+FX1fNtKKMDlAuTeV9AfdT";
/// SHA-256 de la clé publique, calculé indépendamment avec openssl.
const FP: &str = "SHA256:FgG8Q3KkuWl3ueXulHwkPZqAcdsxITl813lK04Afgws";

fn der(b64: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
}

#[test]
fn fingerprint_matches_openssl() {
    assert_eq!(cert_fingerprint(&der(CERT_B64)).unwrap(), FP);
    assert!(cert_fingerprint(b"pas un certificat").is_err());
    assert_eq!(known_key(" Srv.Local ", 21), "ftps://srv.local:21");
    assert_eq!(known_key("[fe80::1]", 990), "ftps://[fe80::1]:990");
}

#[test]
fn trust_decision() {
    let dir = tempfile::tempdir().unwrap();
    let known = Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap());
    let key = "ftps://srv:21";
    match decide_trust(&known, key, FP, None) {
        Err(CoreError::UnknownHostKey { host, algorithm, fingerprint }) => {
            assert_eq!((host.as_str(), algorithm.as_str(), fingerprint.as_str()), (key, ALGO, FP));
        }
        other => panic!("attendu UnknownHostKey, obtenu {other:?}"),
    }
    // Approbation d'une autre empreinte / d'un autre hôte : sans effet.
    let wrong = AcceptKey { host: key.into(), fingerprint: "SHA256:autre".into() };
    assert!(matches!(decide_trust(&known, key, FP, Some(&wrong)), Err(CoreError::UnknownHostKey { .. })));
    let other_host = AcceptKey { host: "ftps://autre:21".into(), fingerprint: FP.into() };
    assert!(matches!(decide_trust(&known, key, FP, Some(&other_host)), Err(CoreError::UnknownHostKey { .. })));
    // Approbation correcte : enregistrée, puis reconnue sans approbation.
    let ok = AcceptKey { host: key.into(), fingerprint: FP.into() };
    decide_trust(&known, key, FP, Some(&ok)).unwrap();
    decide_trust(&known, key, FP, None).unwrap();
    // Clé changée : toujours bloquant, même avec une approbation.
    let changed = AcceptKey { host: key.into(), fingerprint: "SHA256:nouvelle".into() };
    match decide_trust(&known, key, "SHA256:nouvelle", Some(&changed)) {
        Err(CoreError::HostKeyChanged { old_fingerprint, new_fingerprint, .. }) => {
            assert_eq!((old_fingerprint.as_str(), new_fingerprint.as_str()), (FP, "SHA256:nouvelle"));
        }
        other => panic!("attendu HostKeyChanged, obtenu {other:?}"),
    }
}

#[test]
fn listing_parsing() {
    let mlsd = vec![
        "type=cdir;modify=20240101000000; .".to_string(),
        "type=dir;modify=20240101000000; sous".to_string(),
        "type=file;size=5;modify=20240102030405; a.txt".to_string(),
    ];
    let l = FtpsFs::parse_listing("/home", &mlsd, true);
    assert_eq!(l.iter().map(|e| (e.path.as_str(), e.is_dir, e.size)).collect::<Vec<_>>(), vec![("/home/sous", true, 0), ("/home/a.txt", false, 5)]);
    let unix = vec![
        "total 8".to_string(),
        "drwxr-xr-x 2 u g 4096 Jan 01 2024 docs".to_string(),
        "-rw-r--r-- 1 u g 12 Jan 01 2024 b.log".to_string(),
    ];
    let l = FtpsFs::parse_listing("/", &unix, false);
    assert_eq!(l.iter().map(|e| (e.path.as_str(), e.is_dir, e.size)).collect::<Vec<_>>(), vec![("/docs", true, 0), ("/b.log", false, 12)]);
}

// ---------------------------------------------------------------------------------------------
// Faux serveur FTPS
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Seen {
    commands: Vec<String>,
    stored: Vec<(String, Vec<u8>)>,
}

fn acceptor() -> tokio_rustls::TlsAcceptor {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(der(CERT_B64))], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der(KEY_B64))))
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

async fn serve_one(sock: TcpStream, tls: tokio_rustls::TlsAcceptor, seen: Arc<Mutex<Seen>>) {
    let mut sock = BufReader::new(sock);
    sock.get_mut().write_all(b"220 faux serveur\r\n").await.unwrap();
    let mut line = String::new();
    sock.read_line(&mut line).await.unwrap();
    seen.lock().unwrap().commands.push(line.trim().to_string());
    if !line.starts_with("AUTH TLS") {
        let _ = sock.get_mut().write_all(b"530 TLS requis\r\n").await;
        return;
    }
    sock.get_mut().write_all(b"234 ok\r\n").await.unwrap();
    let Ok(stream) = tls.accept(sock.into_inner()).await else { return };
    let mut c = BufReader::new(stream);
    let mut pasv: Option<TcpListener> = None;
    loop {
        let mut line = String::new();
        if c.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_string();
        seen.lock().unwrap().commands.push(line.clone());
        let (cmd, arg) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        let reply: String = match cmd {
            "PBSZ" | "PROT" | "TYPE" | "NOOP" => "200 ok\r\n".into(),
            "USER" => "331 mot de passe ?\r\n".into(),
            "PASS" if arg == "bon" => "230 bienvenue\r\n".into(),
            "PASS" => "530 refusé\r\n".into(),
            "FEAT" => "211-Features:\r\n EPSV\r\n MLST type*;size*;modify*;\r\n211 End\r\n".into(),
            "PWD" => "257 \"/home/test\" est le dossier courant\r\n".into(),
            "EPSV" => {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let p = l.local_addr().unwrap().port();
                pasv = Some(l);
                format!("229 Entering Extended Passive Mode (|||{p}|)\r\n")
            }
            "MLSD" | "RETR" | "STOR" => {
                let Some(l) = pasv.take() else { return };
                c.get_mut().write_all(b"150 ouverture\r\n").await.unwrap();
                let (d, _) = l.accept().await.unwrap();
                let mut d = tls.accept(d).await.unwrap();
                match cmd {
                    "MLSD" => {
                        d.write_all(b"type=dir;modify=20240101000000; sous\r\ntype=file;size=5;modify=20240101000000; a.txt\r\n")
                            .await
                            .unwrap();
                    }
                    "RETR" => d.write_all(b"hello").await.unwrap(),
                    _ => {
                        let mut buf = Vec::new();
                        let _ = d.read_to_end(&mut buf).await;
                        seen.lock().unwrap().stored.push((arg.to_string(), buf));
                    }
                }
                let _ = d.shutdown().await;
                "226 terminé\r\n".into()
            }
            "QUIT" => {
                let _ = c.get_mut().write_all(b"221 au revoir\r\n").await;
                return;
            }
            _ => "502 non implémenté\r\n".into(),
        };
        c.get_mut().write_all(reply.as_bytes()).await.unwrap();
    }
}

async fn fake_server() -> (u16, Arc<Mutex<Seen>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s = seen.clone();
    tokio::spawn(async move {
        let tls = acceptor();
        while let Ok((sock, _)) = l.accept().await {
            tokio::spawn(serve_one(sock, tls.clone(), s.clone()));
        }
    });
    (port, seen)
}

fn target(port: u16, pass: &str) -> FileTarget {
    FileTarget {
        address: "127.0.0.1".into(),
        username: Some("test".into()),
        password: Some(pass.into()),
        access: FileAccess { ftps_port: Some(port), ..Default::default() },
    }
}

#[tokio::test]
async fn ftps_tofu_then_transfers() {
    let (port, seen) = fake_server().await;
    let dir = tempfile::tempdir().unwrap();
    let known = Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap());
    let key = known_key("127.0.0.1", port);

    // 1. Certificat inconnu : refus AVANT tout envoi d'identifiants.
    match open_ftps(target(port, "bon"), &known, None).await {
        Err(CoreError::UnknownHostKey { host, fingerprint, algorithm }) => {
            assert_eq!((host.as_str(), fingerprint.as_str(), algorithm.as_str()), (key.as_str(), FP, ALGO));
        }
        Err(e) => panic!("attendu UnknownHostKey, obtenu {e:?}"),
        Ok(_) => panic!("attendu UnknownHostKey, connexion acceptée"),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !seen.lock().unwrap().commands.iter().any(|c| c.starts_with("USER") || c.starts_with("PASS")),
        "identifiants envoyés avant la décision de confiance"
    );

    // 2. Mauvais mot de passe après approbation : AuthFailed (et empreinte enregistrée).
    let accept = AcceptKey { host: key.clone(), fingerprint: FP.into() };
    assert!(matches!(
        open_ftps(target(port, "mauvais"), &known, Some(&accept)).await,
        Err(CoreError::AuthFailed { .. })
    ));

    // 3. Empreinte enregistrée : connexion directe, listing, téléchargement, envoi.
    let fs = open_ftps(target(port, "bon"), &known, None).await.unwrap();
    assert_eq!(fs.home().await.unwrap(), "/home/test");
    assert_eq!(fs.roots().await, vec!["/".to_string(), "/home/test/".to_string()]);
    let l = fs.list("/home/test").await.unwrap();
    assert_eq!(l.iter().map(|e| (e.name.as_str(), e.is_dir)).collect::<Vec<_>>(), vec![("sous", true), ("a.txt", false)]);
    assert!(fs.list("/home/../etc").await.is_err());

    let dl = tempfile::tempdir().unwrap();
    let last = Mutex::new(None::<Progress>);
    let cb = |p: Progress| *last.lock().unwrap() = Some(p);
    // La taille (SIZE) n'est pas gérée par le faux serveur : 0, sans échec.
    fs.download("/home/test/a.txt", false, dl.path(), &cb).await.unwrap();
    assert_eq!(std::fs::read(dl.path().join("a.txt")).unwrap(), b"hello");
    assert!(last.lock().unwrap().as_ref().unwrap().finished);

    let up = tempfile::tempdir().unwrap();
    let f = up.path().join("envoi.bin");
    std::fs::write(&f, vec![9u8; 100_000]).unwrap();
    fs.upload(&f, "/home/test", &cb).await.unwrap();
    let p = last.lock().unwrap().clone().unwrap();
    assert!(p.finished && p.bytes_done == 100_000 && p.files_done == 1);
    assert_eq!(seen.lock().unwrap().stored, vec![("/home/test/envoi.bin".to_string(), vec![9u8; 100_000])]);
    fs.close().await;

    // 4. Certificat différent de celui épinglé : blocage.
    known.lock().unwrap().add(&key, ALGO, "SHA256:ancienne", "SHA256:ancienne").unwrap();
    assert!(matches!(open_ftps(target(port, "bon"), &known, Some(&accept)).await, Err(CoreError::HostKeyChanged { .. })));
}

#[tokio::test]
async fn ftps_unreachable_fails_cleanly() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let known = Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap());
    assert!(matches!(open_ftps(target(port, "x"), &known, None).await, Err(CoreError::Connect(_))));
}
