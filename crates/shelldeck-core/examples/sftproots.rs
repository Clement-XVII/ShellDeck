//! Diagnostic : points d'entrée SFTP détectés (lecteurs Windows / montages Linux).
//! cargo run -p shelldeck-core --example sftproots -- <hôte> <port> <utilisateur> <mot de passe>
use std::sync::{Arc, Mutex};

use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::sftp::{self, SftpConn};
use shelldeck_core::ssh::{self, AuthMaterial, Target};
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = a[1].parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let known = Arc::new(Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap()));
    let t = Target {
        host_id: Uuid::new_v4(),
        known_hosts_key: format!("{}:{}", a[0], port),
        address: a[0].clone(),
        port,
        keepalive_secs: None,
        auth: AuthMaterial { username: a[2].clone(), key: None, password: Some(Zeroizing::new(a[3].clone())) },
        accept: None,
        trust_unknown: true,
        preferred: None,
        policy: Default::default(),
    };
    let conn = ssh::connect(vec![t], known).await.expect("connexion");
    let c = SftpConn::open(conn).await.expect("sftp");
    let home = sftp::home(&c.sftp).await.unwrap();
    println!("home = {home}");
    println!("roots = {:?}", sftp::roots(&c.sftp, &home).await);
}
