//! Diagnostic F7 : déploiement / audit / révocation d'une clé sur un serveur de test.
//! cargo run --example keyprobe -- <hôte> <port> <utilisateur> <mot de passe>
use std::sync::{Arc, Mutex};

use shelldeck_core::keydeploy::{self, KeyScope};
use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::ssh::{self, AuthMaterial, Target};
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let dir = tempfile::tempdir().unwrap();
    let known = Arc::new(Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap()));
    let port: u16 = a[1].parse().unwrap();
    let t = Target {
        host_id: Uuid::new_v4(),
        known_hosts_key: format!("{}:{port}", a[0]),
        address: a[0].clone(),
        port,
        keepalive_secs: None,
        auth: AuthMaterial { username: a[2].clone(), key: None, password: Some(Zeroizing::new(a[3].clone())) },
        accept: None,
        trust_unknown: true,
        preferred: Some(ssh::options::with_legacy(None, false)),
        policy: Default::default(),
    };
    let conn = ssh::connect(vec![t], known).await.expect("connexion");
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test";
    println!("déploiement : {}", keydeploy::deploy(&conn, key, KeyScope::User).await.unwrap());
    println!("redéploiement : {}", keydeploy::deploy(&conn, key, KeyScope::User).await.unwrap());
    let (keys, pw) = keydeploy::audit(&conn).await.unwrap();
    println!("audit : {keys:?} ; mot de passe autorisé : {pw:?}");
    println!("révocation : {}", keydeploy::revoke(&conn, key).await.unwrap());
    println!("audit après : {:?}", keydeploy::audit(&conn).await.unwrap().0);
}
