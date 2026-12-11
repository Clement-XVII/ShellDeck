//! Diagnostic de connexion SSH avec le cœur de ShellDeck (même code que l'application).
//!
//! cargo run -p shelldeck-core --example sshprobe -- <hôte> <port> <utilisateur> <mot de passe> ["options SSH"]

use std::sync::{Arc, Mutex};

use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::ssh::{self, options, AuthMaterial, Target, TargetPolicy};
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    tracing_subscriber_init();
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 4 {
        eprintln!("usage : sshprobe <hôte> <port> <utilisateur> <mot de passe> [\"options SSH\"]");
        std::process::exit(2);
    }
    let port: u16 = a[1].parse().unwrap();
    let ov = options::parse(a.get(4).map(String::as_str).unwrap_or("")).expect("options invalides");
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
        preferred: ov.preferred,
        policy: TargetPolicy { allow_legacy: std::env::var("LEGACY").is_ok(), ..Default::default() },
    };
    match ssh::connect(vec![t], known).await {
        Ok(c) => {
            println!("CONNEXION OK (auth none : {}, algorithmes anciens : {:?})", c.auth_none, c.legacy_used);
            match ssh::exec::exec_collect(&c, "echo shelldeck-ok; uname -a", std::time::Duration::from_secs(10)).await {
                Ok((code, out)) => println!("exec (code {code:?}) : {out}"),
                Err(e) => println!("exec impossible : {e}"),
            }
            c.disconnect().await;
        }
        Err(e) => println!("ÉCHEC : {e}"),
    }
}

fn tracing_subscriber_init() {}
