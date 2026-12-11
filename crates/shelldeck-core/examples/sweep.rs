//! Diagnostic en ligne de commande : `cargo run -p shelldeck-core --example sweep -- 192.168.1.0/24`
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use shelldeck_core::netscan::{self, NetState, SweepEvent, SweepOptions};

#[tokio::main]
async fn main() {
    let cidr = std::env::args().nth(1).expect("usage : sweep <cidr>");
    let dir = std::env::temp_dir().join("shelldeck-sweep-diag");
    std::fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(NetState::load(&dir));
    let hosts = Arc::new(Mutex::new(BTreeMap::new()));
    let h2 = hosts.clone();
    let opts = SweepOptions { services: false, resolve_names: false, ..Default::default() };
    netscan::sweep(&cidr, opts, false, state, Arc::new(move |e| {
        if let SweepEvent::Host { host } = e {
            h2.lock().unwrap().insert(host.ip.clone(), (host.alive_by.clone(), host.mac.clone(), host.ttl));
        }
    }))
    .await
    .unwrap();
    let hosts = hosts.lock().unwrap();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut macs: BTreeMap<String, usize> = BTreeMap::new();
    for (ip, (how, mac, ttl)) in hosts.iter() {
        *by.entry(how.split('/').next().unwrap().to_string()).or_default() += 1;
        if let Some(m) = mac {
            *macs.entry(m.clone()).or_default() += 1;
        }
        println!("{ip:16} {how:8} {:18} {:?}", mac.clone().unwrap_or_default(), ttl);
    }
    println!("\nPar méthode : {by:?}");
    println!("MAC partagées par plusieurs IP : {:?}", macs.iter().filter(|(_, n)| **n > 1).collect::<Vec<_>>());
}
