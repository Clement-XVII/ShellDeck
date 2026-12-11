//! Données de démonstration pour vérifier l'interface : cargo run --example seed -- <dossier>
use shelldeck_core::inventory::Inventory;
use shelldeck_core::model::{Folder, Host};
use shelldeck_core::vault::{Secret, Vault, VaultFolder};
use uuid::Uuid;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("dossier"));
    std::fs::create_dir_all(&dir).unwrap();
    let mut inv = Inventory::load(dir.join("inventory.json")).unwrap();
    let mut folder = |name: &str, parent: Option<Uuid>| {
        inv.upsert_folder(Folder { id: Uuid::new_v4(), name: name.into(), parent_id: parent }).unwrap().id
    };
    let siege = folder("Siège", None);
    let bat_a = folder("Bat A", None);
    let bat_b = folder("Bat B", None);
    let srv = folder("SRV", Some(siege));
    let mut add = |name: &str, addr: &str, port: u16, f: Uuid| {
        let h: Host = serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(), "name": name, "address": addr, "port": port, "username": "cisco", "folderId": f
        }))
        .unwrap();
        inv.upsert_host(h).unwrap();
    };
    add("Switch-Cisco (kbd)", "127.0.0.1", 2201, bat_a);
    add("Switch-Cisco (pw)", "127.0.0.1", 2202, bat_a);
    add("PC-A-02", "192.168.250.12", 22, bat_a);
    add("PC-B-01", "192.168.250.21", 22, bat_b);
    add("PC-B-02", "192.168.250.22", 22, bat_b);
    add("SRV-01", "127.0.0.1", 2202, srv);
    add("SRV-02", "10.255.255.1", 22, srv);
    let mut v = Vault::new(dir.join("vault.json"));
    v.create("motdepasse-test").unwrap();
    let fsrv = v.folder_save(VaultFolder { id: Uuid::new_v4(), name: "SRV-01".into() }).unwrap();
    let p = v.add_password("cisco".into(), Some("cisco".into()), Secret::new("Cisco12345!".into())).unwrap();
    for n in ["root SRV-01", "enable SRV-01", "sudo SRV-01"] {
        let x = v.add_password(n.into(), Some("root".into()), Secret::new("x".into())).unwrap();
        v.set_folder(x.id, Some(fsrv.id)).unwrap();
    }
    for i in 1..=12 {
        v.add_password(format!("Admin local {i:02}"), Some("administrateur".into()), Secret::new("x".into())).unwrap();
    }
    // Mot de passe « cisco » associé aux switchs.
    let ids: Vec<_> = inv.data.hosts.iter().filter(|h| h.name.starts_with("Switch") || h.name == "SRV-01").map(|h| h.id).collect();
    for id in ids {
        let mut h = inv.host(id).unwrap().clone();
        h.password_id = Some(p.id);
        inv.upsert_host(h).unwrap();
    }
    println!("ok");
}
