//! Résolution constructeur à partir de l'adresse MAC (préfixe OUI IEEE sur 24 bits).
//!
//! La base IEEE MA-L complète est embarquée (data/oui.tsv) ; elle se met à jour en
//! important une version plus récente du fichier officiel IEEE `oui.csv`
//! (https://standards-oui.ieee.org/oui/oui.csv) ou le fichier `manuf` de Wireshark.

use std::collections::HashMap;
use std::path::Path;

use crate::error::{CoreError, Result};

/// Préfixes embarqués : (OUI, constructeur).
const SEED: &[(&str, &str)] = &[
    ("00:00:0C", "Cisco Systems"),
    ("00:50:56", "VMware"),
    ("00:0C:29", "VMware"),
    ("00:05:69", "VMware"),
    ("00:1C:14", "VMware"),
    ("00:15:5D", "Microsoft (Hyper-V)"),
    ("08:00:27", "Oracle VirtualBox"),
    ("BC:24:11", "Proxmox Server Solutions"),
    ("B8:27:EB", "Raspberry Pi Foundation"),
    ("DC:A6:32", "Raspberry Pi Trading"),
    ("E4:5F:01", "Raspberry Pi Trading"),
    ("D8:3A:DD", "Raspberry Pi Trading"),
    ("2C:CF:67", "Raspberry Pi Trading"),
    ("28:CD:C1", "Raspberry Pi Trading"),
    ("A8:61:0A", "Arduino"),
    ("24:0A:C4", "Espressif"),
    ("30:AE:A4", "Espressif"),
    ("24:6F:28", "Espressif"),
    ("00:00:48", "Seiko Epson"),
    ("00:00:85", "Canon"),
    ("00:00:AA", "Xerox"),
    ("00:00:74", "Ricoh"),
    ("00:C0:EE", "Kyocera"),
    ("00:04:F2", "Polycom"),
    ("00:15:65", "Yealink"),
    ("00:09:0F", "Fortinet"),
    ("00:1B:17", "Palo Alto Networks"),
    ("00:11:32", "Synology"),
    ("24:5E:BE", "QNAP Systems"),
    ("00:40:8C", "Axis Communications"),
    ("00:0E:8C", "Siemens"),
    ("00:1B:1B", "Siemens"),
    ("00:80:F4", "Schneider Electric (Telemecanique)"),
    ("00:14:22", "Dell"),
    ("00:1B:21", "Intel"),
    ("00:E0:4C", "Realtek"),
];

/// Catégorie d'équipement suggérée par le nom du constructeur.
pub fn vendor_category(vendor: &str) -> Option<&'static str> {
    let v = vendor.to_lowercase();
    let any = |keys: &[&str]| keys.iter().any(|k| v.contains(k));
    if any(&["brother", "canon", "epson", "xerox", "ricoh", "kyocera", "lexmark", "konica", "oki data", "zebra", "sharp corp"]) {
        Some("printer")
    } else if any(&["yealink", "polycom", "snom", "gigaset", "grandstream", "avaya", "mitel", "fanvil", "aastra"]) {
        Some("phone")
    } else if any(&["axis comm", "hikvision", "dahua", "hanwha", "vivotek", "mobotix"]) {
        Some("camera")
    } else if any(&["siemens", "schneider", "telemecanique", "rockwell", "allen-bradley", "wago", "phoenix contact", "beckhoff", "omron", "mitsubishi electric"]) {
        Some("plc")
    } else if any(&["cisco", "juniper", "aruba", "fortinet", "stormshield", "netasq", "ubiquiti", "mikrotik", "routerboard", "tp-link", "netgear", "d-link", "zyxel", "palo alto", "sophos", "extreme networks", "ruckus", "allied telesis", "hewlett packard enterprise"]) {
        Some("network")
    } else if any(&["vmware", "hyper-v", "virtualbox", "qemu", "xensource", "parallels", "proxmox"]) {
        Some("virtual")
    } else if any(&["espressif", "raspberry", "arduino", "tuya", "shelly", "sonos"]) {
        Some("iot")
    } else if any(&["synology", "qnap"]) {
        Some("nas")
    } else {
        None
    }
}

pub struct OuiDb {
    map: HashMap<u32, String>,
    pub source: String,
}

fn prefix_of(hex: &str) -> Option<u32> {
    let h: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).take(6).collect();
    (h.len() == 6).then(|| u32::from_str_radix(&h, 16).ok()).flatten()
}

/// Base IEEE MA-L complète embarquée (`AABBCC<TAB>Organisation`), générée depuis
/// standards-oui.ieee.org/oui/oui.csv.
const EMBEDDED_TSV: &str = include_str!("../../data/oui.tsv");

impl OuiDb {
    pub fn seed() -> Self {
        let mut map: HashMap<u32, String> = SEED.iter().filter_map(|(p, v)| Some((prefix_of(p)?, v.to_string()))).collect();
        for line in EMBEDDED_TSV.lines() {
            if let Some((p, v)) = line.split_once('\t') {
                if let Some(p) = prefix_of(p) {
                    map.insert(p, v.to_string());
                }
            }
        }
        // Libellés plus parlants pour les préfixes de virtualisation courants.
        for (p, v) in SEED.iter().filter(|(_, v)| v.contains("Hyper-V") || v.contains("VirtualBox")) {
            if let Some(p) = prefix_of(p) {
                map.insert(p, v.to_string());
            }
        }
        OuiDb {
            source: format!("base IEEE embarquée ({} préfixes)", map.len()),
            map,
        }
    }

    /// Charge un fichier IEEE `oui.csv` ou Wireshark `manuf` (et conserve la base embarquée en complément).
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        let text = String::from_utf8_lossy(&bytes);
        let mut db = Self::seed();
        let mut n = 0usize;
        if text.starts_with("Registry,") {
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
            for rec in rdr.records().flatten() {
                if let (Some(a), Some(org)) = (rec.get(1), rec.get(2)) {
                    if let Some(p) = prefix_of(a) {
                        db.map.insert(p, org.trim().to_string());
                        n += 1;
                    }
                }
            }
        } else {
            for line in text.lines().filter(|l| !l.starts_with('#')) {
                let mut cols = line.split('\t');
                let (Some(pre), Some(short)) = (cols.next(), cols.next()) else { continue };
                if pre.contains('/') {
                    continue; // sous-blocs MA-M / MA-S non gérés
                }
                if let Some(p) = prefix_of(pre) {
                    db.map.insert(p, cols.next().unwrap_or(short).trim().to_string());
                    n += 1;
                }
            }
        }
        if n == 0 {
            return Err(CoreError::Invalid("aucun préfixe OUI reconnu dans ce fichier".into()));
        }
        db.source = format!("{} ({} préfixes)", path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(), db.map.len());
        Ok(db)
    }

    pub fn lookup(&self, mac: &str) -> Option<&str> {
        let p = prefix_of(mac)?;
        // Bit « administré localement » : adresse aléatoire (Wi-Fi privé, VM…).
        if (p >> 16) & 0x02 != 0 {
            return Some("(adresse administrée localement)");
        }
        self.map.get(&p).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

pub fn oui_prefix(mac: &str) -> Option<String> {
    prefix_of(mac).map(|p| format!("{:02X}:{:02X}:{:02X}", p >> 16, (p >> 8) & 0xFF, p & 0xFF))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_import() {
        let db = OuiDb::seed();
        assert_eq!(db.lookup("00-15-5d-aa-bb-cc"), Some("Microsoft (Hyper-V)"));
        assert_eq!(db.lookup("02:00:00:00:00:01"), Some("(adresse administrée localement)"));
        assert!(db.len() > 30_000, "base IEEE embarquée chargée");
        assert!(db.lookup("00:00:0C:12:34:56").unwrap().to_lowercase().contains("cisco"));
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("oui.csv");
        std::fs::write(&f, "Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,\"Exemple Imprimantes Brother\",Somewhere\n").unwrap();
        let db = OuiDb::load(&f).unwrap();
        assert_eq!(db.lookup("00:11:22:33:44:55"), Some("Exemple Imprimantes Brother"));
        assert_eq!(vendor_category("Brother Industries"), Some("printer"));
        assert_eq!(oui_prefix("001122334455").as_deref(), Some("00:11:22"));
    }
}
