//! Estimation du type d'équipement : TTL + constructeur (OUI) + ports + bannières + NetBIOS,
//! avec priorité absolue aux corrections manuelles de l'utilisateur.
//! Le résultat reste une *suggestion* accompagnée de ses raisons.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::oui::vendor_category;
use super::ports::PortResult;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Estimate {
    /// windows | linux | network | printer | phone | camera | plc | iot | nas | virtual | unknown
    pub kind: String,
    pub label: String,
    pub confidence: u8,
    pub reasons: Vec<String>,
}

pub fn label(kind: &str) -> &'static str {
    match kind {
        "windows" => "Poste/serveur Windows",
        "linux" => "Linux / Unix",
        "network" => "Équipement réseau",
        "printer" => "Imprimante",
        "phone" => "Téléphone IP",
        "camera" => "Caméra IP",
        "plc" => "Automate / industriel",
        "iot" => "Objet connecté / carte",
        "nas" => "NAS",
        "virtual" => "Machine virtuelle",
        _ => "Inconnu",
    }
}

pub struct Inputs<'a> {
    pub ttl: Option<u8>,
    pub vendor: Option<&'a str>,
    pub ports: &'a [PortResult],
    pub netbios: bool,
    pub correction: Option<(&'a str, &'a str)>, // (type, origine)
}

pub fn estimate(i: &Inputs) -> Estimate {
    if let Some((kind, origin)) = i.correction {
        return Estimate {
            kind: kind.into(),
            label: label(kind).into(),
            confidence: 100,
            reasons: vec![format!("correction manuelle ({origin})")],
        };
    }
    let mut score: HashMap<&'static str, (u32, Vec<String>)> = HashMap::new();
    let mut add = |k: &'static str, pts: u32, why: String| {
        let e = score.entry(k).or_default();
        e.0 += pts;
        e.1.push(why);
    };

    if let Some(ttl) = i.ttl {
        match ttl {
            0..=64 => add("linux", 25, format!("TTL {ttl} (≈64 : Linux/Unix)")),
            65..=128 => add("windows", 25, format!("TTL {ttl} (≈128 : Windows)")),
            _ => add("network", 25, format!("TTL {ttl} (≈255 : équipement réseau)")),
        }
    }
    if let Some(v) = i.vendor {
        if let Some(cat) = vendor_category(v) {
            let pts = if cat == "virtual" { 10 } else { 45 };
            add(cat, pts, format!("constructeur {v}"));
        }
    }
    let has = |p: u16| i.ports.iter().any(|x| x.port == p);
    if has(9100) || has(631) || has(515) {
        add("printer", 45, "port d'impression (9100/631/515)".into());
    }
    if has(5060) || has(5061) {
        add("phone", 40, "port SIP (5060/5061)".into());
    }
    if has(554) {
        add("camera", 30, "port RTSP (554)".into());
    }
    if has(502) || has(102) || has(44818) || has(20000) {
        add("plc", 50, "port industriel (Modbus/S7/EtherNet-IP/DNP3)".into());
    }
    if has(3389) {
        add("windows", 35, "Bureau à distance (3389)".into());
    }
    if has(135) || has(445) {
        add("windows", 20, "RPC/SMB (135/445)".into());
    }
    if has(23) && !has(445) {
        add("network", 15, "Telnet ouvert (23)".into());
    }
    for p in i.ports {
        let Some(b) = p.banner.as_deref() else { continue };
        let bl = b.to_lowercase();
        if bl.contains("openssh_for_windows") || bl.contains("microsoft-iis") || bl.contains("microsoft-httpapi") {
            add("windows", 40, format!("bannière « {b} »"));
        } else if bl.contains("ubuntu") || bl.contains("debian") || bl.contains("raspbian") {
            add("linux", 40, format!("bannière « {b} »"));
        } else if bl.contains("cisco") || bl.contains("routeros") || bl.contains("fortinet") || bl.contains("stormshield") {
            add("network", 45, format!("bannière « {b} »"));
        } else if bl.contains("dropbear") {
            add("iot", 20, format!("bannière « {b} »"));
        } else if bl.starts_with("ssh-2.0-openssh") {
            add("linux", 15, format!("bannière « {b} »"));
        }
    }
    if i.netbios {
        add("windows", 15, "répond en NetBIOS".into());
    }

    match score.into_iter().max_by_key(|(_, (s, _))| *s) {
        Some((kind, (s, reasons))) => Estimate {
            kind: kind.into(),
            label: label(kind).into(),
            confidence: s.min(95) as u8,
            reasons,
        },
        None => Estimate {
            kind: "unknown".into(),
            label: label("unknown").into(),
            confidence: 0,
            reasons: vec!["aucun indice".into()],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(p: u16, b: Option<&str>) -> PortResult {
        PortResult { port: p, service: String::new(), banner: b.map(str::to_string) }
    }

    #[test]
    fn printer_beats_ttl() {
        let ports = [port(9100, None), port(80, None)];
        let e = estimate(&Inputs { ttl: Some(64), vendor: Some("Brother Industries"), ports: &ports, netbios: false, correction: None });
        assert_eq!(e.kind, "printer");
    }

    #[test]
    fn windows_from_ttl_rdp_banner() {
        let ports = [port(3389, None), port(22, Some("SSH-2.0-OpenSSH_for_Windows_9.5"))];
        let e = estimate(&Inputs { ttl: Some(128), vendor: None, ports: &ports, netbios: true, correction: None });
        assert_eq!(e.kind, "windows");
        assert!(e.confidence >= 90);
    }

    #[test]
    fn manual_correction_wins() {
        let e = estimate(&Inputs { ttl: Some(128), vendor: None, ports: &[], netbios: true, correction: Some(("phone", "MAC")) });
        assert_eq!((e.kind.as_str(), e.confidence), ("phone", 100));
    }
}
