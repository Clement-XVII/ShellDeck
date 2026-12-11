//! Import CSV d'hôtes (compatible avec les listes `Machines;Noms` existantes).
//!
//! Le fichier est décodé en UTF-8 si possible, sinon en Windows-1252 (exports Excel FR).
//! Les valeurs par défaut sont *copiées* dans chaque hôte : modifier un hôte importé
//! n'a donc aucun effet sur les autres hôtes du même import.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::inventory::{normalize_tags, Inventory};
use crate::model::{Host, MachineType, Protocol, SshOptions};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvPreview {
    pub delimiter: String,
    pub encoding: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub total_rows: usize,
    /// Proposition de mapping déduite des en-têtes.
    pub suggested: CsvMapping,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CsvMapping {
    pub has_header: bool,
    pub delimiter: Option<String>,
    pub address: usize,
    pub name: Option<usize>,
    pub folder: Option<usize>,
    pub tags: Option<usize>,
    pub port: Option<usize>,
    pub username: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ImportDefaults {
    pub folder_id: Option<Uuid>,
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub key_id: Option<Uuid>,
    pub password_id: Option<Uuid>,
    pub machine_type: MachineType,
    pub tags: Vec<String>,
    pub ssh: SshOptions,
    /// Ignore les lignes dont (adresse, port) existe déjà dans l'inventaire.
    pub skip_duplicates: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub added: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

pub fn read_text(path: &Path) -> Result<(String, &'static str)> {
    let bytes = std::fs::read(path)?;
    Ok(decode(&bytes))
}

fn decode(bytes: &[u8]) -> (String, &'static str) {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), "UTF-8"),
        Err(_) => {
            let (s, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            (s.into_owned(), "Windows-1252")
        }
    }
}

fn detect_delimiter(text: &str) -> u8 {
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    b";,\t|"
        .iter()
        .copied()
        .max_by_key(|d| first.bytes().filter(|b| b == d).count())
        .filter(|d| first.as_bytes().contains(d))
        .unwrap_or(b';')
}

fn delimiter_byte(m: &CsvMapping, text: &str) -> u8 {
    match m.delimiter.as_deref() {
        Some("\\t") | Some("\t") => b'\t',
        Some(s) if s.len() == 1 => s.as_bytes()[0],
        _ => detect_delimiter(text),
    }
}

fn parse(text: &str, delimiter: u8) -> Result<Vec<Vec<String>>> {
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|e| CoreError::Invalid(format!("CSV : {e}")))?;
        let row: Vec<String> = rec.iter().map(str::to_string).collect();
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }
    Ok(rows)
}

fn suggest(headers: &[String]) -> CsvMapping {
    let find = |keys: &[&str]| {
        headers.iter().position(|h| {
            let h = h.to_lowercase();
            keys.iter().any(|k| h.contains(k))
        })
    };
    let address = find(&["ip", "adresse", "address", "host", "machine", "fqdn"]).unwrap_or(0);
    let name = find(&["nom", "name", "libell", "display"]).filter(|&i| i != address);
    CsvMapping {
        has_header: true,
        delimiter: None,
        address,
        name,
        folder: find(&["dossier", "folder", "site", "group"]),
        tags: find(&["tag", "étiquette", "etiquette"]),
        port: find(&["port"]),
        username: find(&["user", "utilisateur", "login", "compte"]),
    }
}

pub fn preview(path: &Path) -> Result<CsvPreview> {
    let (text, encoding) = read_text(path)?;
    let d = detect_delimiter(&text);
    let rows = parse(&text, d)?;
    let headers = rows.first().cloned().unwrap_or_default();
    let mut suggested = suggest(&headers);
    // Sans en-tête reconnaissable, on considère que la 1re ligne est une donnée.
    let looks_like_header = headers
        .iter()
        .any(|h| h.parse::<std::net::IpAddr>().is_err() && h.chars().any(char::is_alphabetic));
    suggested.has_header = looks_like_header;
    suggested.delimiter = Some(if d == b'\t' { "\\t".into() } else { (d as char).to_string() });
    Ok(CsvPreview {
        delimiter: suggested.delimiter.clone().unwrap(),
        encoding: encoding.into(),
        total_rows: rows.len().saturating_sub(usize::from(looks_like_header)),
        rows: rows.iter().take(12).cloned().collect(),
        headers,
        suggested,
    })
}

pub fn import(
    path: &Path,
    mapping: &CsvMapping,
    defaults: &ImportDefaults,
    inv: &mut Inventory,
) -> Result<ImportReport> {
    let (text, _) = read_text(path)?;
    let rows = parse(&text, delimiter_byte(mapping, &text))?;
    let mut report = ImportReport::default();
    if let Some(f) = defaults.folder_id {
        if !inv.folder_exists(f) {
            return Err(CoreError::NotFound(format!("dossier {f}")));
        }
    }

    let mut existing: HashSet<String> = inv.data.hosts.iter().map(Host::known_hosts_key).collect();
    let cell = |row: &Vec<String>, idx: Option<usize>| -> Option<String> {
        idx.and_then(|i| row.get(i)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    for (n, row) in rows.iter().enumerate().skip(usize::from(mapping.has_header)) {
        let line = n + 1;
        let Some(address) = cell(row, Some(mapping.address)) else {
            report.errors.push(format!("ligne {line} : adresse vide"));
            continue;
        };
        let port = match cell(row, mapping.port) {
            Some(p) => match p.parse::<u16>() {
                Ok(p) => Some(p),
                Err(_) => {
                    report.errors.push(format!("ligne {line} : port invalide « {p} »"));
                    continue;
                }
            },
            None => defaults.port,
        };
        let folder_id = match cell(row, mapping.folder) {
            Some(p) => inv.ensure_folder_path(&p, defaults.folder_id),
            None => defaults.folder_id,
        };
        let mut tags = defaults.tags.clone();
        if let Some(t) = cell(row, mapping.tags) {
            tags.extend(t.split([',', '|', ' ']).map(str::to_string));
        }
        let host = Host {
            id: Uuid::new_v4(),
            folder_id,
            name: cell(row, mapping.name).unwrap_or_else(|| address.clone()),
            address,
            protocol: defaults.protocol,
            port,
            username: cell(row, mapping.username).or_else(|| defaults.username.clone()),
            key_id: defaults.key_id,
            password_id: defaults.password_id,
            paste_secret_ids: vec![],
            paste_folder_ids: vec![],
            mac: None,
            production: false,
            expected_ports: vec![],
            custom: Default::default(),
            doc_url: String::new(),
            web_url: String::new(),
            rdp_target: String::new(),
            icon: String::new(),
            order: None,
            machine_type: defaults.machine_type,
            tags: normalize_tags(&tags),
            favorite: false,
            notes: String::new(),
            winrm: Default::default(),
            ssh: defaults.ssh.clone(),
            serial: Default::default(),
            term: Default::default(),
            files: Default::default(),
        };
        let key = host.known_hosts_key();
        if defaults.skip_duplicates && existing.contains(&key) {
            report.skipped += 1;
            continue;
        }
        existing.insert(key);
        inv.data.hosts.push(host);
        report.added += 1;
    }
    inv.save()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_machines_noms_cp1252() {
        let dir = tempfile::tempdir().unwrap();
        let csv = dir.path().join("l.csv");
        // "Noms" contient un é encodé en Windows-1252 (0xE9).
        let mut bytes = b"Machines;Noms\r\nPC-01;Accueil\r\n10.0.0.2;R".to_vec();
        bytes.push(0xE9);
        bytes.extend_from_slice(b"union\r\n;vide\r\n");
        std::fs::write(&csv, bytes).unwrap();

        let p = preview(&csv).unwrap();
        assert_eq!(p.encoding, "Windows-1252");
        assert_eq!(p.headers, vec!["Machines", "Noms"]);
        assert_eq!(p.suggested.address, 0);
        assert_eq!(p.suggested.name, Some(1));
        assert!(p.suggested.has_header);

        let mut inv = Inventory::load(dir.path().join("inv.json")).unwrap();
        let folder = inv.ensure_folder_path("Site A", None);
        let defaults = ImportDefaults {
            folder_id: folder,
            username: Some("admin".into()),
            tags: vec!["Prod".into()],
            skip_duplicates: true,
            ..Default::default()
        };
        let r = import(&csv, &p.suggested, &defaults, &mut inv).unwrap();
        assert_eq!(r.added, 2);
        assert_eq!(r.errors.len(), 1);
        let h = &inv.data.hosts[1];
        assert_eq!(h.name, "Réunion");
        assert_eq!(h.folder_id, folder);
        assert_eq!(h.username.as_deref(), Some("admin"));
        assert_eq!(h.tags, vec!["prod"]);

        // Ré-import : doublons ignorés.
        let r = import(&csv, &p.suggested, &defaults, &mut inv).unwrap();
        assert_eq!((r.added, r.skipped), (0, 2));

        // Modifier un hôte importé n'affecte pas l'autre.
        let mut h0 = inv.data.hosts[0].clone();
        h0.username = Some("autre".into());
        inv.upsert_host(h0).unwrap();
        assert_eq!(inv.data.hosts[1].username.as_deref(), Some("admin"));
    }
}
