//! Sauvegarde et comparaison des configurations d'équipements (F5) : une version horodatée et
//! hachée par sauvegarde (les doublons ne sont pas réécrits), comparaison ligne à ligne et
//! masquage des secrets à l'affichage et à l'export.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigVersion {
    /// Identifiant = horodatage UTC (AAAAMMJJTHHMMSSZ).
    pub id: String,
    pub time: chrono::DateTime<chrono::Utc>,
    pub sha256: String,
    pub lines: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveResult {
    pub version: ConfigVersion,
    /// Faux si la configuration est identique à la dernière sauvegarde.
    pub changed: bool,
    pub added: usize,
    pub removed: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "op", content = "text", rename_all = "lowercase")]
pub enum DiffLine {
    Same(String),
    Add(String),
    Del(String),
}

fn host_dir(root: &Path, host: Uuid) -> PathBuf {
    root.join(host.to_string())
}

fn sha(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Lignes volatiles retirées avant comparaison (horodatages de génération).
fn normalize(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("! Last configuration change") || t.starts_with("! NVRAM config last updated") || t.starts_with("ntp clock-period") || t.starts_with("Building configuration") || t.starts_with("Current configuration :"))
        })
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn list(root: &Path, host: Uuid) -> Vec<ConfigVersion> {
    let mut v: Vec<ConfigVersion> = std::fs::read_dir(host_dir(root, host))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".txt")?.to_string();
            let text = std::fs::read_to_string(e.path()).ok()?;
            let time = chrono::NaiveDateTime::parse_from_str(&id, "%Y%m%dT%H%M%SZ").ok()?.and_utc();
            Some(ConfigVersion { id, time, sha256: sha(&text), lines: text.lines().count() })
        })
        .collect();
    v.sort_by_key(|x| x.time);
    v
}

pub fn read(root: &Path, host: Uuid, id: &str) -> Result<String> {
    if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(CoreError::Invalid("identifiant de version invalide".into()));
    }
    Ok(std::fs::read_to_string(host_dir(root, host).join(format!("{id}.txt")))?)
}

/// Enregistre une configuration ; ne crée pas de nouvelle version si rien n'a changé.
pub fn save(root: &Path, host: Uuid, raw: &str) -> Result<SaveResult> {
    let text = normalize(raw);
    if text.trim().is_empty() {
        return Err(CoreError::Invalid("configuration vide".into()));
    }
    let versions = list(root, host);
    if let Some(last) = versions.last() {
        let prev = read(root, host, &last.id)?;
        if prev == text {
            return Ok(SaveResult { version: last.clone(), changed: false, added: 0, removed: 0 });
        }
        let d = diff(&prev, &text);
        let added = d.iter().filter(|l| matches!(l, DiffLine::Add(_))).count();
        let removed = d.iter().filter(|l| matches!(l, DiffLine::Del(_))).count();
        let v = write_version(root, host, &text)?;
        return Ok(SaveResult { version: v, changed: true, added, removed });
    }
    let v = write_version(root, host, &text)?;
    let lines = v.lines;
    Ok(SaveResult { version: v, changed: true, added: lines, removed: 0 })
}

fn write_version(root: &Path, host: Uuid, text: &str) -> Result<ConfigVersion> {
    let mut time = chrono::Utc::now();
    let dir = host_dir(root, host);
    std::fs::create_dir_all(&dir)?;
    let mut id = time.format("%Y%m%dT%H%M%SZ").to_string();
    while dir.join(format!("{id}.txt")).exists() {
        time += chrono::Duration::seconds(1);
        id = time.format("%Y%m%dT%H%M%SZ").to_string();
    }
    atomic_write(&dir.join(format!("{id}.txt")), text.as_bytes())?;
    Ok(ConfigVersion { id, time, sha256: sha(text), lines: text.lines().count() })
}

/// Comparaison ligne à ligne (plus longue sous-séquence commune ; fichiers de config < 20 000 lignes).
pub fn diff(a: &str, b: &str) -> Vec<DiffLine> {
    let (x, y): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let (n, m) = (x.len(), y.len());
    if n * m > 40_000_000 {
        // Trop gros pour la table complète : différence grossière.
        return x.iter().map(|l| DiffLine::Del(l.to_string())).chain(y.iter().map(|l| DiffLine::Add(l.to_string()))).collect();
    }
    let mut t = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i][j] = if x[i] == y[j] { t[i + 1][j + 1] + 1 } else { t[i + 1][j].max(t[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < n && j < m {
        if x[i] == y[j] {
            out.push(DiffLine::Same(x[i].to_string()));
            i += 1;
            j += 1;
        } else if t[i + 1][j] >= t[i][j + 1] {
            out.push(DiffLine::Del(x[i].to_string()));
            i += 1;
        } else {
            out.push(DiffLine::Add(y[j].to_string()));
            j += 1;
        }
    }
    out.extend(x[i..].iter().map(|l| DiffLine::Del(l.to_string())));
    out.extend(y[j..].iter().map(|l| DiffLine::Add(l.to_string())));
    out
}

static SECRETS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?im)^(\s*(?:enable\s+)?(?:secret|password)\s+(?:\d+\s+)?)\S+",
        r"(?im)^(\s*username\s+\S+.*?\s(?:secret|password)\s+(?:\d+\s+)?)\S+",
        r"(?im)^(\s*snmp-server\s+community\s+)\S+",
        r"(?im)^(\s*(?:tacacs|radius)-server\s+.*?key\s+(?:\d+\s+)?)\S+",
        r"(?im)^(\s*key(?:-string)?\s+(?:\d+\s+)?)\S+",
        r"(?im)(\bpre-shared-key\s+(?:\d+\s+)?)\S+",
        r"(?im)(\bpsk\s*[=:]\s*)\S+",
        r"(?im)(\bisakmp\s+key\s+(?:\d+\s+)?)\S+",
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

/// Masque les secrets courants (mots de passe, communautés SNMP, clés) d'une configuration.
pub fn mask_secrets(text: &str) -> String {
    let mut out = text.to_string();
    for re in SECRETS.iter() {
        out = re.replace_all(&out, "${1}<masqué>").into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &str = "Building configuration...\nhostname sw-01\nenable secret 5 $1$abc$xyz\nusername admin privilege 15 secret 5 $1$def\nsnmp-server community PUBLIC123 RO\ninterface Gi1\n description uplink\n";
    const V2: &str = "hostname sw-01\nenable secret 5 $1$abc$xyz\nusername admin privilege 15 secret 5 $1$def\nsnmp-server community PUBLIC123 RO\ninterface Gi1\n description uplink cœur\n shutdown\n";

    #[test]
    fn versions_dedup_and_diff() {
        let dir = tempfile::tempdir().unwrap();
        let h = Uuid::new_v4();
        let r1 = save(dir.path(), h, V1).unwrap();
        assert!(r1.changed);
        let r1b = save(dir.path(), h, V1).unwrap();
        assert!(!r1b.changed, "configuration identique : pas de nouvelle version");
        let r2 = save(dir.path(), h, V2).unwrap();
        assert!(r2.changed);
        assert_eq!((r2.added, r2.removed), (2, 1));
        let vs = list(dir.path(), h);
        assert_eq!(vs.len(), 2);
        let d = diff(&read(dir.path(), h, &vs[0].id).unwrap(), &read(dir.path(), h, &vs[1].id).unwrap());
        assert!(d.contains(&DiffLine::Add(" shutdown".into())));
        assert!(d.contains(&DiffLine::Del(" description uplink".into())));
        assert!(read(dir.path(), h, "../../x").is_err());
    }

    #[test]
    fn secrets_are_masked() {
        let m = mask_secrets(V1);
        for s in ["$1$abc$xyz", "$1$def", "PUBLIC123"] {
            assert!(!m.contains(s), "« {s} » visible : {m}");
        }
        assert!(m.contains("hostname sw-01"));
        assert!(!mask_secrets("crypto isakmp key 0 MySecretKey address 1.2.3.4").contains("MySecretKey"));
    }
}
