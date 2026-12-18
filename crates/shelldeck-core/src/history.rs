//! Journal des actions exécutées (une ligne JSON par hôte et par action).
//!
//! Ce journal est une aide au suivi, **pas un journal d'audit infalsifiable** : il est stocké en
//! clair dans le dossier de données et peut être modifié par quiconque a accès au compte.
//! Les motifs de secrets courants sont masqués au mieux avant écriture (option activée par
//! défaut) et la sortie peut ne pas être journalisée du tout.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Result;
use crate::redact::SecretMasker;

/// Sortie conservée en mémoire pendant l'exécution (affichage).
const MAX_OUTPUT: usize = 32 * 1024;
/// Sortie écrite dans le journal, par hôte.
const HISTORY_OUTPUT: usize = 8 * 1024;
const ROTATE_BYTES: u64 = 20 * 1024 * 1024;
/// Générations conservées : `history.1.jsonl` … `history.5.jsonl`.
const GENERATIONS: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: Uuid,
    pub job_id: Uuid,
    pub time: chrono::DateTime<chrono::Utc>,
    pub host_id: Uuid,
    pub host_name: String,
    /// `command`, `upload` ou `windowsUpdate`.
    pub kind: String,
    pub command: String,
    pub ok: bool,
    pub exit_code: Option<u32>,
    pub duration_ms: u64,
    pub output: String,
    pub error: Option<String>,
}

fn truncate_to(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = s.len() - max;
        while !s.is_char_boundary(cut) {
            cut += 1;
        }
        s.replace_range(..cut, "[… début tronqué …]\n");
    }
}

pub fn truncate_output(s: &mut String) {
    truncate_to(s, MAX_OUTPUT);
}

static REDACTIONS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let r = |p: &str| Regex::new(p).expect("motif de masquage");
    vec![
        // password=…, token: …, secret = "…", api_key=…
        (
            r(r#"(?i)\b(password|passwd|pwd|passphrase|token|secret|api[_-]?key|client[_-]?secret)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s;&,]+)"#),
            "${1}${2}***",
        ),
        // ConvertTo-SecureString "texte" -AsPlainText (avant -Password, qui l'englobe souvent)
        (r(r#"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]*"|'[^']*'|[^\s;()]+)"#), "${1}***"),
        // Paramètres PowerShell : -Password …, -Token …, -Secret … (valeur simple, pas une sous-expression)
        (r(r#"(?i)(-(?:Password|Passphrase|Token|Secret|ApiKey|AccessToken)\b\s*[: ]\s*)("[^"]*"|'[^']*'|[^\s;()]+)"#), "${1}***"),
        // En-têtes HTTP
        (r(r#"(?i)((?:Proxy-)?Authorization\s*:\s*)[^\r\n]+"#), "${1}***"),
        // net user nom motdepasse
        (r(r#"(?i)(\bnet\s+user\s+\S+\s+)(\S+)"#), "${1}***"),
        // Équipements réseau : « password 7 0822455D0A16 », « secret 5 $1$… », « key 7 … »
        (r(r#"(?i)\b((?:password|secret|key)\s+[0-9]{1,2}\s+)(\S+)"#), "${1}***"),
        // enable password / secret sans type (texte clair)
        (r(r#"(?i)\b(enable\s+(?:password|secret)\s+(?:level\s+\d+\s+)?)([^\s\d]\S*|\d\S+)"#), "${1}***"),
        // username x … password|secret valeur (sans type)
        (r(r#"(?i)\b(username\s+\S+[^\r\n]*?\s(?:password|secret)\s+)([^\s\d]\S*|\d\S+)"#), "${1}***"),
        // Communauté SNMP, clés TACACS+ / RADIUS / IKE, clés pré-partagées, key-string
        (r(r#"(?i)\b(snmp-server\s+community\s+)(\S+)"#), "${1}***"),
        (r(r#"(?i)\b((?:tacacs|radius)-server\b[^\r\n]*?\bkey\s+(?:\d{1,2}\s+)?)(\S+)"#), "${1}***"),
        (r(r#"(?i)\b(isakmp\s+key\s+(?:\d{1,2}\s+)?)(\S+)"#), "${1}***"),
        (r(r#"(?i)\b(pre-shared-key\s+(?:(?:ascii-text|hex|local|remote|address\s+\S+\s+key)\s+)?(?:\d{1,2}\s+)?)(\S+)"#), "${1}***"),
        (r(r#"(?i)\b(key-string\s+(?:\d{1,2}\s+)?)(\S+)"#), "${1}***"),
    ]
});

/// Masquage « au mieux » des secrets courants. Ne remplace pas une vraie hygiène : un secret
/// au format inattendu peut passer.
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    for (re, rep) in REDACTIONS.iter() {
        out = re.replace_all(&out, *rep).into_owned();
    }
    out
}

pub struct History {
    path: PathBuf,
    lock: Mutex<()>,
    log_output: AtomicBool,
    redact: AtomicBool,
    /// Masquage par valeur exacte des secrets du coffre (C4), appliqué même si `redact` est désactivé.
    masker: OnceLock<Arc<RwLock<SecretMasker>>>,
}

impl History {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
            log_output: AtomicBool::new(true),
            redact: AtomicBool::new(true),
            masker: OnceLock::new(),
        }
    }

    /// Branche le dictionnaire des secrets du coffre (partagé, reconstruit par l'application).
    pub fn set_masker(&self, masker: Arc<RwLock<SecretMasker>>) {
        let _ = self.masker.set(masker);
    }

    /// Réglages : journaliser la sortie (tronquée à 8 Ko) et masquer les secrets.
    pub fn set_options(&self, log_output: bool, redact: bool) {
        self.log_output.store(log_output, Ordering::SeqCst);
        self.redact.store(redact, Ordering::SeqCst);
    }

    fn generation(&self, n: usize) -> PathBuf {
        self.path.with_extension(format!("{n}.jsonl"))
    }

    fn rotate(&self) {
        let _ = std::fs::remove_file(self.generation(GENERATIONS));
        for n in (1..GENERATIONS).rev() {
            let _ = std::fs::rename(self.generation(n), self.generation(n + 1));
        }
        let _ = std::fs::rename(&self.path, self.generation(1));
    }

    pub fn append(&self, mut e: HistoryEntry) -> Result<()> {
        if self.log_output.load(Ordering::SeqCst) {
            truncate_to(&mut e.output, HISTORY_OUTPUT);
        } else {
            e.output = String::new();
        }
        if let Some(m) = self.masker.get() {
            let m = m.read().unwrap_or_else(|p| p.into_inner());
            e.command = m.mask_exact(&e.command);
            e.output = m.mask_exact(&e.output);
            e.error = e.error.as_deref().map(|x| m.mask_exact(x));
        }
        if self.redact.load(Ordering::SeqCst) {
            e.command = redact(&e.command);
            e.output = redact(&e.output);
            e.error = e.error.as_deref().map(redact);
        }
        let _g = self.lock.lock().unwrap();
        if std::fs::metadata(&self.path).map(|m| m.len() > ROTATE_BYTES).unwrap_or(false) {
            self.rotate();
        }
        let new = !self.path.exists();
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        if new {
            crate::fsutil::restrict_to_owner(&self.path);
        }
        let mut line = serde_json::to_vec(&e)?;
        line.push(b'\n');
        f.write_all(&line)?;
        Ok(())
    }

    /// Entrées les plus récentes d'abord, filtrées par hôte si demandé.
    pub fn list(&self, host: Option<Uuid>, limit: usize) -> Result<Vec<HistoryEntry>> {
        let _g = self.lock.lock().unwrap();
        let Ok(f) = std::fs::File::open(&self.path) else {
            return Ok(vec![]);
        };
        let mut all: Vec<HistoryEntry> = std::io::BufReader::new(f)
            .lines()
            .map_while(|l| l.ok())
            .filter_map(|l| serde_json::from_str::<HistoryEntry>(&l).ok())
            .filter(|e| host.is_none_or(|h| e.host_id == h))
            .collect();
        all.reverse();
        all.truncate(limit);
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_patterns() {
        let cases = [
            ("curl -H 'Authorization: Bearer abc.def' http://x", "abc.def"),
            ("New-LocalUser -Name a -Password (ConvertTo-SecureString \"P@ss1\" -AsPlainText -Force)", "P@ss1"),
            ("Set-Thing -Password 'Sup3r'", "Sup3r"),
            ("mysql --user=root password=Hunter2 db", "Hunter2"),
            ("export API_KEY=sk-123456", "sk-123456"),
            ("{\"token\": \"tok-999\"}", "tok-999"),
            ("net user admin Azerty123 /add", "Azerty123"),
        ];
        for (input, secret) in cases {
            let r = redact(input);
            assert!(!r.contains(secret), "« {secret} » non masqué dans : {r}");
            assert!(r.contains("***"));
        }
        assert_eq!(redact("Get-Service sshd"), "Get-Service sshd");
    }

    fn entry(output: &str) -> HistoryEntry {
        HistoryEntry {
            id: Uuid::new_v4(),
            job_id: Uuid::new_v4(),
            time: chrono::Utc::now(),
            host_id: Uuid::new_v4(),
            host_name: "h".into(),
            kind: "command".into(),
            command: "Set-X -Password 'secret1'".into(),
            ok: true,
            exit_code: Some(0),
            duration_ms: 1,
            output: output.into(),
            error: None,
        }
    }

    #[test]
    fn options_truncation_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::new(dir.path().join("history.jsonl"));
        h.append(entry(&"x".repeat(20_000))).unwrap();
        let e = &h.list(None, 10).unwrap()[0];
        assert!(e.output.len() < 9 * 1024, "sortie tronquée à 8 Ko");
        assert!(!e.command.contains("secret1"));
        h.set_options(false, false);
        h.append(entry("sortie")).unwrap();
        let e = &h.list(None, 10).unwrap()[0];
        assert!(e.output.is_empty(), "sortie non journalisée");
        assert!(e.command.contains("secret1"), "masquage désactivé");
        // Rotation sur 5 générations.
        for _ in 0..7 {
            h.rotate();
            std::fs::write(&h.path, b"{}\n").unwrap();
        }
        assert!(h.generation(5).exists() && !h.generation(6).exists());
    }

    #[test]
    fn vault_values_masked_even_without_regex_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::new(dir.path().join("history.jsonl"));
        let m = Arc::new(RwLock::new(SecretMasker::from_values(vec![zeroize::Zeroizing::new("Pl41n-V4lue".into())])));
        h.set_masker(m.clone());
        h.set_options(true, false);
        let mut e = entry("sortie : Pl41n-V4lue");
        e.command = "echo Pl41n-V4lue".into();
        e.error = Some("échec Pl41n-V4lue".into());
        h.append(e).unwrap();
        let got = &h.list(None, 1).unwrap()[0];
        for f in [&got.command, &got.output, got.error.as_ref().unwrap()] {
            assert!(!f.contains("Pl41n-V4lue") && f.contains("***"), "{f}");
        }
        // Coffre verrouillé : dictionnaire vidé.
        *m.write().unwrap() = SecretMasker::empty();
        h.append(entry("Pl41n-V4lue")).unwrap();
        assert!(h.list(None, 1).unwrap()[0].output.contains("Pl41n-V4lue"));
    }
}
