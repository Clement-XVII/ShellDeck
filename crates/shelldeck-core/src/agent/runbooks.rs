//! Runbooks de l'agent (F11) : modèles de commandes **signés** (format de
//! [`crate::templates`], espace de noms « shelldeck-templates ») par une clé dont l'empreinte est
//! approuvée dans la politique scellée. L'agent appelle un runbook par son nom avec des paramètres
//! typés ; ShellDeck valide chaque valeur (jeu de caractères restreint, type, liste, motif) et
//! l'insère avec un échappement propre à l'interpréteur.
//!
//! Fichier : `<données>/agent-runbooks.json` (fichier signé tel qu'exporté par ShellDeck). Un
//! fichier non signé, altéré ou signé par une clé non approuvée n'expose **aucun** runbook.
//!
//! Format d'un modèle (champs du modèle de l'interface, plus `params` et `description`) :
//! `{ "label": "Statut d'un service", "interp": "raw", "script": "systemctl status {{svc}}",
//!    "timeoutSecs": 30, "params": [{ "name": "svc", "kind": "string", "pattern": "^[a-z0-9@._-]+$" }] }`.
//! Le paramètre `host` est réservé : hôte cible (obligatoire), jamais substitué dans le script.

use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CoreError, Result};
use crate::ssh::exec::Interpreter;

pub const RUNBOOKS_FILE: &str = "agent-runbooks.json";
const MAX_RUNBOOKS: usize = 200;
const MAX_VALUE_LEN: usize = 256;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum ParamKind {
    #[default]
    String,
    Integer,
    Boolean,
    Enum,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ParamSpec {
    pub name: String,
    #[serde(default)]
    pub kind: ParamKind,
    #[serde(default)]
    pub description: String,
    /// Valeurs permises (`enum`).
    #[serde(default)]
    pub values: Vec<String>,
    /// Expression régulière supplémentaire (ancrée automatiquement) pour `string`.
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub max_length: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTemplate {
    #[serde(alias = "label")]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default, alias = "interp")]
    interpreter: String,
    script: String,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    params: Vec<ParamSpec>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Runbook {
    pub name: String,
    pub description: String,
    pub interpreter: Interpreter,
    pub script: String,
    pub timeout_secs: u64,
    pub params: Vec<ParamSpec>,
    /// SHA-256 (hex) de l'interpréteur et du script : épinglé par la politique pour la lecture seule.
    pub sha256: String,
}

/// Runbooks chargés et état du fichier.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RunbookSet {
    pub runbooks: Vec<Runbook>,
    /// Empreinte du signataire (si signé).
    pub signer: Option<String>,
    /// Signataire approuvé par la politique.
    pub trusted: bool,
    /// Motif du rejet du fichier, le cas échéant.
    pub error: Option<String>,
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.chars().next().is_some_and(|c| c.is_ascii_lowercase()) && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Jeu de caractères des valeurs `string` / `enum` : ni espace, ni guillemet, ni métacaractère.
fn value_charset_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= MAX_VALUE_LEN && !v.starts_with('-') && v.chars().all(|c| c.is_ascii_alphanumeric() || "._:/@=+,-".contains(c)) && !v.contains("..")
}

fn interp(s: &str) -> Result<Interpreter> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "raw" | "cmd" | "sh" | "bash" => Ok(Interpreter::Raw),
        "pwsh" => Ok(Interpreter::Pwsh),
        "powershell" => Ok(Interpreter::Powershell),
        other => Err(CoreError::Invalid(format!("interpréteur inconnu : {}", super::short(other, 20)))),
    }
}

fn parse(t: RawTemplate) -> Result<Runbook> {
    let name = t.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(|c| c.is_control()) {
        return Err(CoreError::Invalid("nom de runbook invalide".into()));
    }
    let interpreter = interp(&t.interpreter)?;
    if t.script.trim().is_empty() || t.script.len() > 16 * 1024 {
        return Err(CoreError::Invalid(format!("runbook « {name} » : script vide ou trop long")));
    }
    let mut seen = Vec::new();
    for p in &t.params {
        if !name_ok(&p.name) || p.name == "host" || seen.contains(&p.name) {
            return Err(CoreError::Invalid(format!("runbook « {name} » : paramètre « {} » invalide", super::short(&p.name, 40))));
        }
        seen.push(p.name.clone());
        if p.kind == ParamKind::Enum && (p.values.is_empty() || !p.values.iter().all(|v| value_charset_ok(v))) {
            return Err(CoreError::Invalid(format!("runbook « {name} » : valeurs de « {} » invalides", p.name)));
        }
        if let Some(re) = &p.pattern {
            Regex::new(&format!("^(?:{re})$")).map_err(|_| CoreError::Invalid(format!("runbook « {name} » : motif de « {} » invalide", p.name)))?;
        }
    }
    // Tout espace réservé du script doit correspondre à un paramètre déclaré.
    let placeholder = Regex::new(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}").expect("motif valide");
    for c in placeholder.captures_iter(&t.script) {
        if !seen.iter().any(|n| n == &c[1]) {
            return Err(CoreError::Invalid(format!("runbook « {name} » : paramètre « {} » non déclaré", super::short(&c[1], 40))));
        }
    }
    let sha256 = super::sha256_hex(format!("{interpreter:?}\n{}", t.script).as_bytes());
    Ok(Runbook {
        name,
        description: t.description.chars().filter(|c| !c.is_control() || *c == '\n').take(1000).collect(),
        interpreter,
        script: t.script,
        timeout_secs: t.timeout_secs.unwrap_or(60).clamp(1, 3600),
        params: t.params,
        sha256,
    })
}

/// Charge les runbooks : seulement si le fichier est signé par une empreinte de `trusted_signers`.
pub fn load(dir: &Path, trusted_signers: &[String]) -> RunbookSet {
    let text = match std::fs::read_to_string(dir.join(RUNBOOKS_FILE)) {
        Ok(t) => t,
        Err(_) => return RunbookSet::default(),
    };
    load_text(&text, trusted_signers)
}

/// Comme [`load`], depuis le texte d'un fichier signé.
pub fn load_text(text: &str, trusted_signers: &[String]) -> RunbookSet {
    let v = match crate::templates::verify(text) {
        Ok(v) => v,
        Err(e) => return RunbookSet { error: Some(e.to_string()), ..Default::default() },
    };
    let Some(signer) = v.signer_fingerprint.clone() else {
        return RunbookSet { error: Some("fichier de runbooks non signé : aucun runbook exposé".into()), ..Default::default() };
    };
    let trusted = trusted_signers.iter().any(|s| s == &signer);
    if !trusted {
        return RunbookSet { signer: Some(signer), error: Some("signataire non approuvé par la politique : aucun runbook exposé".into()), ..Default::default() };
    }
    let mut runbooks: Vec<Runbook> = Vec::new();
    let mut error = None;
    for item in v.templates.as_array().into_iter().flatten().take(MAX_RUNBOOKS) {
        match serde_json::from_value::<RawTemplate>(item.clone()).map_err(|_| CoreError::Invalid("modèle illisible".into())).and_then(parse) {
            Ok(rb) if runbooks.iter().any(|r| r.name == rb.name) => error = Some(format!("runbook « {} » en double : ignoré", rb.name)),
            Ok(rb) => runbooks.push(rb),
            Err(e) => error = Some(e.to_string()),
        }
    }
    RunbookSet { runbooks, signer: Some(signer), trusted, error }
}

/// Valide les paramètres et produit (hôte demandé, script final).
pub fn render(rb: &Runbook, params: &Map<String, Value>) -> Result<(String, String)> {
    let host = params
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.len() <= 256)
        .ok_or_else(|| CoreError::Invalid("paramètre « host » obligatoire".into()))?
        .to_string();
    for k in params.keys() {
        if k != "host" && !rb.params.iter().any(|p| &p.name == k) {
            return Err(CoreError::Invalid(format!("paramètre inconnu : {}", super::short(k, 40))));
        }
    }
    let mut script = rb.script.clone();
    for p in &rb.params {
        let v = params.get(&p.name).ok_or_else(|| CoreError::Invalid(format!("paramètre « {} » obligatoire", p.name)))?;
        let bad = || CoreError::Invalid(format!("valeur refusée pour « {} »", p.name));
        let text = match p.kind {
            ParamKind::Integer => {
                let n = match v {
                    Value::Number(n) => n.as_i64().ok_or_else(bad)?,
                    Value::String(s) => s.trim().parse::<i64>().map_err(|_| bad())?,
                    _ => return Err(bad()),
                };
                n.to_string()
            }
            ParamKind::Boolean => {
                let b = match v {
                    Value::Bool(b) => *b,
                    Value::String(s) if s == "true" || s == "false" => s == "true",
                    _ => return Err(bad()),
                };
                match (rb.interpreter, b) {
                    (Interpreter::Raw, b) => b.to_string(),
                    (_, true) => "$true".into(),
                    (_, false) => "$false".into(),
                }
            }
            ParamKind::String | ParamKind::Enum => {
                let s = v.as_str().ok_or_else(bad)?;
                if !value_charset_ok(s) || s.chars().count() > p.max_length.unwrap_or(MAX_VALUE_LEN) {
                    return Err(bad());
                }
                if p.kind == ParamKind::Enum && !p.values.iter().any(|x| x == s) {
                    return Err(bad());
                }
                if let Some(re) = &p.pattern {
                    let re = Regex::new(&format!("^(?:{re})$")).map_err(|_| bad())?;
                    if !re.is_match(s) {
                        return Err(bad());
                    }
                }
                quote(rb.interpreter, s)
            }
        };
        let re = Regex::new(&format!(r"\{{\{{\s*{}\s*\}}\}}", regex::escape(&p.name))).expect("motif valide");
        script = re.replace_all(&script, regex::NoExpand(&text)).into_owned();
    }
    Ok((host, script))
}

/// Échappement d'une valeur déjà restreinte au jeu de caractères sûr : guillemets simples en
/// PowerShell (aucun développement), valeur nue pour le shell brut (sh comme cmd.exe : aucun
/// caractère du jeu n'y est interprété).
fn quote(i: Interpreter, s: &str) -> String {
    match i {
        Interpreter::Raw => s.to_string(),
        _ => format!("'{}'", s.replace('\'', "''")),
    }
}
