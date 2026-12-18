//! `shelldeck-mcp` : serveur MCP (stdio, JSON-RPC 2.0) entre un agent IA et ShellDeck.
//!
//! Ce processus ne lit **ni** le coffre **ni** les fichiers de données de ShellDeck : il relaie
//! chaque `tools/call` vers le processus ShellDeck par le canal local (`agentlink`), avec le
//! jeton de l'agent. Toute décision (jeton, politique, production, approbation, masquage, audit)
//! est prise par ShellDeck.
//!
//! Versions MCP : révision moderne `2026-07-28` (version dans `_meta` à chaque requête,
//! `server/discover`) et révisions à poignée de main `initialize` (`2025-11-25` et antérieures),
//! pour rester compatible avec les clients actuels (Hermes, Claude Code, Codex).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};
use shelldeck_core::agentlink;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use zeroize::Zeroizing;

pub mod tools;

/// Révision moderne (sans poignée de main) prise en charge.
pub const MODERN_VERSION: &str = "2026-07-28";
/// Révisions à poignée de main `initialize`, de la plus récente à la plus ancienne.
pub const LEGACY_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// Variable d'environnement contenant le jeton de l'agent.
pub const TOKEN_ENV: &str = "SHELLDECK_AGENT_TOKEN";
/// Taille maximale d'un message reçu sur l'entrée standard.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

const PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

// Codes d'erreur JSON-RPC / MCP.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
}

fn error_response(id: Value, e: RpcError) -> Value {
    let mut err = json!({ "code": e.code, "message": e.message });
    if let Some(d) = e.data {
        err["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err })
}

/// Serveur MCP : point d'écoute de ShellDeck et jeton de l'agent.
pub struct McpServer {
    endpoint: String,
    token: Option<Zeroizing<String>>,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "***"))
            .finish()
    }
}

fn server_info() -> Value {
    json!({ "name": "shelldeck-mcp", "title": "ShellDeck", "version": env!("CARGO_PKG_VERSION") })
}

fn all_versions() -> Vec<&'static str> {
    std::iter::once(MODERN_VERSION).chain(LEGACY_VERSIONS).collect()
}

/// Résultat d'outil MCP (texte), `isError` en cas d'échec.
fn tool_result(text: impl Into<String>, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": is_error })
}

impl McpServer {
    pub fn new(endpoint: impl Into<String>, token: Option<Zeroizing<String>>) -> Self {
        Self { endpoint: endpoint.into(), token: token.filter(|t| !t.trim().is_empty()) }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Traite un message JSON-RPC ; `None` pour une notification ou une réponse du client.
    pub async fn handle(&self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(error_response(Value::Null, RpcError::new(INVALID_REQUEST, "Invalid Request")));
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // Réponse du client (nous n'envoyons jamais de requête) ou message sans méthode : ignoré.
            return None;
        };
        let id = id?; // notification (`notifications/initialized`, etc.) : pas de réponse
        if !(id.is_string() || id.is_i64() || id.is_u64()) || obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(error_response(Value::Null, RpcError::new(INVALID_REQUEST, "Invalid Request")));
        }
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        Some(match self.dispatch(method, &params).await {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(e) => error_response(id, e),
        })
    }

    async fn dispatch(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        let requested = params.get("_meta").and_then(|m| m.get(PROTOCOL_VERSION_KEY)).and_then(Value::as_str);
        let modern = method != "initialize" && requested.is_some();
        if modern && requested != Some(MODERN_VERSION) {
            return Err(RpcError {
                code: UNSUPPORTED_VERSION,
                message: "Unsupported protocol version".into(),
                data: Some(json!({ "supported": all_versions(), "requested": requested })),
            });
        }
        let mut result = match method {
            "initialize" => self.initialize(params),
            "server/discover" => json!({
                "supportedVersions": all_versions(),
                "capabilities": { "tools": {} },
                "_meta": { SERVER_INFO_KEY: server_info() },
                "instructions": tools::INSTRUCTIONS,
            }),
            "ping" => json!({}),
            "tools/list" => json!({ "tools": tools::definitions() }),
            "tools/call" => self.tools_call(params).await?,
            _ => return Err(RpcError::new(METHOD_NOT_FOUND, format!("Method not found: {method}"))),
        };
        if modern {
            result["resultType"] = json!("complete");
        }
        Ok(result)
    }

    /// Poignée de main des révisions antérieures à 2026-07-28 : on reprend la version du client
    /// si on la connaît, sinon on propose la plus récente.
    fn initialize(&self, params: &Value) -> Value {
        let asked = params.get("protocolVersion").and_then(Value::as_str);
        let version = asked.filter(|v| LEGACY_VERSIONS.contains(v)).unwrap_or(LEGACY_VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": server_info(),
            "instructions": tools::INSTRUCTIONS,
        })
    }

    async fn tools_call(&self, params: &Value) -> Result<Value, RpcError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::new(INVALID_PARAMS, "tools/call : champ « name » manquant"))?;
        if !tools::TOOL_NAMES.contains(&name) {
            return Err(RpcError::new(INVALID_PARAMS, format!("Unknown tool: {name}")));
        }
        let args = match params.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => return Ok(tool_result("arguments invalides : objet JSON attendu", true)),
        };
        if let Err(msg) = tools::validate(name, &args) {
            return Ok(tool_result(msg, true));
        }
        Ok(self.relay(name, Value::Object(args)).await)
    }

    /// Relaie l'appel vers ShellDeck (une connexion par appel : plusieurs appels peuvent attendre
    /// une approbation en même temps).
    async fn relay(&self, name: &str, args: Value) -> Value {
        let Some(token) = &self.token else {
            return tool_result(
                format!("jeton de l'agent absent : définissez {TOKEN_ENV} ou --token-file (jeton créé dans l'onglet Agent de ShellDeck)"),
                true,
            );
        };
        let mut client = match agentlink::connect(&self.endpoint).await {
            Ok(c) => c,
            Err(e) => return tool_result(format!("ShellDeck injoignable : {e}"), true),
        };
        match client.call(name, args, token).await {
            Ok(r) if r.ok => tool_result(
                match r.result {
                    Value::String(s) => s,
                    Value::Null => String::new(),
                    other => serde_json::to_string_pretty(&other).unwrap_or_default(),
                },
                false,
            ),
            Ok(r) => tool_result(r.error.unwrap_or_else(|| "refusé par ShellDeck".into()), true),
            Err(e) => tool_result(format!("échec de l'appel : {e}"), true),
        }
    }

    /// Boucle stdio : un message par ligne en entrée, un message par ligne en sortie. Les
    /// requêtes sont traitées en parallèle (un appel en attente d'approbation ne bloque pas
    /// `ping`) ; `notifications/cancelled` interrompt la requête visée.
    pub async fn run<R, W>(self: Arc<Self>, input: R, output: W) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
        let writer = tokio::spawn(async move {
            let mut out = output;
            while let Some(msg) = rx.recv().await {
                // serde_json échappe les sauts de ligne : un message = une ligne.
                let mut bytes = serde_json::to_vec(&msg).unwrap_or_default();
                bytes.push(b'\n');
                out.write_all(&bytes).await?;
                out.flush().await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let mut reader = BufReader::new(input);
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut pending: HashMap<String, AbortHandle> = HashMap::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            match read_line_limited(&mut reader, MAX_MESSAGE_BYTES, &mut line).await? {
                Line::Eof => break,
                Line::TooLong => {
                    let _ = tx.send(error_response(Value::Null, RpcError::new(INVALID_REQUEST, "message trop volumineux")));
                    continue;
                }
                Line::Ok => {}
            }
            while tasks.try_join_next().is_some() {}
            pending.retain(|_, h| !h.is_finished());
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let msg: Value = match serde_json::from_slice(&line) {
                Ok(v) => v,
                Err(_) => {
                    let _ = tx.send(error_response(Value::Null, RpcError::new(PARSE_ERROR, "Parse error")));
                    continue;
                }
            };
            if msg.is_array() {
                let _ = tx.send(error_response(Value::Null, RpcError::new(INVALID_REQUEST, "lots JSON-RPC non pris en charge")));
                continue;
            }
            if msg.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
                if let Some(rid) = msg.pointer("/params/requestId") {
                    if let Some(h) = pending.remove(&rid.to_string()) {
                        h.abort();
                    }
                }
                continue;
            }
            let key = msg.get("id").map(Value::to_string);
            let srv = self.clone();
            let tx = tx.clone();
            let handle = tasks.spawn(async move {
                if let Some(resp) = srv.handle(msg).await {
                    let _ = tx.send(resp);
                }
            });
            if let Some(k) = key {
                pending.insert(k, handle);
            }
        }
        // Entrée fermée : on laisse quelques secondes aux réponses en cours, puis on s'arrête.
        let _ = tokio::time::timeout(Duration::from_secs(5), async { while tasks.join_next().await.is_some() {} }).await;
        tasks.shutdown().await;
        drop(tx);
        writer.await.map_err(std::io::Error::other)?
    }
}

enum Line {
    Ok,
    Eof,
    TooLong,
}

/// Lit une ligne d'au plus `max` octets ; au-delà, le reste de la ligne est ignoré.
async fn read_line_limited<R: AsyncBufRead + Unpin>(r: &mut R, max: usize, buf: &mut Vec<u8>) -> std::io::Result<Line> {
    let mut too_long = false;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(if buf.is_empty() && !too_long { Line::Eof } else if too_long { Line::TooLong } else { Line::Ok });
        }
        let (chunk, end) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (&avail[..i], Some(i + 1)),
            None => (avail, None),
        };
        if !too_long && buf.len() + chunk.len() <= max {
            buf.extend_from_slice(chunk);
        } else {
            too_long = true;
            buf.clear();
        }
        let n = end.unwrap_or(avail.len());
        r.consume(n);
        if end.is_some() {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(if too_long { Line::TooLong } else { Line::Ok });
        }
    }
}

/// Dossier de données par défaut, même logique que l'application et `shelldeck-cli` :
/// marqueur `shelldeck.portable` à côté de l'exécutable → `data/`, sinon le dossier de
/// l'application (`%APPDATA%\local.shelldeck.app`, `$XDG_DATA_HOME/local.shelldeck.app` ou
/// `~/.local/share/local.shelldeck.app`). Seul l'emplacement est calculé : rien n'y est lu.
pub fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from)) {
        if dir.join("shelldeck.portable").exists() {
            return dir.join("data");
        }
    }
    const ID: &str = "local.shelldeck.app";
    if cfg!(windows) {
        if let Ok(a) = std::env::var("APPDATA") {
            return PathBuf::from(a).join(ID);
        }
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(x).join(ID);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share").join(ID)
}

/// Point d'écoute : `--endpoint` explicite, sinon celui du dossier de données (`--data-dir` ou
/// dossier par défaut).
pub fn resolve_endpoint(endpoint: Option<String>, data_dir: Option<PathBuf>) -> String {
    endpoint.unwrap_or_else(|| agentlink::default_endpoint(&data_dir.unwrap_or_else(default_data_dir)))
}

/// Lit le jeton dans un fichier (première ligne, espaces retirés). Sous Unix, avertit sur la
/// sortie d'erreur si le fichier est lisible par d'autres comptes.
pub fn read_token_file(path: &Path) -> std::io::Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            eprintln!("shelldeck-mcp : attention, {} est lisible par d'autres comptes (chmod 600)", path.display());
        }
    }
    let raw = Zeroizing::new(std::fs::read_to_string(path)?);
    Ok(Zeroizing::new(raw.lines().next().unwrap_or("").trim().to_owned()))
}

#[cfg(test)]
mod tests;
