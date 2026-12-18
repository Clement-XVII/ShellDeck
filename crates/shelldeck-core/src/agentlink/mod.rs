//! Canal local entre l'agent IA (`shelldeck-mcp`) et le processus ShellDeck.
//!
//! Transport : pipe nommé Windows (ACL limitée au compte courant, clients distants refusés,
//! première instance exigée contre l'usurpation du nom) ou socket Unix (dossier 0700,
//! socket 0600, pair d'un autre uid refusé). Protocole JSON Lines : une requête par ligne
//! (≤ 64 Kio), une réponse par ligne (≤ 1 Mio), une seule requête en cours par connexion.
//!
//! Ce module ne contient **aucune** logique métier : il authentifie le transport, identifie le
//! processus appelant ([`PeerInfo`]) et transmet chaque requête au [`LinkHandler`] (le courtier
//! de l'application), qui vérifie le jeton, la politique et audite l'appel. Le canal n'expose
//! aucun point d'approbation ni de politique (invariant I5) : seuls les outils de l'agent.
//!
//! Le jeton ([`LinkRequest::token`]) est gardé en `Zeroizing`, n'apparaît dans aucun `Debug`,
//! aucun log, aucune erreur ; le tampon de lecture des requêtes est effacé après usage.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use zeroize::{Zeroize, Zeroizing};

use crate::{CoreError, Result};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(test)]
mod tests;

/// Taille maximale d'une requête (ligne JSON, sans le saut de ligne).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Taille maximale d'une réponse (ligne JSON, sans le saut de ligne).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Nombre maximal de connexions simultanées.
pub const MAX_CONNECTIONS: usize = 8;
/// Délai d'inactivité d'une connexion (attente de la requête suivante).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Durée maximale d'un appel : couvre l'attente d'une approbation humaine dans ShellDeck.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Identité du processus à l'autre bout du canal, relevée par le système (pas déclarée).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub pid: Option<u32>,
    /// SID (Windows) ou uid (Unix) du compte du processus pair.
    pub user: Option<String>,
    /// Chemin de l'exécutable du processus pair, si le système le fournit.
    pub exe: Option<PathBuf>,
}

/// Requête de l'agent : un appel d'outil.
#[derive(Serialize, Deserialize)]
pub struct LinkRequest {
    pub id: u64,
    #[serde(serialize_with = "ser_token", deserialize_with = "de_token")]
    pub token: Zeroizing<String>,
    pub tool: String,
    #[serde(default)]
    pub args: Value,
}

impl fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Le jeton n'est jamais affiché, même en débogage.
        f.debug_struct("LinkRequest")
            .field("id", &self.id)
            .field("token", &"***")
            .field("tool", &self.tool)
            .field("args", &self.args)
            .finish()
    }
}

fn ser_token<S: Serializer>(t: &Zeroizing<String>, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(t.as_str())
}

fn de_token<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// Réponse du processus ShellDeck.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub error: Option<String>,
}

impl LinkResponse {
    pub fn success(id: u64, result: Value) -> Self {
        Self { id, ok: true, result, error: None }
    }

    pub fn failure(id: u64, error: impl Into<String>) -> Self {
        Self { id, ok: false, result: Value::Null, error: Some(error.into()) }
    }
}

/// Traitement d'un appel d'outil, fourni par l'application (le courtier de l'agent).
#[async_trait]
pub trait LinkHandler: Send + Sync {
    async fn call(&self, peer: &PeerInfo, req: LinkRequest) -> LinkResponse;
}

/// Limites appliquées par [`serve_with_limits`] ; [`serve`] utilise les valeurs par défaut.
#[derive(Debug, Clone, Copy)]
pub struct LinkLimits {
    pub max_request: usize,
    pub max_response: usize,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub call_timeout: Duration,
}

impl Default for LinkLimits {
    fn default() -> Self {
        Self {
            max_request: MAX_REQUEST_BYTES,
            max_response: MAX_RESPONSE_BYTES,
            max_connections: MAX_CONNECTIONS,
            idle_timeout: IDLE_TIMEOUT,
            call_timeout: CALL_TIMEOUT,
        }
    }
}

/// Point d'écoute par défaut pour un dossier de données et le compte courant.
///
/// Windows : `\\.\pipe\shelldeck-agent-<16 hex>` ; Unix : `$XDG_RUNTIME_DIR/shelldeck/agent-<16 hex>.sock`
/// (à défaut : `<data_dir>/run/agent-<16 hex>.sock`). Les 16 caractères hexadécimaux sont le début
/// de SHA-256(dossier de données canonique + compte), si bien que deux instances (portable et
/// installée, ou deux comptes) n'écoutent jamais au même endroit.
pub fn default_endpoint(data_dir: &Path) -> String {
    let canon = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut h = Sha256::new();
    h.update(canon.to_string_lossy().as_bytes());
    h.update(b"\n");
    h.update(current_user().as_bytes());
    let digest = h.finalize();
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\shelldeck-agent-{hex}")
    }
    #[cfg(unix)]
    {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("shelldeck"))
            .unwrap_or_else(|| data_dir.join("run"));
        base.join(format!("agent-{hex}.sock")).to_string_lossy().into_owned()
    }
}

/// Identifiant du compte courant (SID sous Windows, uid effectif sous Unix).
fn current_user() -> String {
    #[cfg(windows)]
    {
        windows::current_user_sid().unwrap_or_else(|_| std::env::var("USERNAME").unwrap_or_default())
    }
    #[cfg(unix)]
    {
        unix::current_uid().to_string()
    }
}

/// Écoute sur `endpoint` jusqu'à ce que `shutdown` passe à `true` (ou que l'émetteur disparaisse).
///
/// Échoue si le point d'écoute est déjà tenu par un autre processus (pipe existant, socket active).
pub async fn serve(endpoint: &str, handler: Arc<dyn LinkHandler>, shutdown: watch::Receiver<bool>) -> Result<()> {
    serve_with_limits(endpoint, handler, shutdown, LinkLimits::default()).await
}

/// Comme [`serve`], avec des limites explicites (tests, réglages).
pub async fn serve_with_limits(
    endpoint: &str,
    handler: Arc<dyn LinkHandler>,
    shutdown: watch::Receiver<bool>,
    limits: LinkLimits,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows::serve(endpoint, handler, shutdown, limits).await
    }
    #[cfg(unix)]
    {
        unix::serve(endpoint, handler, shutdown, limits).await
    }
}

/// Attend la demande d'arrêt : `true` publié, ou émetteur abandonné.
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Connexions en cours : plafond et arrêt groupé.
struct Connections {
    set: JoinSet<()>,
    slots: Arc<Semaphore>,
    handler: Arc<dyn LinkHandler>,
    limits: LinkLimits,
}

impl Connections {
    fn new(handler: Arc<dyn LinkHandler>, limits: LinkLimits) -> Self {
        Self { set: JoinSet::new(), slots: Arc::new(Semaphore::new(limits.max_connections.max(1))), handler, limits }
    }

    /// Prend en charge une connexion acceptée. `peer` : identité relevée, ou motif de refus.
    fn spawn<S>(&mut self, stream: S, peer: std::result::Result<PeerInfo, String>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        while self.set.try_join_next().is_some() {}
        let limits = self.limits;
        let permit = self.slots.clone().try_acquire_owned();
        let handler = self.handler.clone();
        self.set.spawn(async move {
            let mut stream = stream;
            let peer = match peer {
                Ok(p) => p,
                Err(why) => {
                    tracing::warn!("agentlink : connexion refusée ({why})");
                    let _ = write_response(&mut stream, LinkResponse::failure(0, "accès refusé"), &limits).await;
                    return;
                }
            };
            let Ok(_permit) = permit else {
                tracing::warn!("agentlink : trop de connexions simultanées, refus (pid {:?})", peer.pid);
                let _ = write_response(&mut stream, LinkResponse::failure(0, "trop de connexions simultanées"), &limits)
                    .await;
                return;
            };
            tracing::debug!("agentlink : connexion du pid {:?} ({:?})", peer.pid, peer.exe);
            handle_connection(stream, peer, handler, limits).await;
        });
    }

    async fn shutdown(mut self) {
        self.set.abort_all();
        while self.set.join_next().await.is_some() {}
    }
}

enum Frame {
    Line,
    Eof,
    TooLong,
}

/// Lit une ligne (sans `\n` ni `\r` final) dans `buf`, sans jamais dépasser `max` octets.
async fn read_frame<R: AsyncBufRead + Unpin>(r: &mut R, max: usize, buf: &mut Vec<u8>) -> std::io::Result<Frame> {
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            // Ligne incomplète à la fin du flux : ignorée.
            return Ok(Frame::Eof);
        }
        if let Some(i) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + i > max {
                return Ok(Frame::TooLong);
            }
            buf.extend_from_slice(&avail[..i]);
            r.consume(i + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Frame::Line);
        }
        let n = avail.len();
        if buf.len() + n > max {
            return Ok(Frame::TooLong);
        }
        buf.extend_from_slice(avail);
        r.consume(n);
    }
}

/// Écrit une réponse sur une ligne ; une réponse trop volumineuse est remplacée par une erreur.
async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, resp: LinkResponse, limits: &LinkLimits) -> std::io::Result<()> {
    let id = resp.id;
    let mut bytes = serde_json::to_vec(&resp).map_err(std::io::Error::other)?;
    if bytes.len() > limits.max_response {
        let msg = format!("réponse trop volumineuse (> {} octets)", limits.max_response);
        bytes = serde_json::to_vec(&LinkResponse::failure(id, msg)).map_err(std::io::Error::other)?;
    }
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await
}

#[derive(Deserialize)]
struct IdOnly {
    #[serde(default)]
    id: u64,
}

/// Boucle requête → réponse d'une connexion.
async fn handle_connection<S>(stream: S, peer: PeerInfo, handler: Arc<dyn LinkHandler>, limits: LinkLimits)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    // Capacité fixe : le tampon n'est jamais réalloué, donc aucune copie du jeton ne traîne.
    let mut line = Zeroizing::new(Vec::with_capacity(limits.max_request + 1));
    loop {
        line.zeroize();
        let frame = match tokio::time::timeout(limits.idle_timeout, read_frame(&mut reader, limits.max_request, &mut line)).await {
            Err(_) => {
                tracing::debug!("agentlink : connexion inactive fermée (pid {:?})", peer.pid);
                return;
            }
            Ok(Err(_)) => return,
            Ok(Ok(f)) => f,
        };
        match frame {
            Frame::Eof => return,
            Frame::TooLong => {
                tracing::warn!("agentlink : requête trop volumineuse (pid {:?}), connexion fermée", peer.pid);
                let msg = format!("requête trop volumineuse (> {} octets)", limits.max_request);
                let _ = write_response(reader.get_mut(), LinkResponse::failure(0, msg), &limits).await;
                return;
            }
            Frame::Line => {}
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let req: LinkRequest = match serde_json::from_slice(&line) {
            Ok(r) => r,
            Err(_) => {
                // Pas de détail serde dans la réponse : il pourrait citer une partie de la requête.
                let id = serde_json::from_slice::<IdOnly>(&line).map(|i| i.id).unwrap_or(0);
                line.zeroize();
                tracing::warn!("agentlink : requête invalide (pid {:?})", peer.pid);
                let resp = LinkResponse::failure(id, "requête invalide : objet JSON {id, token, tool, args} attendu");
                if write_response(reader.get_mut(), resp, &limits).await.is_err() {
                    return;
                }
                continue;
            }
        };
        line.zeroize();
        let id = req.id;
        let call = tokio::time::timeout(limits.call_timeout, handler.call(&peer, req));
        tokio::pin!(call);
        // Pendant l'appel (attente d'approbation possible), une déconnexion du client l'annule.
        let mut watch_eof = true;
        let outcome = loop {
            tokio::select! {
                r = &mut call => break Some(r),
                avail = reader.fill_buf(), if watch_eof => match avail {
                    Ok([]) | Err(_) => break None,
                    Ok(_) => watch_eof = false,
                },
            }
        };
        let mut resp = match outcome {
            None => {
                tracing::debug!("agentlink : client parti pendant l'appel {id}, appel annulé");
                return;
            }
            Some(Err(_)) => LinkResponse::failure(id, "délai dépassé"),
            Some(Ok(r)) => r,
        };
        resp.id = id;
        if write_response(reader.get_mut(), resp, &limits).await.is_err() {
            return;
        }
    }
}

/// Flux du client (pipe nommé ou socket Unix).
trait LinkStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> LinkStream for T {}

/// Client du canal, utilisé par `shelldeck-mcp`.
pub struct LinkClient {
    stream: BufReader<Box<dyn LinkStream>>,
    next_id: u64,
    server: PeerInfo,
}

impl fmt::Debug for LinkClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkClient").field("next_id", &self.next_id).field("server", &self.server).finish()
    }
}

/// Se connecte au processus ShellDeck et vérifie qu'il tourne sous le même compte.
pub async fn connect(endpoint: &str) -> Result<LinkClient> {
    #[cfg(windows)]
    let (stream, server) = windows::connect(endpoint).await?;
    #[cfg(unix)]
    let (stream, server) = unix::connect(endpoint).await?;
    Ok(LinkClient { stream: BufReader::with_capacity(64 * 1024, stream), next_id: 1, server })
}

impl LinkClient {
    /// Identité du processus serveur (relevée à la connexion).
    pub fn server_peer(&self) -> &PeerInfo {
        &self.server
    }

    /// Appelle un outil et attend la réponse (qui peut attendre une approbation humaine).
    pub async fn call(&mut self, tool: &str, args: Value, token: &str) -> Result<LinkResponse> {
        let id = self.next_id;
        self.next_id += 1;
        let req = LinkRequest { id, token: Zeroizing::new(token.to_owned()), tool: tool.to_owned(), args };
        let mut bytes = Zeroizing::new(serde_json::to_vec(&req)?);
        drop(req);
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(CoreError::Invalid(format!("requête trop volumineuse (> {MAX_REQUEST_BYTES} octets)")));
        }
        bytes.push(b'\n');
        let line = tokio::time::timeout(CALL_TIMEOUT + Duration::from_secs(60), self.exchange(&bytes))
            .await
            .map_err(|_| CoreError::Connect("ShellDeck ne répond pas (délai dépassé)".into()))??;
        let Some(line) = line else {
            return Err(CoreError::Connect("ShellDeck a fermé le canal".into()));
        };
        let resp: LinkResponse =
            serde_json::from_slice(&line).map_err(|_| CoreError::Io("réponse invalide de ShellDeck".into()))?;
        if resp.id != id && resp.id != 0 {
            return Err(CoreError::Io("réponse inattendue de ShellDeck (identifiant)".into()));
        }
        Ok(resp)
    }

    /// Envoie des octets bruts et lit une ligne de réponse (`None` : canal fermé).
    async fn exchange(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let w = self.stream.get_mut();
        w.write_all(bytes).await.map_err(|e| CoreError::Connect(format!("canal ShellDeck : {e}")))?;
        w.flush().await.map_err(|e| CoreError::Connect(format!("canal ShellDeck : {e}")))?;
        let mut buf = Vec::new();
        match read_frame(&mut self.stream, MAX_RESPONSE_BYTES, &mut buf).await {
            Ok(Frame::Line) => Ok(Some(buf)),
            Ok(Frame::Eof) => Ok(None),
            Ok(Frame::TooLong) => Err(CoreError::Io("réponse de ShellDeck trop volumineuse".into())),
            Err(e) => Err(CoreError::Connect(format!("canal ShellDeck : {e}"))),
        }
    }
}
