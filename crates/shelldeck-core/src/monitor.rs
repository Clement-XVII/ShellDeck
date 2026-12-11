//! Surveillance (F2) : contrôles périodiques (ICMP, TCP, HTTP/HTTPS, expiration de certificat
//! TLS, DNS, bannière SSH), anti-battement (N échecs avant « en panne », N succès avant retour),
//! fenêtres de maintenance, historique JSON Lines et disponibilités 24 h / 7 j / 30 j.
//!
//! Le moteur tourne côté Rust (tâches tokio, concurrence plafonnée) ; l'interface reçoit les
//! changements par un `MonitorSink`. Les contrôles HTTP n'envoient aucun identifiant et ne
//! conservent jamais le corps des réponses.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CheckKind {
    Icmp,
    #[serde(rename_all = "camelCase")]
    Tcp { port: u16 },
    #[serde(rename_all = "camelCase")]
    Http {
        url: String,
        #[serde(default = "default_status")]
        expect_status: u16,
        #[serde(default)]
        expect_text: String,
        /// Certificat non vérifié (équipement à certificat auto-signé).
        #[serde(default)]
        allow_invalid_cert: bool,
    },
    #[serde(rename_all = "camelCase")]
    TlsExpiry { port: u16, warn_days: u32 },
    /// Résolution DNS ; `expect` (adresse attendue) optionnel.
    #[serde(rename_all = "camelCase")]
    Dns { expect: String },
    #[serde(rename_all = "camelCase")]
    SshBanner { port: u16 },
}

fn default_status() -> u16 {
    200
}

/// Plage de maintenance : jours (0 = lundi … 6 = dimanche, vide = tous) et heures locales « HH:MM ».
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Maintenance {
    #[serde(default)]
    pub days: Vec<u8>,
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub id: Uuid,
    pub name: String,
    /// Adresse ou nom DNS (pour HTTP : l'URL suffit).
    pub target: String,
    /// Hôte de l'inventaire associé (facultatif).
    #[serde(default)]
    pub host_id: Option<Uuid>,
    pub kind: CheckKind,
    #[serde(default = "d_interval")]
    pub interval_secs: u32,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u32,
    #[serde(default = "d_three")]
    pub fail_threshold: u32,
    #[serde(default = "d_two")]
    pub recover_threshold: u32,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub maintenance: Vec<Maintenance>,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

fn d_interval() -> u32 {
    60
}
fn d_timeout() -> u32 {
    3000
}
fn d_three() -> u32 {
    3
}
fn d_two() -> u32 {
    2
}
fn d_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Unknown,
    Up,
    Down,
    /// Avertissement (certificat proche de l'expiration).
    Warn,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CheckState {
    pub id: Uuid,
    pub status: Status,
    pub since: Option<DateTime<Utc>>,
    pub last_run: Option<DateTime<Utc>>,
    pub last_latency_ms: Option<f64>,
    pub message: String,
    pub consecutive_fail: u32,
    pub consecutive_ok: u32,
    /// Dernières latences (courbe), plus anciennes d'abord.
    pub latencies: VecDeque<Option<f64>>,
    pub uptime_24h: Option<f64>,
    pub uptime_7d: Option<f64>,
    pub uptime_30d: Option<f64>,
    pub median_ms: Option<f64>,
    pub in_maintenance: bool,
    pub acknowledged: bool,
}

/// Résultat brut d'un contrôle.
#[derive(Debug, Clone)]
pub struct Probe {
    pub ok: bool,
    pub warn: bool,
    pub latency_ms: Option<f64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistLine {
    c: Uuid,
    t: i64,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ms: Option<f32>,
}

/// Événement envoyé à l'interface / aux notifications.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MonitorEvent {
    State { state: CheckState },
    /// Changement d'état franc (après anti-battement), hors maintenance.
    #[serde(rename_all = "camelCase")]
    Transition { id: Uuid, name: String, status: Status, message: String },
}

pub type MonitorSink = Arc<dyn Fn(MonitorEvent) + Send + Sync>;

// ───────────────────────────── Contrôles ─────────────────────────────

fn parse_hm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    Some(h.parse::<u32>().ok()?.min(23) * 60 + m.parse::<u32>().ok()?.min(59))
}

/// Vrai si `now` (heure locale) tombe dans une plage de maintenance.
pub fn in_maintenance(windows: &[Maintenance], now: chrono::DateTime<chrono::Local>) -> bool {
    let minutes = now.hour() * 60 + now.minute();
    let day = now.weekday().num_days_from_monday() as u8;
    windows.iter().any(|w| {
        let (Some(a), Some(b)) = (parse_hm(&w.start), parse_hm(&w.end)) else { return false };
        let day_ok = w.days.is_empty() || w.days.contains(&day);
        if a <= b {
            day_ok && minutes >= a && minutes < b
        } else {
            // Plage qui passe minuit (22:00 → 02:00).
            (day_ok && minutes >= a) || (minutes < b && (w.days.is_empty() || w.days.contains(&((day + 6) % 7))))
        }
    })
}

/// Découpe une URL http(s)://hôte[:port]/chemin.
pub fn parse_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(CoreError::Invalid(format!("URL non gérée (http:// ou https://) : {url}")));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if hostport.contains('@') {
        return Err(CoreError::Invalid("identifiants dans l'URL refusés".into()));
    }
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or_else(|| CoreError::Invalid("URL IPv6 invalide".into()))?;
        (h.to_string(), p.strip_prefix(':').and_then(|p| p.parse().ok()))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().ok()),
            _ => (hostport.to_string(), None),
        }
    };
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CoreError::Invalid("hôte d'URL invalide".into()));
    }
    Ok((https, host, port.unwrap_or(if https { 443 } else { 80 }), path))
}

/// Code d'état d'une réponse HTTP (« HTTP/1.1 200 OK »).
pub fn parse_status_line(line: &str) -> Option<u16> {
    let mut p = line.split_whitespace();
    let proto = p.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    p.next()?.parse().ok()
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(verify: bool) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions TLS");
    let cfg = if verify {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(AcceptAny)).with_no_client_auth()
    };
    Arc::new(cfg)
}

async fn tls_connect(
    host: &str,
    port: u16,
    verify: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect((host, port)).await?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| CoreError::Invalid(format!("nom TLS invalide : {host}")))?;
    tokio_rustls::TlsConnector::from(tls_config(verify))
        .connect(name, tcp)
        .await
        .map_err(|e| CoreError::Connect(format!("TLS : {e}")))
}

async fn http_probe(url: &str, expect_status: u16, expect_text: &str, allow_invalid: bool) -> Result<String> {
    let (https, host, port, path) = parse_url(url)?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ShellDeck-monitor\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let mut buf = Vec::with_capacity(8192);
    // Au plus 256 Ko lus (le corps n'est jamais conservé).
    if https {
        let mut s = tls_connect(&host, port, !allow_invalid).await?;
        s.write_all(req.as_bytes()).await?;
        let _ = (&mut s).take(256 * 1024).read_to_end(&mut buf).await;
    } else {
        let mut s = TcpStream::connect((host.as_str(), port)).await?;
        s.write_all(req.as_bytes()).await?;
        let _ = (&mut s).take(256 * 1024).read_to_end(&mut buf).await;
    }
    let text = String::from_utf8_lossy(&buf);
    let status = text.lines().next().and_then(parse_status_line).ok_or_else(|| CoreError::Connect("réponse HTTP illisible".into()))?;
    if status != expect_status {
        return Err(CoreError::Connect(format!("code HTTP {status} (attendu {expect_status})")));
    }
    if !expect_text.is_empty() {
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        if !body.contains(expect_text) {
            return Err(CoreError::Connect(format!("texte attendu « {expect_text} » absent")));
        }
    }
    Ok(format!("HTTP {status}"))
}

/// Jours restants avant l'expiration du certificat présenté (non vérifié).
async fn cert_days_left(host: &str, port: u16) -> Result<i64> {
    let s = tls_connect(host, port, false).await?;
    let (_, conn) = s.get_ref();
    let der = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| CoreError::Connect("aucun certificat présenté".into()))?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| CoreError::Connect(format!("certificat illisible : {e}")))?;
    let not_after = cert.validity().not_after.timestamp();
    Ok((not_after - Utc::now().timestamp()) / 86_400)
}

async fn ssh_banner(host: &str, port: u16) -> Result<String> {
    let s = TcpStream::connect((host, port)).await?;
    let mut rd = BufReader::new(s);
    for _ in 0..10 {
        let mut line = String::new();
        if rd.read_line(&mut line).await? == 0 {
            break;
        }
        if line.starts_with("SSH-") {
            return Ok(line.trim().chars().take(120).collect());
        }
    }
    Err(CoreError::Connect("pas de bannière SSH".into()))
}

/// Exécute un contrôle une fois.
pub async fn run_check(c: &Check) -> Probe {
    let timeout = Duration::from_millis(c.timeout_ms.clamp(200, 60_000) as u64);
    let start = Instant::now();
    let target = c.target.trim().to_string();
    let fut = async {
        match &c.kind {
            CheckKind::Icmp => {
                let ip: IpAddr = match target.parse() {
                    Ok(ip) => ip,
                    Err(_) => tokio::net::lookup_host((target.as_str(), 0))
                        .await?
                        .find(|a| a.is_ipv4())
                        .map(|a| a.ip())
                        .ok_or_else(|| CoreError::Connect("nom introuvable".into()))?,
                };
                let IpAddr::V4(v4) = ip else { return Err(CoreError::Invalid("ICMP : IPv4 uniquement".into())) };
                let ms = c.timeout_ms;
                match tokio::task::spawn_blocking(move || crate::netscan::probe::ping(v4, ms)).await {
                    Ok(Some((rtt, _))) => Ok((format!("ICMP {rtt:.0} ms"), Some(rtt), false)),
                    _ => Err(CoreError::Connect("aucune réponse ICMP".into())),
                }
            }
            CheckKind::Tcp { port } => {
                TcpStream::connect((target.as_str(), *port)).await?;
                Ok((format!("TCP {port} ouvert"), None, false))
            }
            CheckKind::Http { url, expect_status, expect_text, allow_invalid_cert } => {
                let u = if url.trim().is_empty() { format!("http://{target}/") } else { url.clone() };
                Ok((http_probe(&u, *expect_status, expect_text, *allow_invalid_cert).await?, None, false))
            }
            CheckKind::TlsExpiry { port, warn_days } => {
                let days = cert_days_left(&target, *port).await?;
                if days < 0 {
                    Err(CoreError::Connect(format!("certificat expiré depuis {} jour(s)", -days)))
                } else {
                    Ok((format!("certificat valide encore {days} jour(s)"), None, days < *warn_days as i64))
                }
            }
            CheckKind::Dns { expect } => {
                let ips: Vec<String> = tokio::net::lookup_host((target.as_str(), 0)).await?.map(|a| a.ip().to_string()).collect();
                if ips.is_empty() {
                    return Err(CoreError::Connect("aucune adresse".into()));
                }
                if !expect.trim().is_empty() && !ips.iter().any(|i| i == expect.trim()) {
                    return Err(CoreError::Connect(format!("résout vers {} (attendu {})", ips.join(", "), expect.trim())));
                }
                Ok((ips.join(", "), None, false))
            }
            CheckKind::SshBanner { port } => Ok((ssh_banner(&target, *port).await?, None, false)),
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok((msg, rtt, warn))) => Probe {
            ok: true,
            warn,
            latency_ms: rtt.or(Some(start.elapsed().as_secs_f64() * 1000.0)),
            message: msg,
        },
        Ok(Err(e)) => Probe { ok: false, warn: false, latency_ms: None, message: e.to_string() },
        Err(_) => Probe { ok: false, warn: false, latency_ms: None, message: format!("délai dépassé ({} ms)", timeout.as_millis()) },
    }
}

/// Applique l'anti-battement ; renvoie le nouvel état franc s'il change.
pub fn apply_probe(st: &mut CheckState, c: &Check, p: &Probe, now: DateTime<Utc>) -> Option<Status> {
    st.last_run = Some(now);
    st.message = p.message.clone();
    st.last_latency_ms = p.latency_ms;
    st.latencies.push_back(if p.ok { p.latency_ms } else { None });
    while st.latencies.len() > 60 {
        st.latencies.pop_front();
    }
    if p.ok {
        st.consecutive_ok += 1;
        st.consecutive_fail = 0;
    } else {
        st.consecutive_fail += 1;
        st.consecutive_ok = 0;
    }
    let next = if p.ok {
        if st.status == Status::Down && st.consecutive_ok < c.recover_threshold.max(1) {
            Status::Down
        } else if p.warn {
            Status::Warn
        } else {
            Status::Up
        }
    } else if st.consecutive_fail >= c.fail_threshold.max(1) {
        Status::Down
    } else if st.status == Status::Unknown {
        Status::Unknown
    } else {
        st.status
    };
    if next != st.status {
        st.status = next;
        st.since = Some(now);
        if next != Status::Down {
            st.acknowledged = false;
        }
        Some(next)
    } else {
        None
    }
}

// ───────────────────────────── Moteur ─────────────────────────────

pub struct Monitor {
    dir: PathBuf,
    checks: RwLock<Vec<Check>>,
    states: RwLock<HashMap<Uuid, CheckState>>,
    tasks: Mutex<HashMap<Uuid, tokio::task::JoinHandle<()>>>,
    history_lock: Mutex<()>,
    sem: Arc<Semaphore>,
    sink: RwLock<Option<MonitorSink>>,
}

const HISTORY_DAYS: i64 = 30;

impl Monitor {
    pub fn load(dir: &Path) -> Arc<Self> {
        let checks: Vec<Check> = std::fs::read(dir.join("monitor.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let m = Arc::new(Monitor {
            dir: dir.to_path_buf(),
            checks: RwLock::new(checks),
            states: RwLock::new(HashMap::new()),
            tasks: Mutex::new(HashMap::new()),
            history_lock: Mutex::new(()),
            sem: Arc::new(Semaphore::new(48)),
            sink: RwLock::new(None),
        });
        m.rebuild_uptimes();
        m
    }

    fn hist_path(&self) -> PathBuf {
        self.dir.join("monitor-history.jsonl")
    }

    pub fn set_sink(&self, sink: MonitorSink) {
        *self.sink.write().unwrap() = Some(sink);
    }

    fn emit(&self, e: MonitorEvent) {
        if let Some(s) = self.sink.read().unwrap().as_ref() {
            s(e);
        }
    }

    pub fn checks(&self) -> Vec<Check> {
        self.checks.read().unwrap().clone()
    }

    pub fn states(&self) -> Vec<CheckState> {
        let checks = self.checks.read().unwrap();
        let st = self.states.read().unwrap();
        checks.iter().map(|c| st.get(&c.id).cloned().unwrap_or(CheckState { id: c.id, ..Default::default() })).collect()
    }

    fn persist(&self) -> Result<()> {
        atomic_write(&self.dir.join("monitor.json"), &serde_json::to_vec_pretty(&*self.checks.read().unwrap())?)?;
        Ok(())
    }

    pub fn validate(c: &Check) -> Result<()> {
        if c.name.trim().is_empty() {
            return Err(CoreError::Invalid("nom du contrôle obligatoire".into()));
        }
        if let CheckKind::Http { url, .. } = &c.kind {
            if !url.trim().is_empty() {
                parse_url(url)?;
            }
        } else if c.target.trim().is_empty() {
            return Err(CoreError::Invalid("cible obligatoire".into()));
        }
        if c.interval_secs < 10 {
            return Err(CoreError::Invalid("intervalle minimal : 10 secondes".into()));
        }
        Ok(())
    }

    /// Ajoute ou remplace un contrôle, puis (re)lance sa tâche.
    pub fn upsert(self: &Arc<Self>, c: Check) -> Result<Check> {
        Self::validate(&c)?;
        {
            let mut checks = self.checks.write().unwrap();
            match checks.iter_mut().find(|x| x.id == c.id) {
                Some(x) => *x = c.clone(),
                None => checks.push(c.clone()),
            }
        }
        self.persist()?;
        self.restart(c.id);
        Ok(c)
    }

    pub fn delete(&self, id: Uuid) -> Result<()> {
        self.checks.write().unwrap().retain(|c| c.id != id);
        self.states.write().unwrap().remove(&id);
        if let Some(t) = self.tasks.lock().unwrap().remove(&id) {
            t.abort();
        }
        self.persist()
    }

    pub fn acknowledge(&self, id: Uuid) {
        if let Some(st) = self.states.write().unwrap().get_mut(&id) {
            st.acknowledged = true;
            self.emit(MonitorEvent::State { state: st.clone() });
        }
    }

    /// Lance toutes les tâches (au démarrage de l'application).
    pub fn start_all(self: &Arc<Self>) {
        for c in self.checks() {
            self.restart(c.id);
        }
    }

    pub fn stop_all(&self) {
        for (_, t) in self.tasks.lock().unwrap().drain() {
            t.abort();
        }
    }

    fn restart(self: &Arc<Self>, id: Uuid) {
        if let Some(t) = self.tasks.lock().unwrap().remove(&id) {
            t.abort();
        }
        let Some(c) = self.checks.read().unwrap().iter().find(|c| c.id == id).cloned() else { return };
        if !c.enabled {
            return;
        }
        let me = self.clone();
        let handle = tokio::spawn(async move {
            // Départs étalés pour ne pas tout lancer à la même seconde.
            tokio::time::sleep(Duration::from_millis((id.as_u128() % 5000) as u64)).await;
            loop {
                let Some(c) = me.checks.read().unwrap().iter().find(|x| x.id == id).cloned() else { break };
                me.run_once(&c).await;
                tokio::time::sleep(Duration::from_secs(c.interval_secs.max(10) as u64)).await;
            }
        });
        self.tasks.lock().unwrap().insert(id, handle);
    }

    /// Exécute un contrôle maintenant (aussi utilisé par le bouton « Tester »).
    pub async fn run_once(&self, c: &Check) -> CheckState {
        let probe = {
            let _permit = self.sem.acquire().await;
            run_check(c).await
        };
        let now = Utc::now();
        let maint = in_maintenance(&c.maintenance, chrono::Local::now());
        let (state, transition) = {
            let mut states = self.states.write().unwrap();
            let st = states.entry(c.id).or_insert_with(|| CheckState { id: c.id, ..Default::default() });
            let t = apply_probe(st, c, &probe, now);
            st.in_maintenance = maint;
            (st.clone(), t)
        };
        self.append_history(c.id, now, probe.ok, probe.latency_ms);
        self.emit(MonitorEvent::State { state: state.clone() });
        if let Some(status) = transition {
            if !maint && status != Status::Unknown {
                self.emit(MonitorEvent::Transition { id: c.id, name: c.name.clone(), status, message: probe.message });
            }
        }
        state
    }

    fn append_history(&self, id: Uuid, t: DateTime<Utc>, ok: bool, ms: Option<f64>) {
        let _g = self.history_lock.lock().unwrap();
        let line = HistLine { c: id, t: t.timestamp(), ok, ms: ms.map(|m| m as f32) };
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(self.hist_path()) {
            if let Ok(mut s) = serde_json::to_vec(&line) {
                s.push(b'\n');
                let _ = f.write_all(&s);
            }
        }
        // Mise à jour incrémentale des disponibilités (recalcul complet au chargement).
        drop(_g);
        if let Some(st) = self.states.write().unwrap().get_mut(&id) {
            st.uptime_24h = Some(blend(st.uptime_24h, ok, 24 * 60));
            st.uptime_7d = Some(blend(st.uptime_7d, ok, 7 * 24 * 60));
            st.uptime_30d = Some(blend(st.uptime_30d, ok, 30 * 24 * 60));
        }
    }

    /// Recalcule les disponibilités depuis l'historique et purge les lignes de plus de 30 jours.
    fn rebuild_uptimes(&self) {
        let _g = self.history_lock.lock().unwrap();
        let Ok(text) = std::fs::read_to_string(self.hist_path()) else { return };
        let now = Utc::now().timestamp();
        let mut kept = String::new();
        let mut agg: HashMap<Uuid, [(u64, u64); 3]> = HashMap::new();
        let mut lat: HashMap<Uuid, Vec<f32>> = HashMap::new();
        for l in text.lines() {
            let Ok(h) = serde_json::from_str::<HistLine>(l) else { continue };
            let age = now - h.t;
            if age > HISTORY_DAYS * 86_400 {
                continue;
            }
            kept.push_str(l);
            kept.push('\n');
            let e = agg.entry(h.c).or_default();
            for (i, span) in [86_400i64, 7 * 86_400, 30 * 86_400].iter().enumerate() {
                if age <= *span {
                    e[i].1 += 1;
                    if h.ok {
                        e[i].0 += 1;
                    }
                }
            }
            if let (true, Some(ms)) = (age <= 86_400, h.ms) {
                lat.entry(h.c).or_default().push(ms);
            }
        }
        if kept.len() < text.len() {
            let _ = atomic_write(&self.hist_path(), kept.as_bytes());
        }
        let mut states = self.states.write().unwrap();
        for (id, a) in agg {
            let st = states.entry(id).or_insert_with(|| CheckState { id, ..Default::default() });
            let pct = |(ok, n): (u64, u64)| (n > 0).then(|| ok as f64 * 100.0 / n as f64);
            st.uptime_24h = pct(a[0]);
            st.uptime_7d = pct(a[1]);
            st.uptime_30d = pct(a[2]);
            if let Some(mut v) = lat.remove(&id) {
                v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                st.median_ms = v.get(v.len() / 2).map(|m| *m as f64);
            }
        }
    }
}

/// Moyenne glissante approximative d'une disponibilité (en %), sur `window` mesures.
fn blend(prev: Option<f64>, ok: bool, window: u32) -> f64 {
    let v = if ok { 100.0 } else { 0.0 };
    match prev {
        None => v,
        Some(p) => p + (v - p) / window.min(10_000) as f64,
    }
}

/// Export CSV (neutre vis-à-vis des formules) de l'état des contrôles.
pub fn export_csv(checks: &[Check], states: &[CheckState]) -> Vec<u8> {
    let mut out = vec![0xEF, 0xBB, 0xBF];
    let mut w = csv::WriterBuilder::new().delimiter(b';').from_writer(Vec::new());
    let _ = w.write_record(["Nom", "Groupe", "Cible", "Type", "État", "Depuis", "Message", "Dispo 24 h (%)", "Dispo 7 j (%)", "Dispo 30 j (%)", "Latence médiane (ms)"]);
    for c in checks {
        let s = states.iter().find(|s| s.id == c.id).cloned().unwrap_or_default();
        let kind = match &c.kind {
            CheckKind::Icmp => "ICMP".to_string(),
            CheckKind::Tcp { port } => format!("TCP {port}"),
            CheckKind::Http { .. } => "HTTP".into(),
            CheckKind::TlsExpiry { port, .. } => format!("Certificat TLS {port}"),
            CheckKind::Dns { .. } => "DNS".into(),
            CheckKind::SshBanner { port } => format!("Bannière SSH {port}"),
        };
        let f = |v: Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
        let safe = crate::netscan::csv_safe;
        let _ = w.write_record([
            safe(&c.name),
            safe(&c.group),
            safe(&c.target),
            kind,
            format!("{:?}", s.status),
            s.since.map(|d| d.to_rfc3339()).unwrap_or_default(),
            safe(&s.message),
            f(s.uptime_24h),
            f(s.uptime_7d),
            f(s.uptime_30d),
            f(s.median_ms),
        ]);
    }
    out.extend(w.into_inner().unwrap_or_default());
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\x27', "&#39;")
}

/// Page HTML statique (sans script) de l'état des contrôles, pour un affichage mural ou un partage.
pub fn export_html(checks: &[Check], states: &[CheckState]) -> String {
    let mut rows = String::new();
    let mut sorted: Vec<(&Check, CheckState)> = checks.iter().map(|c| (c, states.iter().find(|s| s.id == c.id).cloned().unwrap_or_default())).collect();
    sorted.sort_by_key(|(c, s)| (s.status != Status::Down, c.group.clone(), c.name.clone()));
    for (c, s) in sorted {
        let (cls, label) = match s.status {
            Status::Up => ("up", "OK"),
            Status::Down => ("down", "EN PANNE"),
            Status::Warn => ("warn", "ATTENTION"),
            Status::Unknown => ("unk", "?"),
        };
        let pct = |v: Option<f64>| v.map(|x| format!("{x:.2} %")).unwrap_or_else(|| "—".into());
        rows.push_str(&format!(
            "<tr class=\"{cls}\"><td><b>{label}</b></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            html_escape(&c.name),
            html_escape(&c.group),
            html_escape(&c.target),
            html_escape(&s.message),
            pct(s.uptime_24h),
            pct(s.uptime_30d),
            s.since.map(|d| d.format("%d/%m/%Y %H:%M").to_string()).unwrap_or_default()
        ));
    }
    format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>État des services</title><style>body{{font-family:Segoe UI,sans-serif;background:#0e1015;color:#d8dde6}}table{{border-collapse:collapse;width:100%}}td,th{{padding:6px 10px;border-bottom:1px solid #2a2f3a;text-align:left}}tr.down td{{background:#4a1d1d}}tr.warn td{{background:#4a3a12}}tr.up td:first-child{{color:#3fb950}}</style></head><body><h1>État des services</h1><p>Généré par ShellDeck le {}</p><table><tr><th>État</th><th>Nom</th><th>Groupe</th><th>Cible</th><th>Détail</th><th>Dispo 24 h</th><th>Dispo 30 j</th><th>Depuis</th></tr>{rows}</table></body></html>",
        chrono::Local::now().format("%d/%m/%Y %H:%M")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn check(kind: CheckKind) -> Check {
        Check {
            id: Uuid::new_v4(),
            name: "t".into(),
            target: "127.0.0.1".into(),
            host_id: None,
            kind,
            interval_secs: 60,
            timeout_ms: 1500,
            fail_threshold: 3,
            recover_threshold: 2,
            group: String::new(),
            tags: vec![],
            maintenance: vec![],
            enabled: true,
        }
    }

    #[test]
    fn flapping_protection() {
        let c = check(CheckKind::Icmp);
        let mut st = CheckState::default();
        let ok = Probe { ok: true, warn: false, latency_ms: Some(1.0), message: "ok".into() };
        let ko = Probe { ok: false, warn: false, latency_ms: None, message: "ko".into() };
        let now = Utc::now();
        assert_eq!(apply_probe(&mut st, &c, &ok, now), Some(Status::Up));
        assert_eq!(apply_probe(&mut st, &c, &ko, now), None);
        assert_eq!(apply_probe(&mut st, &c, &ko, now), None);
        assert_eq!(apply_probe(&mut st, &c, &ko, now), Some(Status::Down), "en panne après 3 échecs");
        assert_eq!(apply_probe(&mut st, &c, &ok, now), None, "1 succès ne suffit pas");
        assert_eq!(apply_probe(&mut st, &c, &ok, now), Some(Status::Up), "retour après 2 succès");
    }

    #[test]
    fn maintenance_windows() {
        let w = vec![Maintenance { days: vec![], start: "22:00".into(), end: "02:00".into() }];
        let at = |h: u32, m: u32| chrono::Local.with_ymd_and_hms(2026, 3, 10, h, m, 0).unwrap();
        assert!(in_maintenance(&w, at(23, 30)));
        assert!(in_maintenance(&w, at(1, 0)));
        assert!(!in_maintenance(&w, at(12, 0)));
        let w = vec![Maintenance { days: vec![5, 6], start: "08:00".into(), end: "18:00".into() }];
        assert!(!in_maintenance(&w, at(10, 0)), "mardi : hors maintenance");
    }

    #[test]
    fn urls_and_status() {
        assert_eq!(parse_url("https://intranet.lan/health").unwrap(), (true, "intranet.lan".into(), 443, "/health".into()));
        assert_eq!(parse_url("http://10.0.0.1:8080").unwrap(), (false, "10.0.0.1".into(), 8080, "/".into()));
        assert_eq!(parse_url("https://[::1]:8443/x").unwrap().1, "::1");
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("http://user:pw@host/").is_err(), "pas d'identifiants dans l'URL");
        assert_eq!(parse_status_line("HTTP/1.1 503 Service Unavailable"), Some(503));
        assert_eq!(parse_status_line("garbage"), None);
    }

    #[tokio::test]
    async fn tcp_http_and_banner_checks_against_local_servers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nshelldeck-ok").await;
                });
            }
        });
        assert!(run_check(&check(CheckKind::Tcp { port })).await.ok);
        let mut h = check(CheckKind::Http { url: format!("http://127.0.0.1:{port}/"), expect_status: 200, expect_text: "shelldeck-ok".into(), allow_invalid_cert: false });
        assert!(run_check(&h).await.ok);
        h.kind = CheckKind::Http { url: format!("http://127.0.0.1:{port}/"), expect_status: 200, expect_text: "absent".into(), allow_invalid_cert: false };
        assert!(!run_check(&h).await.ok);
        let closed = check(CheckKind::Tcp { port: 1 });
        assert!(!run_check(&closed).await.ok);
    }

    #[test]
    fn history_survives_restart_and_csv_is_formula_safe() {
        let dir = tempfile::tempdir().unwrap();
        let m = Monitor::load(dir.path());
        let mut c = check(CheckKind::Tcp { port: 1 });
        c.name = "=cmd|' /C calc'!A0".into();
        let id = c.id;
        m.checks.write().unwrap().push(c);
        m.persist().unwrap();
        for ok in [true, true, false, true] {
            m.states.write().unwrap().entry(id).or_insert_with(|| CheckState { id, ..Default::default() });
            m.append_history(id, Utc::now(), ok, Some(5.0));
        }
        let m2 = Monitor::load(dir.path());
        let s = m2.states().into_iter().find(|s| s.id == id).unwrap();
        assert_eq!(s.uptime_24h, Some(75.0));
        assert_eq!(m2.checks().len(), 1);
        let csv = String::from_utf8(export_csv(&m2.checks(), &m2.states())).unwrap();
        assert!(csv.contains("'=cmd"), "cellule neutralisée");
        let html = export_html(&m2.checks(), &m2.states());
        assert!(html.contains("=cmd|&#39; /C calc&#39;!A0") && !html.contains("<script"), "HTML échappé");
    }
}
