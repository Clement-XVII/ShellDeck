//! Scripts CLI pour équipements réseau (F4) : envoi de commandes comme un humain, avec attente de
//! l'invite entre chaque ligne. Sert aussi à la connexion « console » des équipements qui
//! acceptent SSH sans authentification (méthode « none », Cisco SG) : réponse **unique** aux
//! invites `Username:` / `Password:` (S0c), jamais sur Telnet ni TCP brut.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::MachineType;

/// Réglages CLI propres à un type d'équipement.
#[derive(Debug, Clone)]
pub struct CliProfile {
    /// Invite de commande (en fin de tampon).
    pub prompt: Regex,
    /// Commandes de préparation (désactivation de la pagination).
    pub prepare: Vec<&'static str>,
    /// Motifs d'erreur dans la réponse à une commande.
    pub error: Regex,
    /// Commande d'affichage de la configuration (sauvegarde, F5).
    pub show_config: Option<&'static str>,
}

static ANSI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]").unwrap());
static USER_PROMPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(user ?name|login|utilisateur)\s*:\s*$").unwrap());
static PASS_PROMPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(password|mot de passe)\s*:\s*$").unwrap());
static MORE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(--\s*more\s*--|<--- more --->|press any key)\s*$").unwrap());

pub fn profile_for(mt: MachineType) -> CliProfile {
    match mt {
        MachineType::Cisco => CliProfile {
            prompt: Regex::new(r"(?m)[\w.\-/()@]+(\(config[^)]*\))?[#>]\s*$").unwrap(),
            prepare: vec!["terminal length 0", "terminal datadump"],
            error: Regex::new(r"(?im)^\s*%\s*(invalid|incomplete|ambiguous|unknown|unrecognized|bad)|^\s*\^\s*$").unwrap(),
            show_config: Some("show running-config"),
        },
        MachineType::Stormshield => CliProfile {
            prompt: Regex::new(r"(?m)[\w.\-@]+[>#]\s*$").unwrap(),
            prepare: vec![],
            error: Regex::new(r#"(?im)^\s*(code=\S*\s+msg="?(error|failed)|error:|erreur)"#).unwrap(),
            show_config: None,
        },
        _ => CliProfile {
            prompt: Regex::new(r"(?m)([\w.\-@~/:\[\] ]+[$#>%]|PS [^\r\n>]*>)\s*$").unwrap(),
            prepare: vec![],
            error: Regex::new(r"(?im)^\s*(%\s*(invalid|incomplete|unknown)|error:|erreur\s*:|command not found|n'est pas reconnu)").unwrap(),
            show_config: None,
        },
    }
}

/// Identifiants de connexion « console » (réponse unique aux invites).
pub struct CliLogin {
    pub user: String,
    pub password: Zeroizing<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CliOutcome {
    pub output: String,
    /// Commandes dont la réponse contient un motif d'erreur.
    pub errors: Vec<String>,
}

/// Nettoie la sortie (séquences ANSI, retours chariot).
pub fn clean(s: &str) -> String {
    ANSI.replace_all(s, "").replace("\r\n", "\n").replace('\r', "")
}

struct Expect<S> {
    io: S,
    buf: String,
    timeout: Duration,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Expect<S> {
    async fn send(&mut self, s: &str) -> Result<()> {
        self.io.write_all(s.as_bytes()).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// Lit jusqu'à ce que `done(tampon nettoyé)` soit vrai ; répond aux pagineurs « --More-- ».
    async fn until(&mut self, what: &str, mut done: impl FnMut(&str) -> bool) -> Result<String> {
        let deadline = Instant::now() + self.timeout;
        let mut chunk = [0u8; 8192];
        loop {
            let view = clean(&self.buf);
            if done(&view) {
                self.buf.clear();
                return Ok(view);
            }
            if MORE.is_match(&view) {
                self.buf = MORE.replace(&self.buf, "").into_owned();
                self.send(" ").await?;
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(CoreError::Connect(format!("{what} non reçu(e) dans le délai ({} s)", self.timeout.as_secs())));
            }
            match tokio::time::timeout(left, self.io.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err(CoreError::Connect(format!("connexion fermée en attendant {what}"))),
                Ok(Ok(n)) => {
                    self.buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    if self.buf.len() > 16 * 1024 * 1024 {
                        return Err(CoreError::Invalid("sortie trop volumineuse (16 Mio)".into()));
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Err(CoreError::Connect(format!("{what} non reçu(e) dans le délai ({} s)", self.timeout.as_secs()))),
            }
        }
    }
}

/// Exécute `lines` sur une session interactive (pty + shell déjà ouverts sur `stream`).
#[allow(clippy::too_many_arguments)]
pub async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    profile: &CliProfile,
    login: Option<&CliLogin>,
    enable: Option<&str>,
    lines: &[String],
    timeout: Duration,
    stop_on_error: bool,
    mut on_out: impl FnMut(&str),
) -> Result<CliOutcome> {
    let mut x = Expect { io: stream, buf: String::new(), timeout };
    let mut out = CliOutcome::default();
    let prompt = profile.prompt.clone();

    // Connexion console éventuelle : chaque invite reçoit une seule réponse.
    let (mut user_sent, mut pass_sent) = (false, false);
    let mut first = x.send("\r").await.map(|_| String::new())?;
    loop {
        let view = x
            .until("l'invite de commande", |v| prompt.is_match(v) || USER_PROMPT.is_match(v) || PASS_PROMPT.is_match(v))
            .await?;
        first.push_str(&view);
        if prompt.is_match(&view) && !PASS_PROMPT.is_match(&view) && !USER_PROMPT.is_match(&view) {
            break;
        }
        let Some(l) = login else {
            return Err(CoreError::AuthFailed { host: "console".into(), tried: vec!["identification console (aucun identifiant fourni)".into()] });
        };
        if USER_PROMPT.is_match(&view) {
            if user_sent {
                return Err(CoreError::AuthFailed { host: "console".into(), tried: vec!["identification console".into()] });
            }
            user_sent = true;
            x.send(&format!("{}\r", l.user)).await?;
        } else {
            if pass_sent {
                return Err(CoreError::AuthFailed { host: "console".into(), tried: vec!["identification console".into()] });
            }
            pass_sent = true;
            let mut s = Zeroizing::new(l.password.as_str().to_string());
            s.push('\r');
            x.send(&s).await?;
        }
    }
    on_out(&first);

    // Mode privilégié (« enable ») si l'invite se termine par « > ».
    if let Some(pw) = enable {
        if first.trim_end().ends_with('>') {
            x.send("enable\r").await?;
            let v = x.until("l'invite du mot de passe enable", |v| PASS_PROMPT.is_match(v) || v.trim_end().ends_with('#')).await?;
            if PASS_PROMPT.is_match(&v) {
                let mut s = Zeroizing::new(pw.to_string());
                s.push('\r');
                x.send(&s).await?;
                let v = x.until("l'invite privilégiée", |v| prompt.is_match(v) || PASS_PROMPT.is_match(v)).await?;
                if PASS_PROMPT.is_match(&v) || !v.trim_end().ends_with('#') {
                    return Err(CoreError::AuthFailed { host: "console".into(), tried: vec!["enable".into()] });
                }
            }
        }
    }

    for p in &profile.prepare {
        x.send(&format!("{p}\r")).await?;
        let _ = x.until("l'invite après préparation", |v| prompt.is_match(v)).await?;
    }

    for line in lines.iter().map(|l| l.trim_end()).filter(|l| !l.is_empty() && !l.starts_with('!')) {
        x.send(&format!("{line}\r")).await?;
        let view = x.until(&format!("l'invite après « {line} »"), |v| {
            // L'invite doit apparaître après l'écho de la commande.
            v.find(line).map(|i| prompt.is_match(&v[i + line.len()..])).unwrap_or(false) || (v.lines().count() > 1 && prompt.is_match(v))
        })
        .await?;
        // Retire l'écho (1re ligne) et l'invite finale.
        let mut body: Vec<&str> = view.lines().collect();
        if body.first().is_some_and(|f| f.contains(line)) {
            body.remove(0);
        }
        if body.last().is_some_and(|l| prompt.is_match(l)) {
            body.pop();
        }
        let text = body.join("\n");
        let chunk = format!("### {line}\n{text}\n");
        on_out(&chunk);
        out.output.push_str(&chunk);
        if profile.error.is_match(&text) {
            out.errors.push(line.to_string());
            if stop_on_error {
                return Err(CoreError::Invalid(format!("erreur renvoyée par l'équipement pour « {line} » : arrêt du script")));
            }
        }
    }
    let _ = x.send("exit\r").await;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    /// Faux switch : identification console, enable, puis quelques commandes.
    async fn fake_switch(io: tokio::io::DuplexStream, require_login: bool) {
        let (r, mut w) = tokio::io::split(io);
        let mut rd = tokio::io::BufReader::new(r);
        let mut line = String::new();
        let mut state = if require_login { 0 } else { 2 };
        let mut buf = Vec::new();
        loop {
            buf.clear();
            if rd.read_until(b'\r', &mut buf).await.unwrap_or(0) == 0 {
                break;
            }
            line = String::from_utf8_lossy(&buf).trim().to_string();
            let reply = match state {
                0 => {
                    state = 1;
                    "\r\nUser Name:".to_string()
                }
                1 if line == "admin" => {
                    state = 10;
                    "\r\nPassword:".to_string()
                }
                10 if line == "s3cret" => {
                    state = 2;
                    "\r\nsw-01>".to_string()
                }
                10 => {
                    state = 1;
                    "\r\nUser Name:".to_string()
                }
                2 if line == "enable" => {
                    state = 3;
                    "enable\r\nPassword:".to_string()
                }
                3 => {
                    state = 4;
                    "\r\nsw-01#".to_string()
                }
                _ if line.is_empty() => format!("\r\nsw-01{}", if state >= 4 { "#" } else { ">" }),
                _ if line == "show version" => "show version\r\nCisco IOS Software, SG220\r\nuptime is 5 days\r\nsw-01#".to_string(),
                _ if line == "show junk" => "show junk\r\n         ^\r\n% Invalid input detected at '^' marker.\r\nsw-01#".to_string(),
                _ if line == "exit" => break,
                _ => format!("{line}\r\nsw-01#"),
            };
            if w.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
        let _ = line;
    }

    #[tokio::test]
    async fn console_login_enable_and_commands() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(fake_switch(b, true));
        let login = CliLogin { user: "admin".into(), password: Zeroizing::new("s3cret".into()) };
        let lines = vec!["show version".to_string(), "show junk".to_string()];
        let r = run(a, &profile_for(MachineType::Cisco), Some(&login), Some("en4ble"), &lines, Duration::from_secs(5), false, |_| {})
            .await
            .unwrap();
        assert!(r.output.contains("Cisco IOS Software, SG220"));
        assert_eq!(r.errors, vec!["show junk".to_string()]);
    }

    #[tokio::test]
    async fn wrong_password_is_answered_once_then_fails() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(fake_switch(b, true));
        let login = CliLogin { user: "admin".into(), password: Zeroizing::new("faux".into()) };
        let r = run(a, &profile_for(MachineType::Cisco), Some(&login), None, &[], Duration::from_secs(5), false, |_| {}).await;
        assert!(matches!(r, Err(CoreError::AuthFailed { .. })), "une seule réponse par invite, puis échec");
    }

    #[tokio::test]
    async fn stop_on_error_and_timeout() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(fake_switch(b, false));
        let lines = vec!["show junk".to_string(), "show version".to_string()];
        let r = run(a, &profile_for(MachineType::Cisco), None, None, &lines, Duration::from_secs(5), true, |_| {}).await;
        assert!(r.is_err());
        // Équipement muet : échec propre dans le délai.
        let (a, _b) = tokio::io::duplex(1024);
        let r = run(a, &profile_for(MachineType::Cisco), None, None, &[], Duration::from_millis(300), false, |_| {}).await;
        assert!(matches!(r, Err(CoreError::Connect(m)) if m.contains("délai")));
    }

    #[test]
    fn ansi_is_cleaned() {
        assert_eq!(clean("\x1b[1;32mok\x1b[0m\r\n"), "ok\n");
    }
}

/// Connexion console automatique d'une session **interactive** SSH (S0c) : observe la sortie et
/// répond une seule fois à `Username:` puis à `Password:`, pendant 60 s au plus.
pub struct ConsoleAutoLogin {
    login: CliLogin,
    buf: String,
    user_sent: bool,
    pass_sent: bool,
    started: Instant,
}

impl ConsoleAutoLogin {
    pub fn new(login: CliLogin) -> Self {
        ConsoleAutoLogin { login, buf: String::new(), user_sent: false, pass_sent: false, started: Instant::now() }
    }

    /// Données reçues ; renvoie éventuellement la réponse à envoyer.
    pub fn observe(&mut self, data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if self.pass_sent || self.started.elapsed() > Duration::from_secs(60) {
            return None;
        }
        self.buf.push_str(&String::from_utf8_lossy(data));
        if self.buf.len() > 4096 {
            let cut = self.buf.len() - 4096;
            let cut = (cut..self.buf.len()).find(|i| self.buf.is_char_boundary(*i)).unwrap_or(self.buf.len());
            self.buf.drain(..cut);
        }
        let view = clean(&self.buf);
        if !self.user_sent && USER_PROMPT.is_match(&view) {
            self.user_sent = true;
            self.buf.clear();
            return Some(Zeroizing::new(format!("{}\r", self.login.user).into_bytes()));
        }
        if !self.pass_sent && PASS_PROMPT.is_match(&view) {
            self.pass_sent = true;
            self.buf.clear();
            let mut v = self.login.password.as_bytes().to_vec();
            v.push(b'\r');
            return Some(Zeroizing::new(v));
        }
        None
    }
}

#[cfg(test)]
mod autologin_tests {
    use super::*;

    #[test]
    fn answers_each_prompt_only_once() {
        let mut a = ConsoleAutoLogin::new(CliLogin { user: "admin".into(), password: Zeroizing::new("pw".into()) });
        assert!(a.observe(b"\r\nWelcome\r\n").is_none());
        assert_eq!(a.observe(b"User Name:").unwrap().as_slice(), b"admin\r");
        assert!(a.observe(b"User Name:").is_none(), "pas de seconde réponse");
        assert_eq!(a.observe(b"\r\nPassword:").unwrap().as_slice(), b"pw\r");
        assert!(a.observe(b"\r\nPassword:").is_none(), "mot de passe envoyé une seule fois");
    }
}
