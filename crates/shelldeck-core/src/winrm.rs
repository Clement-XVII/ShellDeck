//! Exécution distante par WinRM (PowerShell Remoting).
//!
//! Plutôt que de réimplémenter WS-Management, ShellDeck s'appuie sur le client WinRM de
//! Windows : un `powershell.exe` local ouvre une session (`New-PSSession`, Kerberos/NTLM,
//! HTTP chiffré par le protocole d'authentification ou HTTPS) et y exécute un petit script
//! de relais. Ce relais lance la commande dans un processus enfant (même comportement
//! qu'en SSH : codes de retour, `exit N`, cmd.exe ou PowerShell) et renvoie sa sortie brute
//! en base64, décodée ici comme une sortie SSH.
//!
//! Le mot de passe et le script passent par l'entrée standard du processus local, jamais
//! par la ligne de commande. Les valeurs intégrées au script local sont encodées en base64.
//!
//! Protocole des lignes renvoyées par le processus local :
//! - `@@O@@<b64>` / `@@E@@<b64>` : octets de sortie standard / d'erreur de la commande ;
//! - `@@X@@<code>` : code de retour ; `@@T@@` : délai dépassé (processus distant tué) ;
//! - `@@S@@` : arrêt demandé ; `@@C@@<code>|<message>` : connexion impossible ;
//! - `@@F@@<message>` : échec de la session après connexion.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::ssh::exec::Interpreter;

/// Méthode d'authentification WinRM (paramètre `-Authentication` de PowerShell).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WinrmAuth {
    /// Kerberos, sinon NTLM (recommandé).
    #[default]
    Negotiate,
    Kerberos,
    /// Identifiants transmis tels quels : HTTPS obligatoire.
    Basic,
    /// Délégation des identifiants (double saut) : à activer sur le client et le serveur.
    Credssp,
}

impl WinrmAuth {
    fn ps(self) -> &'static str {
        match self {
            WinrmAuth::Negotiate => "Negotiate",
            WinrmAuth::Kerberos => "Kerberos",
            WinrmAuth::Basic => "Basic",
            WinrmAuth::Credssp => "Credssp",
        }
    }
}

/// Réglages WinRM d'un hôte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct WinrmOptions {
    /// HTTPS (port 5986 par défaut) au lieu de HTTP (5985).
    pub https: bool,
    pub auth: WinrmAuth,
    /// HTTPS : accepter un certificat non approuvé ou dont le nom ne correspond pas.
    pub skip_cert_check: bool,
    /// Point de terminaison (`-ConfigurationName`), ex. « PowerShell.7 » ; vide = défaut.
    pub configuration: String,
}

/// Cible WinRM prête à l'emploi (identifiants résolus depuis le coffre).
pub struct WinrmTarget {
    pub host_name: String,
    pub address: String,
    pub port: u16,
    pub options: WinrmOptions,
    /// Vide : compte Windows courant (authentification unique Kerberos/NTLM).
    pub username: String,
    pub password: Option<Zeroizing<String>>,
}

impl WinrmTarget {
    pub fn from_host(h: &crate::model::Host, vault: &crate::vault::Vault) -> Result<Self> {
        let username = h.username.clone().unwrap_or_default().trim().to_string();
        let password = crate::mass::vault_password(vault, h.password_id);
        if !username.is_empty() && password.is_none() && h.password_id.is_some() {
            return Err(CoreError::Invalid(format!("{} : mot de passe introuvable dans le coffre (coffre verrouillé ?)", h.name)));
        }
        if h.winrm.auth == WinrmAuth::Credssp && username.is_empty() {
            return Err(CoreError::Invalid(format!("{} : CredSSP nécessite un utilisateur et un mot de passe", h.name)));
        }
        Ok(WinrmTarget {
            host_name: h.name.clone(),
            address: h.address.trim().to_string(),
            port: h.effective_port(),
            options: h.winrm.clone(),
            username,
            password,
        })
    }
}

/// Opération demandée au processus local.
enum Mode<'a> {
    /// Ouverture de session seule (vérification des identifiants).
    Probe,
    Exec { interp: Interpreter, script: &'a str },
    Upload { local: &'a str, remote_dir: &'a str },
}

/// Script exécuté sur le poste distant : lance la commande dans un processus enfant et
/// renvoie sa sortie brute en base64, entrelacée (stdout/stderr) au fil de l'eau.
const REMOTE: &str = r#"param([string]$Src, [string]$Interp, [int]$Timeout)
$ProgressPreference = 'SilentlyContinue'
$file = $null
$sys = $env:SystemRoot
if ($Interp -eq 'raw') {
  $exe = "$sys\System32\cmd.exe"
  $argl = '/d /s /c "' + $Src + '"'
} else {
  if ($Interp -eq 'pwsh') {
    $c = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    if (-not $c) { '@@E@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("pwsh.exe (PowerShell 7) introuvable sur le poste`n")); '@@X@@127'; return }
    $exe = $c.Source
  } else { $exe = "$sys\System32\WindowsPowerShell\v1.0\powershell.exe" }
  $full = "`$ProgressPreference='SilentlyContinue'`ntry { [Console]::OutputEncoding=[Text.Encoding]::UTF8 } catch {}`n`$OutputEncoding=[Text.Encoding]::UTF8`nif (`$PSStyle) { `$PSStyle.OutputRendering='PlainText' }`n" + $Src + "`n"
  $b = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text '
  $e64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($full))
  if ($e64.Length -lt 30000) { $argl = $b + '-EncodedCommand ' + $e64 }
  else {
    $file = Join-Path $env:TEMP ('.shelldeck-' + [guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllText($file, $full, (New-Object Text.UTF8Encoding $true))
    $argl = $b + '-File "' + $file + '"'
  }
}
$p = New-Object Diagnostics.Process
$p.StartInfo = New-Object Diagnostics.ProcessStartInfo($exe, $argl)
$p.StartInfo.UseShellExecute = $false
$p.StartInfo.RedirectStandardOutput = $true
$p.StartInfo.RedirectStandardError = $true
$p.StartInfo.RedirectStandardInput = $true
$p.StartInfo.CreateNoWindow = $true
try {
  [void]$p.Start()
  $p.StandardInput.Close()
  $so = $p.StandardOutput.BaseStream; $se = $p.StandardError.BaseStream
  $bo = New-Object byte[] 32768; $be = New-Object byte[] 32768
  $to = $so.ReadAsync($bo, 0, $bo.Length); $te = $se.ReadAsync($be, 0, $be.Length)
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $timedOut = $false
  while ($to -or $te) {
    $ts = @(); if ($to) { $ts += $to }; if ($te) { $ts += $te }
    [void][Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]$ts, 500)
    if ($to -and $to.IsCompleted) {
      $n = 0; try { $n = $to.Result } catch {}
      if ($n -le 0) { $to = $null } else { '@@O@@' + [Convert]::ToBase64String($bo, 0, $n); $to = $so.ReadAsync($bo, 0, $bo.Length) }
    }
    if ($te -and $te.IsCompleted) {
      $n = 0; try { $n = $te.Result } catch {}
      if ($n -le 0) { $te = $null } else { '@@E@@' + [Convert]::ToBase64String($be, 0, $n); $te = $se.ReadAsync($be, 0, $be.Length) }
    }
    if ($Timeout -gt 0 -and $sw.Elapsed.TotalSeconds -gt $Timeout) { $timedOut = $true; break }
  }
  if ($timedOut) { '@@T@@' } else { $p.WaitForExit(); '@@X@@' + $p.ExitCode }
} catch {
  '@@E@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message + "`n")); '@@X@@255'
} finally {
  try { if (-not $p.HasExited) { & "$sys\System32\taskkill.exe" /T /F /PID $p.Id 2>&1 | Out-Null } } catch {}
  if ($file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}
"#;

fn b64(s: &str) -> String {
    B64.encode(s.as_bytes())
}

/// Script du processus local : ouverture de la session puis relais.
fn local_script(t: &WinrmTarget, mode: &str, timeout_secs: u64) -> String {
    let o = &t.options;
    format!(
        r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$in = New-Object IO.StreamReader([Console]::OpenStandardInput(), (New-Object Text.UTF8Encoding $false))
$out = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UTF8Encoding $false))
$out.AutoFlush = $true
function D([string]$s) {{ [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }}
function Say([string]$s) {{ $out.WriteLine($s) }}
function Flat([string]$s) {{ ($s -replace '\s+', ' ').Trim() }}
$pw = $in.ReadLine()
$a1 = D $in.ReadLine()
$a2 = D $in.ReadLine()
$p = @{{ ComputerName = (D '{addr}'); Port = {port}; Authentication = '{auth}' }}
if ({https}) {{ $p.UseSSL = $true }}
# Délais larges (VPN : latence, Kerberos lent) ; reprises WinRM sur erreur HTTP passagère.
$so = @{{ OpenTimeout = 60000; OperationTimeout = 0; IdleTimeout = 600000; MaxConnectionRetryCount = 10 }}
if ({skip}) {{ $so.SkipCACheck = $true; $so.SkipCNCheck = $true; $so.SkipRevocationCheck = $true }}
$p.SessionOption = New-PSSessionOption @so
$u = D '{user}'
if ($u) {{
  if ($pw) {{ $sec = ConvertTo-SecureString $pw -AsPlainText -Force }} else {{ $sec = New-Object Security.SecureString }}
  $p.Credential = New-Object System.Management.Automation.PSCredential($u, $sec)
}}
$pw = $null
$cfg = D '{cfg}'
if ($cfg) {{ $p.ConfigurationName = $cfg }}
try {{ $s = New-PSSession @p }} catch {{
  $e = $_.Exception; $code = 0
  if ($e -is [System.Management.Automation.Remoting.PSRemotingTransportException]) {{ $code = $e.ErrorCode }}
  Say ('@@C@@' + $code + '|' + (Flat $e.Message)); exit 3
}}
try {{
  switch ('{mode}') {{
    'probe' {{ Say '@@X@@0' }}
    'upload' {{ Copy-Item -LiteralPath $a1 -Destination $a2 -ToSession $s -Recurse -Force; Say '@@X@@0' }}
    default {{
      $job = Invoke-Command -Session $s -ScriptBlock ([ScriptBlock]::Create((D '{remote}'))) -ArgumentList $a1, $a2, {timeout} -AsJob
      $stop = $in.ReadLineAsync()
      $stopped = $false
      function Warn($w) {{ foreach ($x in @($w)) {{ if ($x) {{ Say ('@@E@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('WinRM : ' + (Flat ([string]$x)) + "`n"))) }} }} }}
      while ($true) {{
        $ev = $null; $wv = $null
        foreach ($o in @(Receive-Job $job -ErrorAction SilentlyContinue -ErrorVariable ev -WarningAction SilentlyContinue -WarningVariable wv)) {{ Say ([string]$o) }}
        foreach ($x in @($ev)) {{ if ($x) {{ Say ('@@E@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$x + "`n"))) }} }}
        # Avertissements de la session (reconnexion automatique après une coupure réseau…).
        Warn $wv
        if ($job.State -ne 'Running' -and $job.State -ne 'NotStarted') {{ break }}
        if ($stop.IsCompleted) {{ Stop-Job $job; $stopped = $true; break }}
        Start-Sleep -Milliseconds 100
      }}
      $wv = $null
      foreach ($o in @(Receive-Job $job -ErrorAction SilentlyContinue -WarningAction SilentlyContinue -WarningVariable wv)) {{ Say ([string]$o) }}
      Warn $wv
      if ($stopped) {{ Say '@@S@@' }}
      elseif ($job.State -eq 'Failed') {{
        $r = $job.ChildJobs[0].JobStateInfo.Reason
        Say ('@@F@@' + (Flat ($(if ($r) {{ $r.Message }} else {{ 'session interrompue' }}))))
      }}
      elseif ($job.State -ne 'Completed') {{
        # Session coupée (réseau, VPN) sans erreur explicite : état Disconnected, Stopped…
        Say ('@@F@@session interrompue (' + $job.State + ') : liaison réseau perdue avec le poste')
      }}
    }}
  }}
}} catch {{ Say ('@@F@@' + (Flat $_.Exception.Message)) }}
finally {{ Remove-PSSession $s -ErrorAction SilentlyContinue }}
"#,
        addr = b64(&t.address),
        port = t.port,
        auth = o.auth.ps(),
        https = if o.https { "$true" } else { "$false" },
        skip = if o.skip_cert_check { "$true" } else { "$false" },
        user = b64(&t.username),
        cfg = b64(o.configuration.trim()),
        mode = mode,
        remote = b64(REMOTE),
        timeout = timeout_secs,
    )
}

/// Erreur d'authentification (compte, mot de passe, droits) plutôt que réseau.
fn is_auth_error(code: i64, msg: &str) -> bool {
    let m = msg.to_lowercase();
    matches!(code, 5 | 1326 | 1327 | 1330 | 1331 | 1909 | -2147023570)
        || ["access is denied", "accès refusé", "logon failure", "user name or password", "nom d'utilisateur ou mot de passe", "mot de passe incorrect"]
            .iter()
            .any(|k| m.contains(k))
}

/// Conseil pour les échecs de connexion fréquents à travers un VPN (DNS du VPN, Kerberos
/// impossible sur une adresse IP, lien lent).
fn connect_hint(code: i64, msg: &str, address: &str, auth: WinrmAuth) -> Option<&'static str> {
    let m = msg.to_lowercase();
    let ip = address.parse::<std::net::IpAddr>().is_ok();
    if m.contains("trustedhosts") || code == -2144108316 {
        return Some("Kerberos impossible avec une adresse IP ou un nom hors domaine : indiquez le nom complet (FQDN) du poste, passez en HTTPS, ou ajoutez-le aux hôtes approuvés (TrustedHosts) de ce PC");
    }
    if auth == WinrmAuth::Kerberos && (ip || !address.contains('.')) {
        return Some("Kerberos exige le nom complet (FQDN) du poste, résolu par le DNS du VPN");
    }
    if m.contains("kerberos") || m.contains("spn") || code == -2146893022 {
        return Some("Kerberos : utilisez le nom complet (FQDN) du poste et vérifiez que le contrôleur de domaine est joignable par le VPN");
    }
    if m.contains("timed out") || m.contains("délai") || m.contains("timeout") {
        return Some("délai dépassé : lien lent ou VPN coupé, réessayez");
    }
    if code == -2144108526 || m.contains("cannot complete the operation") || m.contains("impossible de terminer l'opération") {
        return Some(if ip {
            "poste injoignable : vérifiez que le VPN est connecté et que le port WinRM (5985/5986) est autorisé"
        } else {
            "poste injoignable ou nom non résolu : sur un VPN, essayez le nom complet (FQDN) ou l'adresse IP, et vérifiez que le port WinRM (5985/5986) est autorisé"
        });
    }
    None
}

/// Ligne du protocole de relais.
#[derive(Debug, PartialEq)]
enum Line {
    Out(Vec<u8>, bool),
    Exit(u32),
    Timeout,
    Stopped,
    Connect(i64, String),
    Failed(String),
    Text(String),
}

fn parse_line(l: &str) -> Line {
    let l = l.trim_end_matches(['\r', '\n']);
    let dec = |s: &str| B64.decode(s.trim()).unwrap_or_else(|_| s.as_bytes().to_vec());
    if let Some(r) = l.strip_prefix("@@O@@") {
        Line::Out(dec(r), false)
    } else if let Some(r) = l.strip_prefix("@@E@@") {
        Line::Out(dec(r), true)
    } else if let Some(r) = l.strip_prefix("@@X@@") {
        Line::Exit(r.trim().parse::<i64>().map(|c| c as u32).unwrap_or(1))
    } else if l.starts_with("@@T@@") {
        Line::Timeout
    } else if l.starts_with("@@S@@") {
        Line::Stopped
    } else if let Some(r) = l.strip_prefix("@@C@@") {
        let (code, msg) = r.split_once('|').unwrap_or(("0", r));
        Line::Connect(code.trim().parse().unwrap_or(0), msg.trim().to_string())
    } else if let Some(r) = l.strip_prefix("@@F@@") {
        Line::Failed(r.trim().to_string())
    } else {
        Line::Text(l.to_string())
    }
}

fn local_powershell() -> &'static str {
    if cfg!(windows) {
        "powershell.exe"
    } else {
        "pwsh"
    }
}

async fn run_mode(
    t: &WinrmTarget,
    mode: Mode<'_>,
    timeout: Duration,
    cancel: Option<Arc<tokio::sync::Notify>>,
    mut on_out: impl FnMut(&[u8], bool) + Send,
) -> Result<Option<u32>> {
    if t.address.is_empty() {
        return Err(CoreError::Invalid(format!("{} : adresse vide", t.host_name)));
    }
    let (name, a1, a2) = match &mode {
        Mode::Probe => ("probe", String::new(), String::new()),
        Mode::Exec { interp, script } => (
            "exec",
            script.to_string(),
            match interp {
                Interpreter::Raw => "raw",
                Interpreter::Pwsh => "pwsh",
                Interpreter::Powershell => "powershell",
            }
            .to_string(),
        ),
        Mode::Upload { local, remote_dir } => ("upload", local.to_string(), remote_dir.to_string()),
    };
    let secs = timeout.as_secs().max(5);
    let mut cmd = tokio::process::Command::new(local_powershell());
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(crate::ssh::exec::encode_ps(&local_script(t, name, secs)))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Other(format!("WinRM : lancement de {} impossible : {e}", local_powershell())))?;
    let mut stdin = child.stdin.take();
    if let Some(w) = stdin.as_mut() {
        let mut head = Zeroizing::new(String::new());
        head.push_str(t.password.as_deref().map(|s| s.as_str()).unwrap_or(""));
        head.push('\n');
        head.push_str(&b64(&a1));
        head.push('\n');
        head.push_str(&b64(&a2));
        head.push('\n');
        w.write_all(head.as_bytes()).await?;
        w.flush().await?;
    }
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let mut stderr = child.stderr.take().expect("stderr");
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut buf).await;
        buf
    });

    let mut exit = None;
    let mut timed_out = false;
    let mut stopped = false;
    let mut connect: Option<(i64, String)> = None;
    let mut failed: Option<String> = None;
    let mut text = String::new();
    let cancel_wait = async {
        match &cancel {
            Some(n) => n.notified().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(cancel_wait);
    // Marge locale : le délai réel est appliqué côté poste (le processus distant y est tué).
    let deadline = tokio::time::sleep(timeout + Duration::from_secs(90));
    tokio::pin!(deadline);
    let mut cancelled_at: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            l = lines.next_line() => match l {
                Ok(Some(l)) => match parse_line(&l) {
                    Line::Out(b, e) => on_out(&b, e),
                    Line::Exit(c) => exit = Some(c),
                    Line::Timeout => timed_out = true,
                    Line::Stopped => stopped = true,
                    Line::Connect(c, m) => connect = Some((c, m)),
                    Line::Failed(m) => failed = Some(m),
                    Line::Text(s) => if text.len() < 8192 { text.push_str(&s); text.push('\n'); },
                },
                _ => break,
            },
            _ = &mut cancel_wait, if cancelled_at.is_none() => {
                // Fermeture de l'entrée standard : le relais arrête proprement la commande distante.
                stdin = None;
                cancelled_at = Some(tokio::time::Instant::now());
            }
            _ = &mut deadline => {
                let _ = child.kill().await;
                return Err(CoreError::Other(format!("WinRM : délai d'exécution dépassé ({} s)", timeout.as_secs())));
            }
            _ = tokio::time::sleep(Duration::from_secs(1)), if cancelled_at.is_some_and(|c| c.elapsed() > Duration::from_secs(15)) => {
                let _ = child.kill().await;
                break;
            }
        }
    }
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    let err_text = crate::textdec::decode(&err_task.await.unwrap_or_default());

    if let Some((code, msg)) = connect {
        if is_auth_error(code, &msg) {
            return Err(CoreError::AuthFailed { host: t.host_name.clone(), tried: vec![format!("WinRM {} : {msg}", t.options.auth.ps())] });
        }
        let hint = connect_hint(code, &msg, &t.address, t.options.auth).map(|h| format!(" — {h}")).unwrap_or_default();
        return Err(CoreError::Connect(format!("WinRM {}:{} : {msg}{hint}", t.address, t.port)));
    }
    if timed_out {
        return Err(CoreError::Other(format!("délai d'exécution dépassé ({} s) : processus distant arrêté", timeout.as_secs())));
    }
    if stopped || cancelled_at.is_some() {
        return Ok(exit);
    }
    if let Some(m) = failed {
        return Err(CoreError::Other(format!("WinRM : {m}")));
    }
    if exit.is_none() {
        let detail = [text.trim(), err_text.trim()].into_iter().find(|s| !s.is_empty()).unwrap_or("aucune réponse du relais");
        return Err(CoreError::Other(format!("WinRM : {}", detail.lines().take(6).collect::<Vec<_>>().join(" "))));
    }
    Ok(exit)
}

/// Vérifie que la session s'ouvre (identifiants, réseau, configuration WinRM du poste).
pub async fn probe(t: &WinrmTarget) -> Result<()> {
    run_mode(t, Mode::Probe, Duration::from_secs(60), None, |_, _| {}).await.map(|_| ())
}

/// Exécute un script (ou une commande cmd.exe pour `Raw`) ; sortie brute au fil de l'eau.
/// `cancel` : arrêt propre de la commande distante (supervision).
pub async fn run_script(
    t: &WinrmTarget,
    interp: Interpreter,
    script: &str,
    timeout: Duration,
    cancel: Option<Arc<tokio::sync::Notify>>,
    on_out: impl FnMut(&[u8], bool) + Send,
) -> Result<Option<u32>> {
    run_mode(t, Mode::Exec { interp, script }, timeout, cancel, on_out).await
}

/// Copie un fichier ou un dossier local vers le poste (`Copy-Item -ToSession`).
pub async fn upload(t: &WinrmTarget, local: &str, remote_dir: &str) -> Result<()> {
    if !std::path::Path::new(local).exists() {
        return Err(CoreError::NotFound(local.to_string()));
    }
    match run_mode(t, Mode::Upload { local, remote_dir }, Duration::from_secs(6 * 3600), None, |_, _| {}).await? {
        Some(0) => Ok(()),
        c => Err(CoreError::Other(format!("WinRM : copie interrompue (code {c:?})"))),
    }
}

/// Script de la console interactive (`Enter-PSSession`). Le mot de passe éventuel est lu
/// masqué en première ligne du terminal (tapé par ShellDeck), jamais sur la ligne de commande.
pub fn interactive_script(t: &WinrmTarget) -> String {
    let o = &t.options;
    format!(
        r#"$ProgressPreference = 'SilentlyContinue'
function D([string]$s) {{ [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }}
$p = @{{ ComputerName = (D '{addr}'); Port = {port}; Authentication = '{auth}' }}
$u = D '{user}'
if ($u) {{
  {read}
  $p.Credential = New-Object System.Management.Automation.PSCredential($u, $sec)
  $sec = $null
}}
if ({https}) {{ $p.UseSSL = $true }}
if ({skip}) {{ $p.SessionOption = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck }}
$cfg = D '{cfg}'
if ($cfg) {{ $p.ConfigurationName = $cfg }}
Clear-Host
Write-Host ('WinRM : connexion à ' + $p.ComputerName + ':' + $p.Port + '…') -ForegroundColor DarkGray
try {{ $s = New-PSSession @p -ErrorAction Stop }} catch {{ Write-Host ('✖ ' + $_.Exception.Message) -ForegroundColor Red; return }}
Enter-PSSession -Session $s
"#,
        addr = b64(&t.address),
        port = t.port,
        auth = o.auth.ps(),
        user = b64(&t.username),
        read = if t.password.is_some() {
            "$sec = Read-Host -AsSecureString"
        } else {
            "$sec = Read-Host ('Mot de passe de ' + $u) -AsSecureString"
        },
        https = if o.https { "$true" } else { "$false" },
        skip = if o.skip_cert_check { "$true" } else { "$false" },
        cfg = b64(o.configuration.trim()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(addr: &str, user: &str) -> WinrmTarget {
        WinrmTarget {
            host_name: "t".into(),
            address: addr.into(),
            port: 5985,
            options: WinrmOptions::default(),
            username: user.into(),
            password: Some(Zeroizing::new("p'w;\"d".into())),
        }
    }

    #[test]
    fn values_are_embedded_without_injection() {
        let t = target("srv01'; calc #", "DOM\\adm'; calc");
        for s in [local_script(&t, "exec", 60), interactive_script(&t)] {
            assert!(!s.contains("calc"), "valeurs encodées, jamais interprétées");
            assert!(!s.contains("p'w"), "le mot de passe ne figure jamais dans le script");
        }
    }

    #[test]
    fn relay_lines_are_parsed() {
        assert_eq!(parse_line("@@O@@aMOpCg=="), Line::Out("hé\n".as_bytes().to_vec(), false));
        assert_eq!(parse_line("@@E@@eA==\r"), Line::Out(b"x".to_vec(), true));
        assert_eq!(parse_line("@@X@@-1"), Line::Exit(u32::MAX));
        assert_eq!(parse_line("@@X@@3"), Line::Exit(3));
        assert_eq!(parse_line("@@C@@5|Access is denied."), Line::Connect(5, "Access is denied.".into()));
        assert_eq!(parse_line("@@T@@"), Line::Timeout);
        assert_eq!(parse_line("bonjour"), Line::Text("bonjour".into()));
    }

    #[test]
    fn vpn_connection_hints() {
        let h = |code, msg: &str, addr: &str, auth| connect_hint(code, msg, addr, auth).unwrap_or("");
        assert!(h(0, "... add the destination computer to the TrustedHosts configuration ...", "10.8.0.5", WinrmAuth::Negotiate).contains("FQDN"));
        assert!(h(0, "x", "pc01", WinrmAuth::Kerberos).contains("FQDN"));
        assert!(h(0, "x", "pc01.corp.lan", WinrmAuth::Kerberos).is_empty());
        assert!(h(-2144108526, "WinRM cannot complete the operation.", "10.8.0.5", WinrmAuth::Negotiate).contains("VPN"));
        assert!(h(0, "The operation timed out", "pc01.corp.lan", WinrmAuth::Negotiate).contains("délai"));
        // Les conseils Kerberos ou TrustedHosts ne déclenchent pas de nouvelle tentative inutile.
        let e = |m: &str| CoreError::Connect(format!("WinRM x:5985 : y — {m}"));
        assert!(!crate::livestats::is_transient(&e(h(0, "TrustedHosts", "10.0.0.1", WinrmAuth::Negotiate))));
        assert!(crate::livestats::is_transient(&e(h(-2144108526, "", "pc01", WinrmAuth::Negotiate))));
    }

    #[test]
    fn auth_errors_are_recognised() {
        assert!(is_auth_error(5, "Accès refusé."));
        assert!(is_auth_error(0, "The user name or password is incorrect."));
        assert!(!is_auth_error(-2144108526, "WinRM cannot complete the operation. Verify that the specified computer name is valid"));
    }

    /// Le relais distant, exécuté localement : sortie, erreurs, code de retour, cmd.exe.
    #[cfg(windows)]
    #[tokio::test]
    async fn remote_relay_runs_locally() {
        async fn relay(src: &str, interp: &str) -> (String, String, Option<u32>) {
            let script = format!(
                "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))) ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))) '{interp}' 60",
                b64(REMOTE)
            );
            let mut out = tokio::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::ssh::exec::encode_ps(&script)])
                .creation_flags(0x0800_0000)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut w = out.stdin.take().unwrap();
            w.write_all(format!("{}\n", b64(src)).as_bytes()).await.unwrap();
            drop(w);
            let out = out.wait_with_output().await.unwrap();
            let (mut o, mut e, mut x) = (Vec::new(), Vec::new(), None);
            for l in String::from_utf8_lossy(&out.stdout).lines() {
                match parse_line(l) {
                    Line::Out(b, false) => o.extend(b),
                    Line::Out(b, true) => e.extend(b),
                    Line::Exit(c) => x = Some(c),
                    _ => {}
                }
            }
            (crate::textdec::decode(&o), crate::textdec::decode(&e), x)
        }
        let (o, e, x) = relay("Write-Output 'Accès été'; [Console]::Error.WriteLine('oups'); exit 4", "powershell").await;
        assert!(o.contains("Accès été"), "{o:?}");
        assert!(e.contains("oups"), "{e:?}");
        assert_eq!(x, Some(4));
        let (o, _, x) = relay("echo un & echo \"deux trois\"", "raw").await;
        assert!(o.contains("un") && o.contains("\"deux trois\""), "{o:?}");
        assert_eq!(x, Some(0));
        let big = format!("$x = '{}'\n'long ok'", "a".repeat(40_000));
        let (o, _, x) = relay(&big, "powershell").await;
        assert!(o.contains("long ok"), "{o:?}");
        assert_eq!(x, Some(0));
    }

    /// Poste injoignable : erreur de connexion lisible (pas d'erreur d'authentification).
    #[cfg(windows)]
    #[tokio::test]
    async fn unreachable_host_is_a_connection_error() {
        let mut t = target("127.0.0.1", "");
        t.port = 1;
        t.password = None;
        let e = probe(&t).await.unwrap_err();
        assert!(!matches!(e, CoreError::AuthFailed { .. }), "{e}");
        assert!(e.to_string().contains("WinRM"), "{e}");
        eprintln!("message : {e}");
    }
}
