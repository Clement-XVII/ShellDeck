//! Déclenchement et suivi de Windows Update sur un poste distant.
//!
//! L'API COM Windows Update refuse le téléchargement/l'installation depuis une session
//! réseau (SSH, WinRM) : le travail est donc confié à une tâche planifiée exécutée en
//! SYSTEM, qui écrit son état dans `%ProgramData%\ShellDeck\wu-status.json`.
//! Le client relit ce fichier périodiquement.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::error::{CoreError, Result};
use crate::remote::Remote;
use crate::ssh::exec::Interpreter;

const WORKER: &str = r#"param([string]$Mode = 'search', [string]$Reboot = 'no')
$statusPath = Join-Path $env:ProgramData 'ShellDeck\wu-status.json'
function Write-State($o) {
  $o.time = (Get-Date).ToString('o')
  ($o | ConvertTo-Json -Depth 4 -Compress) | Set-Content -Path $statusPath -Encoding UTF8
}
try {
  Write-State @{ state = 'searching'; mode = $Mode }
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'ShellDeck'
  $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $list = @()
  foreach ($u in $result.Updates) {
    $list += [ordered]@{ title = $u.Title; kb = ($u.KBArticleIDs -join ','); size = [int64]$u.MaxDownloadSize }
  }
  $pendingReboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
  if ($Mode -ne 'install' -or $result.Updates.Count -eq 0) {
    Write-State @{ state = 'done'; mode = $Mode; found = $list.Count; updates = $list; installed = 0; rebootRequired = $pendingReboot }
    exit 0
  }
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $result.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
  Write-State @{ state = 'downloading'; mode = $Mode; found = $list.Count; updates = $list }
  $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; $dres = $dl.Download()
  Write-State @{ state = 'installing'; mode = $Mode; found = $list.Count; updates = $list; downloadCode = [int]$dres.ResultCode }
  $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll; $res = $inst.Install()
  $ok = 0; $failed = @()
  for ($k = 0; $k -lt $coll.Count; $k++) {
    $r = $res.GetUpdateResult($k)
    if ($r.ResultCode -eq 2) { $ok++ } else { $failed += [ordered]@{ title = $coll.Item($k).Title; code = [int]$r.ResultCode; hresult = ('0x{0:X8}' -f $r.HResult) } }
  }
  Write-State @{ state = 'done'; mode = $Mode; found = $list.Count; updates = $list; installed = $ok; failed = $failed; resultCode = [int]$res.ResultCode; rebootRequired = [bool]$res.RebootRequired }
  if ($res.RebootRequired -and $Reboot -eq 'yes') {
    shutdown.exe /r /t 120 /c "Redemarrage planifie par ShellDeck (mises a jour Windows)"
  }
} catch {
  Write-State @{ state = 'error'; mode = $Mode; error = $_.Exception.Message }
}
"#;

const LAUNCHER: &str = r#"$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'ShellDeck'
$sys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$adm = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
# Le script est exécuté par une tâche SYSTEM : son dossier ne doit être modifiable que par
# SYSTEM et les Administrateurs (sinon un utilisateur standard pourrait le remplacer).
function Test-SafeDir([string]$d) {
  $item = Get-Item -LiteralPath $d -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return 'le dossier est un lien (point de réanalyse)' }
  $acl = Get-Acl -LiteralPath $d
  try { $owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { return "propriétaire inconnu ($($acl.Owner))" }
  if ($owner -ne $sys -and $owner -ne $adm) { return "propriétaire $($acl.Owner) (attendu : SYSTEM ou Administrateurs)" }
  $write = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
  foreach ($r in $acl.Access) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) } catch { return "droit accordé à un compte inconnu ($($r.IdentityReference))" }
    if ($sid -eq $sys -or $sid -eq $adm) { continue }
    if (($r.FileSystemRights -band $write) -ne 0) { return "droit d'écriture accordé à $($r.IdentityReference)" }
  }
  return $null
}
if (Test-Path -LiteralPath $dir) {
  $why = Test-SafeDir $dir
  if ($why) { "UNSAFE_DIR: $dir : $why"; exit 3 }
} else {
  New-Item -ItemType Directory -Path $dir | Out-Null
  & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  & icacls.exe $dir /setowner '*S-1-5-32-544' | Out-Null
  $why = Test-SafeDir $dir
  if ($why) { "UNSAFE_DIR: $dir : $why"; exit 3 }
}
$task = Get-ScheduledTask -TaskName 'ShellDeck-WindowsUpdate' -ErrorAction SilentlyContinue
if ($task -and $task.State -eq 'Running') { 'ALREADY_RUNNING'; exit 0 }
$worker = Join-Path $dir 'wu-worker.ps1'
$code = @'
__WORKER__
'@
if (Test-Path -LiteralPath $worker) { Remove-Item -LiteralPath $worker -Force }
$enc = New-Object System.Text.UTF8Encoding $true
[IO.File]::WriteAllText($worker, $code, $enc)
$sha = [Security.Cryptography.SHA256]::Create()
$expected = [BitConverter]::ToString($sha.ComputeHash($enc.GetPreamble() + $enc.GetBytes($code))).Replace('-', '')
(@{ state = 'queued'; time = (Get-Date).ToString('o') } | ConvertTo-Json -Compress) | Set-Content -Path (Join-Path $dir 'wu-status.json') -Encoding UTF8
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$worker`" -Mode __MODE__ -Reboot __REBOOT__"
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'ShellDeck-WindowsUpdate' -Action $action -Principal $principal -Settings $settings -Force | Out-Null
# Vérification d'intégrité juste avant le lancement.
if ((Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ne $expected) { 'WORKER_TAMPERED'; exit 4 }
Start-ScheduledTask -TaskName 'ShellDeck-WindowsUpdate'
'STARTED'
"#;

/// État écrit par la tâche + état de la tâche planifiée (pour détecter une tâche jamais
/// démarrée ou arrêtée sans avoir écrit de résultat).
const POLL: &str = r#"$p = Join-Path $env:ProgramData 'ShellDeck\wu-status.json'
$s = if (Test-Path $p) { Get-Content -Path $p -Raw } else { '{}' }
$t = Get-ScheduledTask -TaskName 'ShellDeck-WindowsUpdate' -ErrorAction SilentlyContinue
$i = if ($t) { Get-ScheduledTaskInfo -TaskName 'ShellDeck-WindowsUpdate' -ErrorAction SilentlyContinue }
$s
'@@TASK@@' + $(if ($t) { [string]$t.State } else { 'Absent' }) + '|' + $(if ($i) { [string]$i.LastTaskResult } else { '' })"#;

/// Installation demandée mais au moins une mise à jour non installée (ou résultat global en échec).
pub fn install_failed(v: &Value) -> bool {
    if v.get("mode").and_then(Value::as_str) != Some("install") {
        return false;
    }
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let failed = v.get("failed").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    // ResultCode : 2 = réussi, 3 = réussi avec erreurs, 4 = échec, 5 = abandon.
    let code_bad = v.get("resultCode").and_then(Value::as_u64).is_some_and(|c| c != 2);
    failed || code_bad || n("installed") < n("found")
}

/// Sépare la sortie du suivi : (état JSON, état de la tâche, dernier code de la tâche).
fn split_poll(raw: &str) -> (Value, String, String) {
    let (json, task) = raw.split_once("@@TASK@@").unwrap_or((raw, ""));
    let task = task.trim();
    let (state, code) = task.split_once('|').unwrap_or((task, ""));
    (parse_status(json), state.trim().to_string(), code.trim().to_string())
}

pub fn launcher_script(install: bool, reboot: bool) -> String {
    LAUNCHER
        .replace("__WORKER__", WORKER)
        .replace("__MODE__", if install { "install" } else { "search" })
        .replace("__REBOOT__", if reboot { "yes" } else { "no" })
}

fn parse_status(raw: &str) -> Value {
    let raw = raw.trim().trim_start_matches('\u{feff}');
    // La sortie peut contenir des lignes parasites : on isole l'objet JSON.
    let json = match (raw.find('{'), raw.rfind('}')) {
        (Some(a), Some(b)) if b >= a => &raw[a..=b],
        _ => "{}",
    };
    serde_json::from_str(json).unwrap_or(Value::Null)
}

/// Lance la recherche (ou l'installation) et suit l'état jusqu'à la fin.
/// `on_status` reçoit chaque nouvel état (`state` = queued|searching|downloading|installing|done|error).
pub async fn run(
    remote: Remote<'_>,
    install: bool,
    reboot: bool,
    mut on_status: impl FnMut(Value) + Send,
    mut on_log: impl FnMut(String) + Send,
) -> Result<Value> {
    let mut out = Vec::new();
    let code = remote.run_script(
        Interpreter::Powershell,
        &launcher_script(install, reboot),
        Duration::from_secs(90),
        |b, _| out.extend_from_slice(b),
    )
    .await?;
    let text = String::from_utf8_lossy(&out).trim().to_string();
    if let Some(line) = text.lines().find(|l| l.starts_with("UNSAFE_DIR:")) {
        return Err(CoreError::Other(format!(
            "Windows Update annulé par sécurité : {}. Ce dossier doit appartenir à SYSTEM ou aux Administrateurs et n'être modifiable que par eux \
             (un dossier créé par un utilisateur standard, ou par une ancienne version de ShellDeck, permettrait d'exécuter du code en SYSTEM). \
             Supprimez-le ou corrigez ses droits sur le poste, puis relancez.",
            line.trim_start_matches("UNSAFE_DIR:").trim()
        )));
    }
    if text.contains("WORKER_TAMPERED") {
        return Err(CoreError::Other(
            "Windows Update annulé : le script a été modifié entre son écriture et son lancement (intégrité SHA-256).".into(),
        ));
    }
    if !text.contains("STARTED") && !text.contains("ALREADY_RUNNING") {
        return Err(CoreError::Other(format!(
            "démarrage de la tâche Windows Update impossible (code {:?}) : {}",
            code,
            text.chars().take(600).collect::<String>()
        )));
    }
    on_log(if text.contains("ALREADY_RUNNING") {
        "Une tâche Windows Update ShellDeck est déjà en cours : suivi de celle-ci.".into()
    } else {
        "Tâche planifiée « ShellDeck-WindowsUpdate » démarrée (compte SYSTEM).".into()
    });

    let started = Instant::now();
    let mut last_state = String::new();
    // Tâche non active alors que l'état n'est pas final : tolérance de quelques relevés.
    let mut idle_polls = 0u32;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut buf = Vec::new();
        remote.run_script(Interpreter::Powershell, POLL, Duration::from_secs(30), |b, err| {
            if !err {
                buf.extend_from_slice(b)
            }
        })
        .await?;
        let (status, task_state, task_code) = split_poll(&crate::textdec::decode(&buf));
        let state = status.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        if state != last_state {
            on_status(status.clone());
            last_state = state.clone();
        }
        match state.as_str() {
            "done" => return Ok(status),
            "error" => {
                return Err(CoreError::Other(
                    status.get("error").and_then(Value::as_str).unwrap_or("erreur inconnue").to_string(),
                ))
            }
            _ => {}
        }
        // Tâche qui ne tourne pas (jamais démarrée, tuée, plantée) alors que l'état n'est pas final.
        if task_state != "Running" {
            idle_polls += 1;
            if idle_polls >= 6 {
                let why = match (task_state.as_str(), state.as_str()) {
                    ("Absent", _) => "la tâche planifiée « ShellDeck-WindowsUpdate » a disparu".to_string(),
                    (_, "queued") | (_, "") => format!("la tâche planifiée n'a pas démarré (état {task_state}, code {task_code})"),
                    _ => format!("la tâche s'est arrêtée sans terminer (étape « {state} », état {task_state}, code {task_code})"),
                };
                return Err(CoreError::Other(why));
            }
        } else {
            idle_polls = 0;
        }
        if started.elapsed() > Duration::from_secs(4 * 3600) {
            return Err(CoreError::Other("suivi interrompu après 4 h sans fin de tâche".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_checks_folder_owner_and_acl() {
        let s = launcher_script(false, false);
        // Vérification du propriétaire et des droits d'écriture avant toute écriture.
        let check = s.find("Test-SafeDir $dir").unwrap();
        let write = s.find("WriteAllText").unwrap();
        assert!(check < write);
        assert!(s.contains("S-1-5-18") && s.contains("S-1-5-32-544"));
        assert!(s.contains("icacls.exe $dir /inheritance:r /grant:r"));
        assert!(s.contains("UNSAFE_DIR"));
        // Contrôle d'intégrité juste avant le lancement de la tâche.
        let hash = s.find("Get-FileHash").unwrap();
        let start = s.find("Start-ScheduledTask").unwrap();
        assert!(hash < start);
    }

    #[test]
    fn launcher_embeds_worker_safely() {
        let s = launcher_script(true, false);
        assert!(s.contains("-Mode install -Reboot no"));
        assert!(!WORKER.contains("'@"), "le script embarqué casserait la here-string");
        assert!(s.contains("Microsoft.Update.Session"));
    }

    #[test]
    fn install_failures_are_detected() {
        let ok: Value = serde_json::from_str(r#"{"mode":"install","found":2,"installed":2,"resultCode":2,"failed":[]}"#).unwrap();
        assert!(!install_failed(&ok));
        let partial: Value = serde_json::from_str(r#"{"mode":"install","found":2,"installed":1,"resultCode":3}"#).unwrap();
        assert!(install_failed(&partial));
        let search: Value = serde_json::from_str(r#"{"mode":"search","found":5,"installed":0}"#).unwrap();
        assert!(!install_failed(&search));
        let (v, st, code) = split_poll("{\"state\":\"queued\"}\r\n@@TASK@@Ready|267011\r\n");
        assert_eq!((v["state"].as_str(), st.as_str(), code.as_str()), (Some("queued"), "Ready", "267011"));
    }

    #[test]
    fn parses_status_with_bom_and_noise() {
        let v = parse_status("\u{feff}junk\r\n{\"state\":\"done\",\"found\":3,\"rebootRequired\":true}\r\n");
        assert_eq!(v["state"], "done");
        assert_eq!(v["found"], 3);
    }
}
