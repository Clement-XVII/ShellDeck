//! Découverte du parc depuis Active Directory (ADSI, sans module RSAT).
//!
//! Le même script sert en local (poste de l'administrateur, avec ou sans identifiants
//! explicites) et à distance via SSH sur un contrôleur de domaine. Le mot de passe éventuel
//! est lu sur l'entrée standard, jamais placé dans la ligne de commande.

use base64::Engine;

use crate::error::{CoreError, Result};

/// Chaîne PowerShell sans échappement (UTF-8 en base64).
pub(crate) fn ps_str(s: &str) -> String {
    format!(
        "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))",
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    )
}

/// Script de lecture des ordinateurs de l'annuaire. Sortie : `@@SD@@<json base64>`.
/// `with_credentials` : l'utilisateur est passé ici, le mot de passe sur l'entrée standard.
pub fn script(server: &str, base: &str, user: Option<&str>) -> String {
    let body = r#"$ErrorActionPreference = 'Stop'
$pw = $null
if ($user) { $pw = [Console]::In.ReadLine() }
function New-Entry($path) {
  if ($user) { New-Object DirectoryServices.DirectoryEntry($path, $user, $pw) } else { New-Object DirectoryServices.DirectoryEntry($path) }
}
$prefix = if ($server) { "LDAP://$server/" } else { 'LDAP://' }
$rootDse = New-Entry ($prefix + 'RootDSE')
# Liaison immédiate : l'erreur réelle (serveur injoignable, identifiants refusés) remonte ici.
$rootDse.RefreshCache()
$nc = [string]$rootDse.Properties['defaultNamingContext'].Value
if (-not $nc) { throw "annuaire injoignable (aucun contexte de nommage)" }
$searchBase = if ($base) { $base } else { $nc }
$domain = (($nc -split ',') | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
$ds = New-Object DirectoryServices.DirectorySearcher((New-Entry ($prefix + $searchBase)), '(objectCategory=computer)')
$ds.PageSize = 1000
foreach ($p in 'name','dnshostname','operatingsystem','operatingsystemversion','distinguishedname','description','lastlogontimestamp','useraccountcontrol','managedby') { [void]$ds.PropertiesToLoad.Add($p) }
$out = New-Object System.Collections.ArrayList
foreach ($r in $ds.FindAll()) {
  $g = { param($k) if ($r.Properties[$k].Count) { $r.Properties[$k][0] } else { $null } }
  $dn = [string](& $g 'distinguishedname')
  $ou = @(($dn -split '(?<!\\),') | Where-Object { $_ -match '^(OU|CN)=' } | Select-Object -Skip 1 | ForEach-Object { ($_ -replace '^(OU|CN)=', '') -replace '\\,', ',' })
  [array]::Reverse($ou)
  $ll = & $g 'lastlogontimestamp'
  $uac = [int](& $g 'useraccountcontrol')
  [void]$out.Add([ordered]@{
    name = [string](& $g 'name'); dns = [string](& $g 'dnshostname'); os = [string](& $g 'operatingsystem')
    osVersion = [string](& $g 'operatingsystemversion'); ou = ($ou -join '/'); description = [string](& $g 'description')
    lastLogon = $(if ($ll) { [DateTime]::FromFileTimeUtc([int64]$ll).ToString('o') } else { $null })
    disabled = [bool]($uac -band 2); managedBy = [string](& $g 'managedby')
  })
}
$json = ConvertTo-Json -InputObject ([ordered]@{ domain = $domain; base = $searchBase; computers = @($out) }) -Depth 4 -Compress
'@@SD@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
"#;
    format!(
        "$server = {}\n$base = {}\n$user = {}\ntry {{\n{body}\n}} catch {{ $x = $_.Exception; while ($x.InnerException) {{ $x = $x.InnerException }}; '@@ERR@@' + $x.Message.Trim() }}\n",
        ps_str(server.trim()),
        ps_str(base.trim()),
        ps_str(user.unwrap_or("").trim())
    )
}

/// Encodage attendu par `powershell.exe -EncodedCommand` (UTF-16LE en base64).
pub fn encode_command(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

/// Exécute un script PowerShell sur ce poste ; `secret` est écrit sur l'entrée standard (une ligne).
pub(crate) async fn run_local_ps(script: &str, secret: Option<&str>, timeout_secs: u64, what: &str) -> Result<std::process::Output> {
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand"])
        .arg(encode_command(&format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8\n{script}")))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // Pas de fenêtre console furtive.
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| CoreError::Other(format!("powershell.exe : {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut line = zeroize::Zeroizing::new(secret.unwrap_or("").to_string());
        line.push('\n');
        stdin.write_all(line.as_bytes()).await?;
    }
    tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| CoreError::Other(format!("{what} : délai dépassé ({timeout_secs} s)")))?
        .map_err(Into::into)
}

/// Exécute la lecture sur ce poste (Windows). Renvoie la sortie brute (marqueur `@@SD@@`).
pub async fn query_local(server: &str, base: &str, user: Option<&str>, password: Option<&str>) -> Result<String> {
    if !cfg!(windows) {
        return Err(CoreError::Invalid("la lecture locale de l'annuaire nécessite Windows : passez par un hôte SSH".into()));
    }
    let out = run_local_ps(&script(server, base, user), password, 120, "lecture de l'annuaire").await?;
    let stdout = crate::textdec::decode(&out.stdout);
    if let Some(msg) = stdout.split("@@ERR@@").nth(1) {
        return Err(CoreError::Other(format!("lecture de l'annuaire impossible : {}", msg.trim())));
    }
    if !stdout.contains("@@SD@@") {
        let err = crate::textdec::decode(&out.stderr);
        let msg = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("aucune réponse").trim().to_string();
        return Err(CoreError::Other(format!("lecture de l'annuaire impossible : {msg}")));
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_embeds_values_without_injection() {
        let s = script("dc01.exemple.local'; calc", "OU=Postes,DC=exemple,DC=local", Some("EXEMPLE\\admin"));
        assert!(!s.contains("calc"), "valeurs encodées, jamais interprétées");
        assert!(s.contains("FromBase64String"));
        assert!(s.contains("[Console]::In.ReadLine()"), "mot de passe lu sur l'entrée standard");
    }

    #[test]
    fn encoded_command_is_utf16le() {
        let e = encode_command("A");
        assert_eq!(e, base64::engine::general_purpose::STANDARD.encode([0x41u8, 0]));
    }
}
