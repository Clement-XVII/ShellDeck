//! Mot de passe administrateur local géré par LAPS, lu dans l'annuaire depuis ce poste.
//!
//! - Windows LAPS (module `LAPS` de Windows) : `Get-LapsADPassword`, qui gère aussi les mots de
//!   passe chiffrés (le compte doit faire partie des lecteurs autorisés) ;
//! - à défaut, lecture ADSI des attributs `msLAPS-Password` (Windows LAPS non chiffré) et
//!   `ms-Mcs-AdmPwd` (ancien LAPS).
//!
//! Le compte Windows courant est utilisé, ou des identifiants du coffre (mot de passe sur
//! l'entrée standard). Le mot de passe lu n'est jamais écrit sur le disque.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ad::{ps_str, run_local_ps};
use crate::error::{CoreError, Result};

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop, Clone)]
#[serde(rename_all = "camelCase")]
pub struct LapsPassword {
    pub computer: String,
    pub account: String,
    pub password: String,
    /// Date d'expiration (ISO 8601) si connue.
    pub expires: Option<String>,
    /// « Windows LAPS », « Windows LAPS (chiffré) » ou « LAPS ancien ».
    pub source: String,
}

impl std::fmt::Debug for LapsPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LapsPassword").field("computer", &self.computer).field("account", &self.account).field("source", &self.source).finish_non_exhaustive()
    }
}

/// Nom d'ordinateur à chercher dans l'annuaire : premier libellé du nom DNS, sinon le nom affiché.
pub fn computer_name(address: &str, display_name: &str) -> String {
    let a = address.trim();
    let is_ip = a.parse::<std::net::IpAddr>().is_ok();
    let base = if !a.is_empty() && !is_ip { a } else { display_name.trim() };
    base.split('.').next().unwrap_or(base).to_string()
}

/// Échappement d'une valeur dans un filtre LDAP (RFC 4515).
fn ldap_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// Script de lecture. Sortie : `@@LAPS@@<json base64>` ou `@@ERR@@message`.
pub fn script(computer: &str, server: &str, user: Option<&str>) -> String {
    let body = r#"$ErrorActionPreference = 'Stop'
$pw = $null
if ($user) { $pw = [Console]::In.ReadLine() }
function Out-Laps($account, $password, $expires, $source) {
  $json = ConvertTo-Json -Compress -InputObject ([ordered]@{ computer = $computer; account = [string]$account; password = [string]$password; expires = $expires; source = $source })
  '@@LAPS@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}
$modErr = $null
if (Get-Command Get-LapsADPassword -ErrorAction SilentlyContinue) {
  try {
    $p = @{ Identity = $computer; AsPlainText = $true }
    if ($server) { $p.DomainController = $server }
    if ($user) { $p.Credential = New-Object Management.Automation.PSCredential($user, (ConvertTo-SecureString $pw -AsPlainText -Force)) }
    $r = Get-LapsADPassword @p | Select-Object -First 1
    if ($r -and $r.Password) {
      $src = if ([string]$r.Source -like '*Encrypted*') { 'Windows LAPS (chiffré)' } else { 'Windows LAPS' }
      $exp = if ($r.ExpirationTimestamp) { ([datetime]$r.ExpirationTimestamp).ToString('o') } else { $null }
      Out-Laps $r.Account $r.Password $exp $src
      return
    }
  } catch { $modErr = $_.Exception.Message }
}
function New-Entry($path) {
  if ($user) { New-Object DirectoryServices.DirectoryEntry($path, $user, $pw) } else { New-Object DirectoryServices.DirectoryEntry($path) }
}
$prefix = if ($server) { "LDAP://$server/" } else { 'LDAP://' }
$rootDse = New-Entry ($prefix + 'RootDSE')
$rootDse.RefreshCache()
$nc = [string]$rootDse.Properties['defaultNamingContext'].Value
$ds = New-Object DirectoryServices.DirectorySearcher((New-Entry ($prefix + $nc)), "(&(objectCategory=computer)(name=$filterName))")
foreach ($a in 'msLAPS-Password','msLAPS-PasswordExpirationTime','msLAPS-EncryptedPassword','ms-Mcs-AdmPwd','ms-Mcs-AdmPwdExpirationTime') { [void]$ds.PropertiesToLoad.Add($a) }
$r = $ds.FindOne()
if (-not $r) { throw "ordinateur « $computer » introuvable dans l'annuaire" }
$g = { param($k) if ($r.Properties[$k].Count) { $r.Properties[$k][0] } else { $null } }
$ft = { param($v) if ($v) { [DateTime]::FromFileTimeUtc([int64]$v).ToString('o') } else { $null } }
$j = & $g 'mslaps-password'
if ($j) {
  $o = ConvertFrom-Json ([string]$j)
  Out-Laps $o.n $o.p (& $ft (& $g 'mslaps-passwordexpirationtime')) 'Windows LAPS'
  return
}
$old = & $g 'ms-mcs-admpwd'
if ($old) {
  Out-Laps 'Administrateur' $old (& $ft (& $g 'ms-mcs-admpwdexpirationtime')) 'LAPS ancien'
  return
}
if (& $g 'mslaps-encryptedpassword') {
  if ($modErr) { throw "mot de passe LAPS chiffré illisible : $modErr" }
  throw 'mot de passe LAPS chiffré : le module LAPS de Windows (Windows 11, Server 2019 ou plus récent) est nécessaire'
}
if ($modErr) { throw $modErr }
throw "aucun mot de passe LAPS lisible pour « $computer » (LAPS absent, ou droits de lecture insuffisants)"
"#;
    format!(
        "$computer = {}\n$filterName = {}\n$server = {}\n$user = {}\ntry {{\n{body}\n}} catch {{ $x = $_.Exception; while ($x.InnerException) {{ $x = $x.InnerException }}; '@@ERR@@' + $x.Message.Trim() }}\n",
        ps_str(computer.trim()),
        ps_str(&ldap_escape(computer.trim())),
        ps_str(server.trim()),
        ps_str(user.unwrap_or("").trim())
    )
}

/// Analyse la sortie du script.
pub fn parse(stdout: &str, stderr: &str) -> Result<LapsPassword> {
    use base64::Engine;
    if let Some(msg) = stdout.split("@@ERR@@").nth(1) {
        return Err(CoreError::Other(format!("LAPS : {}", msg.lines().next().unwrap_or("").trim())));
    }
    let Some(b64) = stdout.split("@@LAPS@@").nth(1).and_then(|s| s.split_whitespace().next()) else {
        let msg = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("aucune réponse").trim().to_string();
        return Err(CoreError::Other(format!("LAPS : {msg}")));
    };
    let raw = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| CoreError::Other("LAPS : réponse illisible".into()))?,
    );
    serde_json::from_slice(&raw).map_err(|_| CoreError::Other("LAPS : réponse illisible".into()))
}

/// Lit le mot de passe LAPS d'un ordinateur depuis ce poste (Windows).
pub async fn read(computer: &str, server: &str, user: Option<&str>, password: Option<&str>) -> Result<LapsPassword> {
    if !cfg!(windows) {
        return Err(CoreError::Invalid("la lecture LAPS nécessite Windows".into()));
    }
    if computer.trim().is_empty() {
        return Err(CoreError::Invalid("nom d'ordinateur vide".into()));
    }
    let out = run_local_ps(&script(computer, server, user), password, 60, "lecture LAPS").await?;
    let stdout = zeroize::Zeroizing::new(crate::textdec::decode(&out.stdout));
    parse(&stdout, &crate::textdec::decode(&out.stderr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_name_prefers_dns_label() {
        assert_eq!(computer_name("pc01.lab.local", "Poste 1"), "pc01");
        assert_eq!(computer_name("192.168.1.5", "PC-ACCUEIL"), "PC-ACCUEIL");
        assert_eq!(computer_name("", "srv.lab.local"), "srv");
    }

    #[test]
    fn values_are_escaped() {
        assert_eq!(ldap_escape("a*b(c)\\"), "a\\2ab\\28c\\29\\5c");
        let s = script("pc'; calc", "", Some("LAB\\admin"));
        assert!(!s.contains("calc"));
        assert!(s.contains("[Console]::In.ReadLine()"));
    }

    #[test]
    fn output_is_parsed() {
        use base64::Engine;
        let j = r#"{"computer":"pc01","account":"Administrator","password":"x!y","expires":null,"source":"Windows LAPS"}"#;
        let out = format!("bruit\n@@LAPS@@{}\n", base64::engine::general_purpose::STANDARD.encode(j));
        let p = parse(&out, "").unwrap();
        assert_eq!((p.account.as_str(), p.password.as_str()), ("Administrator", "x!y"));
        assert!(parse("@@ERR@@accès refusé", "").unwrap_err().to_string().contains("accès refusé"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn unknown_computer_gives_a_clear_error() {
        // Poste hors domaine ou ordinateur absent : une erreur lisible, jamais un blocage.
        let e = read("ordinateur-inexistant-shelldeck", "", None, None).await.unwrap_err().to_string();
        assert!(e.starts_with("LAPS"), "{e}");
    }
}
