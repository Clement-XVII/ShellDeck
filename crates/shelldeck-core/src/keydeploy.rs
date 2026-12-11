//! Déploiement, audit et révocation de clés SSH publiques (F7), idempotents.
//!
//! * Windows : `%ProgramData%\ssh\administrators_authorized_keys` (comptes administrateurs, ACL
//!   SYSTEM + Administrateurs uniquement, sinon OpenSSH l'ignore) ou `~\.ssh\authorized_keys`.
//! * Linux / Unix : `~/.ssh/authorized_keys` (dossier 700, fichier 600).
//!
//! La clé est validée et réécrite (`algorithme base64`, sans commentaire libre) avant d'être
//! insérée dans un script : aucun caractère de l'utilisateur n'atteint le shell distant.

use std::time::Duration;

use russh::keys::{HashAlg, PublicKey};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::ssh::exec::{exec_collect, run_script, Interpreter};
use crate::ssh::Connection;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KeyScope {
    /// Fichier des administrateurs (Windows) / compte de connexion (Linux).
    Admin,
    /// `authorized_keys` du compte utilisé pour la connexion.
    User,
}

/// Clé publique validée, réécrite sous la forme `algorithme base64 shelldeck`.
pub fn canonical_key(openssh: &str) -> Result<(String, String)> {
    let k = PublicKey::from_openssh(openssh.trim()).map_err(|e| CoreError::Invalid(format!("clé publique invalide : {e}")))?;
    let line = k.to_openssh().map_err(|e| CoreError::Invalid(e.to_string()))?;
    // to_openssh peut inclure un commentaire : on ne garde que « algo base64 ».
    let mut it = line.split_whitespace();
    let (alg, b64) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    if !b64.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)) || !alg.chars().all(|c| c.is_ascii_alphanumeric() || "-@.".contains(c)) {
        return Err(CoreError::Invalid("clé publique inattendue".into()));
    }
    Ok((format!("{alg} {b64} shelldeck"), k.fingerprint(HashAlg::Sha256).to_string()))
}

async fn is_windows(conn: &Connection) -> bool {
    match exec_collect(conn, "uname -s", Duration::from_secs(15)).await {
        Ok((Some(0), out)) => !out.to_lowercase().contains("linux") && !out.to_lowercase().contains("bsd") && !out.to_lowercase().contains("darwin"),
        _ => true,
    }
}

fn ps_deploy(key: &str, scope: KeyScope) -> String {
    let file = match scope {
        KeyScope::Admin => "Join-Path $env:ProgramData 'ssh\\administrators_authorized_keys'",
        KeyScope::User => "Join-Path $env:USERPROFILE '.ssh\\authorized_keys'",
    };
    let acl = match scope {
        KeyScope::Admin => "& icacls.exe $f /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null",
        KeyScope::User => "& icacls.exe $f /inheritance:r /grant \"$($env:USERNAME):F\" /grant 'SYSTEM:F' | Out-Null",
    };
    format!(
        "$ErrorActionPreference='Stop'\n$k='{key}'\n$f={file}\n$d=Split-Path $f\nif(!(Test-Path $d)){{New-Item -ItemType Directory -Force $d|Out-Null}}\n\
         $blob=($k -split ' ')[1]\n$have=(Test-Path $f) -and ((Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) -match [regex]::Escape($blob))\n\
         if($have){{'DEJA_PRESENTE'}}else{{Add-Content -LiteralPath $f -Value $k -Encoding ascii;'AJOUTEE'}}\n{acl}\n'ACL_OK'"
    )
}

fn sh_deploy(key: &str) -> String {
    format!(
        "set -e; umask 077; mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; \
         if grep -qF '{blob}' ~/.ssh/authorized_keys; then echo DEJA_PRESENTE; else printf '%s\\n' '{key}' >> ~/.ssh/authorized_keys; echo AJOUTEE; fi",
        blob = key.split(' ').nth(1).unwrap_or("")
    )
}

/// Déploie la clé ; renvoie le compte rendu (« ajoutée » ou « déjà présente »).
pub async fn deploy(conn: &Connection, public_key: &str, scope: KeyScope) -> Result<String> {
    let (key, fp) = canonical_key(public_key)?;
    let mut out = Vec::new();
    let code = if is_windows(conn).await {
        run_script(conn, Interpreter::Powershell, &ps_deploy(&key, scope), Duration::from_secs(60), |b, _| out.extend_from_slice(b)).await?
    } else {
        exec_collect(conn, &sh_deploy(&key), Duration::from_secs(60)).await.map(|(c, o)| {
            out.extend_from_slice(o.as_bytes());
            c
        })?
    };
    let text = String::from_utf8_lossy(&out);
    if code.unwrap_or(1) != 0 || !(text.contains("AJOUTEE") || text.contains("DEJA_PRESENTE")) {
        return Err(CoreError::Other(format!("déploiement de la clé {fp} impossible : {}", text.trim().chars().take(400).collect::<String>())));
    }
    Ok(if text.contains("AJOUTEE") { format!("clé {fp} ajoutée") } else { format!("clé {fp} déjà présente") })
}

/// Clés autorisées sur l'hôte (empreintes) et état de l'authentification par mot de passe.
pub async fn audit(conn: &Connection) -> Result<(Vec<(String, String)>, Option<bool>)> {
    let windows = is_windows(conn).await;
    let mut out = Vec::new();
    if windows {
        let ps = "$f=@((Join-Path $env:ProgramData 'ssh\\administrators_authorized_keys'),(Join-Path $env:USERPROFILE '.ssh\\authorized_keys'))\n\
                  foreach($x in $f){if(Test-Path $x){Get-Content -LiteralPath $x}}\n'---PWAUTH---'\n\
                  $c=Join-Path $env:ProgramData 'ssh\\sshd_config'\nif(Test-Path $c){Select-String -LiteralPath $c -Pattern '^\\s*PasswordAuthentication\\s+\\w+' | ForEach-Object {$_.Line}}";
        run_script(conn, Interpreter::Powershell, ps, Duration::from_secs(60), |b, _| out.extend_from_slice(b)).await?;
    } else {
        let (_, o) = exec_collect(conn, "cat ~/.ssh/authorized_keys 2>/dev/null; echo ---PWAUTH---; (sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null) | grep -i '^ *passwordauthentication'", Duration::from_secs(60)).await?;
        out.extend_from_slice(o.as_bytes());
    }
    let text = String::from_utf8_lossy(&out);
    let (keys_part, pw_part) = text.split_once("---PWAUTH---").unwrap_or((&text, ""));
    let keys = keys_part
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            // Options éventuelles devant la clé : on cherche « algo base64 ».
            let start = l.find("ssh-").or_else(|| l.find("ecdsa-")).or_else(|| l.find("sk-"))?;
            let k = PublicKey::from_openssh(&l[start..]).ok()?;
            Some((k.fingerprint(HashAlg::Sha256).to_string(), l[start..].split_whitespace().nth(2).unwrap_or("").to_string()))
        })
        .collect();
    let pw = pw_part.lines().rev().find_map(|l| {
        let v = l.split_whitespace().nth(1)?.to_lowercase();
        Some(v == "yes")
    });
    // OpenSSH : mot de passe autorisé par défaut si la directive est absente.
    Ok((keys, Some(pw.unwrap_or(true))))
}

/// Retire la clé (toutes ses occurrences) des fichiers autorisés.
pub async fn revoke(conn: &Connection, public_key: &str) -> Result<String> {
    let (key, fp) = canonical_key(public_key)?;
    let blob = key.split(' ').nth(1).unwrap_or("").to_string();
    if is_windows(conn).await {
        let ps = format!(
            "$b='{blob}'\nforeach($f in @((Join-Path $env:ProgramData 'ssh\\administrators_authorized_keys'),(Join-Path $env:USERPROFILE '.ssh\\authorized_keys'))){{\n\
             if(Test-Path $f){{$l=@(Get-Content -LiteralPath $f);$n=@($l|Where-Object{{$_ -notmatch [regex]::Escape($b)}});if($n.Count -ne $l.Count){{Set-Content -LiteralPath $f -Value $n -Encoding ascii;\"RETIREE:$f\"}}}}}}"
        );
        let mut out = Vec::new();
        run_script(conn, Interpreter::Powershell, &ps, Duration::from_secs(60), |b, _| out.extend_from_slice(b)).await?;
        let t = String::from_utf8_lossy(&out);
        Ok(if t.contains("RETIREE") { format!("clé {fp} retirée") } else { format!("clé {fp} absente") })
    } else {
        // `grep -v` renvoie 1 quand il ne reste aucune ligne : `|| true` pour ne pas interrompre.
        let cmd = format!(
            "f=\"$HOME/.ssh/authorized_keys\"; [ -f \"$f\" ] || exit 0; if grep -qF '{blob}' \"$f\"; then \
             {{ grep -vF '{blob}' \"$f\" || true; }} > \"$f.shelldeck\" && cat \"$f.shelldeck\" > \"$f\" && rm -f \"$f.shelldeck\" && echo RETIREE; fi"
        );
        let (_, o) = exec_collect(conn, &cmd, Duration::from_secs(60)).await?;
        Ok(if o.contains("RETIREE") { format!("clé {fp} retirée") } else { format!("clé {fp} absente") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_canonicalized_and_injection_proof() {
        let k = PublicKey::from_openssh("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@pc").unwrap();
        let line = format!("{} '; rm -rf / #", k.to_openssh().unwrap());
        let (canon, fp) = canonical_key(&line).unwrap();
        assert!(canon.starts_with("ssh-ed25519 AAAAC3"));
        assert!(canon.ends_with(" shelldeck") && !canon.contains('\'') && !canon.contains(';'));
        assert!(fp.starts_with("SHA256:"));
        assert!(canonical_key("pas une clé").is_err());
        let s = ps_deploy(&canon, KeyScope::Admin);
        assert!(s.contains("administrators_authorized_keys") && s.contains("/inheritance:r"));
        assert!(sh_deploy(&canon).contains("chmod 600"));
    }
}
