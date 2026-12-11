//! Exécution de commandes non interactives (sans pty) : commande brute ou script PowerShell.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use russh::ChannelMsg;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::error::{CoreError, Result};
use crate::ssh::Connection;

/// Interpréteur utilisé côté hôte distant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Interpreter {
    /// Commande transmise telle quelle au shell par défaut du serveur (cmd.exe, bash…).
    #[default]
    Raw,
    /// PowerShell 7 (`pwsh.exe`).
    Pwsh,
    /// Windows PowerShell 5.1 (`powershell.exe`), toujours présent sous Windows.
    Powershell,
}

impl Interpreter {
    fn exe(self) -> &'static str {
        match self {
            Interpreter::Pwsh => "pwsh.exe",
            _ => "powershell.exe",
        }
    }
}

/// Limite prudente : cmd.exe (shell par défaut d'OpenSSH Windows) refuse au-delà de 8191 caractères.
const MAX_INLINE: usize = 7000;

/// Exécute `command` et transmet la sortie au fil de l'eau (`stderr = true` pour le flux d'erreur).
pub async fn exec_stream(
    conn: &Connection,
    command: &str,
    timeout: Duration,
    mut on_out: impl FnMut(&[u8], bool) + Send,
) -> Result<Option<u32>> {
    let fut = async {
        let mut ch = conn.handle.channel_open_session().await?;
        ch.exec(true, command).await?;
        let mut exit = None;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { ref data } => on_out(data, false),
                ChannelMsg::ExtendedData { ref data, .. } => on_out(data, true),
                ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok::<_, CoreError>(exit)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| CoreError::Other(format!("délai d'exécution dépassé ({} s)", timeout.as_secs())))?
}

/// Exécute et collecte la sortie standard (texte UTF-8, erreurs ignorées).
/// Sortie maximale conservée par `exec_collect` (16 Mio) ; le surplus est ignoré.
const COLLECT_MAX: usize = 16 * 1024 * 1024;

pub async fn exec_collect(conn: &Connection, command: &str, timeout: Duration) -> Result<(Option<u32>, String)> {
    let mut out = Vec::new();
    let code = exec_stream(conn, command, timeout, |b, err| {
        if !err && out.len() < COLLECT_MAX {
            let room = COLLECT_MAX - out.len();
            out.extend_from_slice(&b[..b.len().min(room)])
        }
    })
    .await?;
    Ok((code, crate::textdec::decode(&out)))
}

/// Encode un script pour `-EncodedCommand` (UTF-16LE puis base64).
pub fn encode_ps(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    B64.encode(bytes)
}

fn ps_prelude(script: &str) -> String {
    format!(
        "$ProgressPreference='SilentlyContinue'\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\n$OutputEncoding=[Text.Encoding]::UTF8\nif ($PSStyle) {{ $PSStyle.OutputRendering='PlainText' }}\n{script}\n"
    )
}

/// Exécute un script avec l'interpréteur choisi. Les scripts PowerShell trop longs pour
/// la ligne de commande sont déposés par SFTP dans le profil distant puis supprimés.
pub async fn run_script(
    conn: &Connection,
    interp: Interpreter,
    script: &str,
    timeout: Duration,
    on_out: impl FnMut(&[u8], bool) + Send,
) -> Result<Option<u32>> {
    if interp == Interpreter::Raw {
        return exec_stream(conn, script, timeout, on_out).await;
    }
    let full = ps_prelude(script);
    let base = format!("{} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text", interp.exe());
    let inline = format!("{base} -EncodedCommand {}", encode_ps(&full));
    if inline.len() <= MAX_INLINE {
        return exec_stream(conn, &inline, timeout, on_out).await;
    }

    // Script long : dépôt temporaire via SFTP.
    let sftp = {
        let ch = conn.handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        russh_sftp::client::SftpSession::new(ch.into_stream()).await?
    };
    let home = sftp.canonicalize(".").await?;
    let remote = crate::sftp::join(&home, &format!(".shelldeck-{}.ps1", uuid::Uuid::new_v4().simple()));
    {
        let mut f = sftp.create(&remote).await?;
        f.write_all(&[0xEF, 0xBB, 0xBF]).await?; // BOM : lu en UTF-8 par Windows PowerShell 5.1
        f.write_all(full.as_bytes()).await?;
        f.shutdown().await?;
    }
    let win_path = remote.trim_start_matches('/').replace('/', "\\");
    let res = exec_stream(conn, &format!("{base} -File \"{win_path}\""), timeout, on_out).await;
    let _ = sftp.remove_file(&remote).await;
    let _ = sftp.close().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_command_is_utf16le_base64() {
        // Valeur de référence : [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('dir'))
        assert_eq!(encode_ps("dir"), "ZABpAHIA");
    }
}
