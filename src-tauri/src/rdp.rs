//! Bureau à distance intégré : pilote le programme `shelldeck-rdp` (IronRDP, processus séparé).
//!
//! - Le certificat du serveur est vérifié comme une clé SSH (premier usage puis alerte si changé),
//!   avant l'envoi des identifiants.
//! - Les images (rectangles modifiés) et le curseur sont transmis tels quels à l'interface
//!   (trames binaires), les entrées clavier / souris reviennent par `rdp_input`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use shelldeck_core::error::CoreError;
use shelldeck_core::known_hosts::Check;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use zeroize::Zeroizing;

use shelldeck_core::ssh::AcceptKey;

use crate::{AppState, CmdResult};

const ALGO: &str = "rdp-tls";

pub struct RdpConn {
    stdin: AsyncMutex<ChildStdin>,
    child: AsyncMutex<Child>,
}

#[derive(Default)]
pub struct RdpSessions(std::sync::Mutex<HashMap<Uuid, Arc<RdpConn>>>);

/// Emplacement de `shelldeck-rdp.exe` : à côté de l'application, ou dossier de compilation.
fn helper_path() -> CmdResult<PathBuf> {
    let name = if cfg!(windows) { "shelldeck-rdp.exe" } else { "shelldeck-rdp" };
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from)) {
        candidates.push(dir.join(name));
    }
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rdp-helper/target");
    candidates.push(dev.join("release").join(name));
    candidates.push(dev.join("debug").join(name));
    candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| CoreError::Other("composant RDP (shelldeck-rdp) introuvable à côté de l'application".into()))
}

/// Lit une trame `[type][longueur u32][contenu]`.
async fn read_frame(out: &mut ChildStdout) -> std::io::Result<(u8, Vec<u8>)> {
    let kind = out.read_u8().await?;
    let len = out.read_u32_le().await? as usize;
    if len > 64 * 1024 * 1024 {
        return Err(std::io::Error::other("trame RDP trop grande"));
    }
    let mut buf = vec![0; len];
    out.read_exact(&mut buf).await?;
    Ok((kind, buf))
}

/// Trame transmise à l'interface : `[type]` suivi du contenu.
fn ui_frame(kind: u8, payload: &[u8]) -> InvokeResponseBody {
    let mut v = Vec::with_capacity(payload.len() + 1);
    v.push(kind);
    v.extend_from_slice(payload);
    InvokeResponseBody::Raw(v)
}

/// Sépare « DOMAINE\utilisateur » ou « utilisateur@domaine ».
fn split_user(u: &str) -> (String, Option<String>) {
    let u = u.trim();
    if let Some((d, n)) = u.split_once('\\') {
        return (n.to_string(), Some(d.to_string()));
    }
    (u.to_string(), None)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn rdp_open(
    state: State<'_, AppState>,
    host_id: Uuid,
    width: u16,
    height: u16,
    password: Option<String>,
    accept: Option<AcceptKey>,
    on_event: Channel<InvokeResponseBody>,
) -> CmdResult<Uuid> {
    let password = password.map(Zeroizing::new);
    let host = state.inventory.lock().unwrap().host(host_id)?.clone();
    let (target, port) = crate::tunnels::rdp_target(&host)?;
    let (h, p) = match host.ssh.jump_host_id {
        Some(jump) if host.protocol == shelldeck_core::model::Protocol::Ssh => {
            let t = crate::tunnels::open_tunnel(&state, jump, target.clone(), port, 0, format!("RDP {}", host.name)).await?;
            ("127.0.0.1".to_string(), t.local_port)
        }
        _ => (target.clone(), port),
    };
    let known_key = format!("rdp://{target}:{port}");
    let user = host.username.clone().unwrap_or_default();
    if user.trim().is_empty() {
        return Err(CoreError::Invalid("renseignez l'utilisateur de l'hôte (DOMAINE\\utilisateur) pour le bureau à distance".into()));
    }
    let pw = match password {
        Some(p) => p,
        None => match host.password_id {
            Some(id) => Zeroizing::new(state.vault.lock().unwrap().reveal_password(id)?.to_string()),
            None => return Err(CoreError::AuthFailed { host: host.address.clone(), tried: vec!["mot de passe requis".into()] }),
        },
    };
    let (username, domain) = split_user(&user);

    let mut cmd = tokio::process::Command::new(helper_path()?);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| CoreError::Other(format!("shelldeck-rdp : {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| CoreError::Other("shelldeck-rdp : entrée indisponible".into()))?;
    let mut stdout = child.stdout.take().ok_or_else(|| CoreError::Other("shelldeck-rdp : sortie indisponible".into()))?;
    let params = Zeroizing::new(
        serde_json::json!({ "host": h, "port": p, "username": username, "domain": domain, "password": pw.as_str(), "width": width, "height": height }).to_string(),
    );
    stdin.write_all(params.as_bytes()).await?;
    stdin.write_all(b"\n").await?;

    // Connexion : certificat puis authentification, jusqu'au premier affichage.
    loop {
        let (kind, payload) = read_frame(&mut stdout)
            .await
            .map_err(|e| CoreError::Connect(format!("RDP : le composant s'est arrêté ({e})")))?;
        if kind != 2 {
            continue;
        }
        let ev: serde_json::Value = serde_json::from_slice(&payload).unwrap_or_default();
        match ev["t"].as_str() {
            Some("cert") => {
                let fp = ev["fingerprint"].as_str().unwrap_or_default().to_string();
                let check = state.known.lock().unwrap().check(&known_key, &fp);
                let ok = match check {
                    Check::Match => true,
                    Check::Unknown if accept.as_ref().is_some_and(|a| a.host == known_key && a.fingerprint == fp) => {
                        state.known.lock().unwrap().add(&known_key, ALGO, &fp, &fp)?;
                        true
                    }
                    Check::Unknown => {
                        let _ = stdin.write_all(b"{\"t\":\"cert\",\"accept\":false}\n").await;
                        return Err(CoreError::UnknownHostKey { host: known_key, algorithm: ALGO.into(), fingerprint: fp });
                    }
                    Check::Changed(old) => {
                        let _ = stdin.write_all(b"{\"t\":\"cert\",\"accept\":false}\n").await;
                        return Err(CoreError::HostKeyChanged {
                            host: known_key,
                            algorithm: ALGO.into(),
                            old_fingerprint: old.fingerprint,
                            new_fingerprint: fp,
                        });
                    }
                };
                if ok {
                    stdin.write_all(b"{\"t\":\"cert\",\"accept\":true}\n").await?;
                }
            }
            Some("connected") => {
                on_event.send(ui_frame(2, &payload)).ok();
                break;
            }
            Some("error") => {
                let msg = ev["message"].as_str().unwrap_or("erreur inconnue").to_string();
                return Err(match ev["kind"].as_str() {
                    Some("auth") => CoreError::AuthFailed { host: host.address.clone(), tried: vec![format!("RDP : {msg}")] },
                    Some("connect") => CoreError::Connect(format!("RDP {h}:{p} : {msg}")),
                    _ => CoreError::Other(format!("RDP : {msg}")),
                });
            }
            Some("closed") => return Err(CoreError::Connect(format!("RDP : {}", ev["reason"].as_str().unwrap_or("fermée")))),
            _ => {}
        }
    }
    drop(pw);
    drop(params);

    state.audit.log("rdp", &host.name, "ouverture du bureau à distance intégré");
    let id = Uuid::new_v4();
    let conn = Arc::new(RdpConn { stdin: AsyncMutex::new(stdin), child: AsyncMutex::new(child) });
    state.rdp.0.lock().unwrap().insert(id, conn);
    let sessions = state.rdp.clone();
    tauri::async_runtime::spawn(async move {
        // Relais des images et événements jusqu'à la fin de la session.
        loop {
            match read_frame(&mut stdout).await {
                Ok((kind, payload)) => {
                    if on_event.send(ui_frame(kind, &payload)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = on_event.send(ui_frame(2, r#"{"t":"closed","reason":"session terminée"}"#.as_bytes()));
                    break;
                }
            }
        }
        sessions.0.lock().unwrap().remove(&id);
    });
    Ok(id)
}

/// Entrées clavier / souris / redimensionnement (commandes JSON transmises telles quelles).
#[tauri::command]
pub async fn rdp_input(state: State<'_, AppState>, id: Uuid, events: Vec<serde_json::Value>) -> CmdResult<()> {
    let conn = state.rdp.0.lock().unwrap().get(&id).cloned().ok_or_else(|| CoreError::NotFound("session RDP".into()))?;
    let mut buf = String::new();
    for e in events {
        // Seules les commandes d'entrée et de presse-papiers sont acceptées (jamais « cert » depuis l'interface).
        match e["t"].as_str() {
            Some("key" | "unicode" | "move" | "button" | "wheel" | "resize" | "releaseAll" | "sync") => {}
            Some("clipText") if e["text"].as_str().is_some_and(|t| t.len() <= 4 << 20) => {}
            Some("clipFiles") => check_clip_files(&e)?,
            _ => continue,
        }
        buf.push_str(&e.to_string());
        buf.push('\n');
    }
    let mut stdin = conn.stdin.lock().await;
    stdin.write_all(buf.as_bytes()).await.map_err(|e| CoreError::Other(format!("RDP : {e}")))
}

/// Fichiers déposés sur le bureau à distance : chemins absolus existants uniquement.
fn check_clip_files(e: &serde_json::Value) -> CmdResult<()> {
    let paths = e["paths"].as_array().ok_or_else(|| CoreError::Invalid("liste de fichiers attendue".into()))?;
    if paths.is_empty() || paths.len() > 1000 {
        return Err(CoreError::Invalid("entre 1 et 1000 éléments à déposer".into()));
    }
    for p in paths {
        let p = std::path::Path::new(p.as_str().unwrap_or_default());
        if !p.is_absolute() || !p.exists() {
            return Err(CoreError::Invalid(format!("fichier introuvable : {}", p.display())));
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn rdp_close(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    let conn = state.rdp.0.lock().unwrap().remove(&id);
    if let Some(c) = conn {
        let _ = c.stdin.lock().await.write_all(b"{\"t\":\"close\"}\n").await;
        let mut child = c.child.lock().await;
        if tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::split_user;

    #[test]
    fn user_and_domain() {
        assert_eq!(split_user("LAB\\admin"), ("admin".into(), Some("LAB".into())));
        assert_eq!(split_user("admin@lab.local"), ("admin@lab.local".into(), None));
    }
}
