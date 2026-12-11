//! Tunnels nommés indépendants des sessions (F11), « Ouvrir l'interface web » d'un équipement et
//! lanceur RDP (F15). L'écoute est toujours limitée à la boucle locale. Aucun secret n'est passé
//! en ligne de commande : le fichier .rdp ne contient que l'adresse et l'utilisateur.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use shelldeck_core::model::{ForwardKind, Host, PortForward, Protocol};
use shelldeck_core::ssh::{self, forward};
use shelldeck_core::CoreError;
use tauri::State;
use uuid::Uuid;

use crate::{prepare_chain, AppState, CmdResult};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelInfo {
    pub id: Uuid,
    pub name: String,
    /// Hôte SSH qui porte le tunnel.
    pub via_host_id: Uuid,
    pub via_name: String,
    pub dest_host: String,
    pub dest_port: u16,
    pub local_port: u16,
    pub started: chrono::DateTime<chrono::Utc>,
}

struct Running {
    info: TunnelInfo,
    task: tokio::task::JoinHandle<()>,
    conn: Arc<ssh::Connection>,
}

#[derive(Default)]
pub struct Tunnels(Mutex<HashMap<Uuid, Running>>);

impl Tunnels {
    pub fn stop_all(&self) {
        for (_, r) in self.0.lock().unwrap().drain() {
            r.task.abort();
        }
    }
}

/// Destination « sûre » pour une URL ou un fichier .rdp (nom d'hôte ou adresse IP uniquement).
fn safe_host(h: &str) -> CmdResult<String> {
    let h = h.trim();
    let ok = !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]_".contains(c));
    if !ok || h.starts_with('-') {
        return Err(CoreError::Invalid(format!("adresse « {h} » invalide pour une ouverture externe")));
    }
    Ok(h.to_string())
}

pub(crate) async fn open_tunnel(state: &AppState, via: Uuid, dest_host: String, dest_port: u16, local_port: u16, name: String) -> CmdResult<TunnelInfo> {
    let (chain, via_host) = prepare_chain(state, via, None, None)?;
    if via_host.protocol != Protocol::Ssh {
        return Err(CoreError::Invalid(format!("{} n'est pas un hôte SSH", via_host.name)));
    }
    let conn = Arc::new(ssh::connect(chain, state.known.clone()).await?);
    let fwd = PortForward {
        kind: ForwardKind::Local,
        bind_address: Some("127.0.0.1".into()),
        bind_port: local_port,
        dest_host: Some(dest_host.clone()),
        dest_port: Some(dest_port),
        allow_non_loopback: false,
    };
    let log: forward::Log = Arc::new(|m: String| tracing::info!("tunnel : {m}"));
    let (task, port) = forward::start_bound(conn.clone(), fwd, log).await?;
    let info = TunnelInfo {
        id: Uuid::new_v4(),
        name,
        via_host_id: via,
        via_name: via_host.name.clone(),
        dest_host,
        dest_port,
        local_port: port,
        started: chrono::Utc::now(),
    };
    state.tunnels.0.lock().unwrap().insert(info.id, Running { info: info.clone(), task, conn });
    Ok(info)
}

#[tauri::command]
pub async fn tunnel_start(
    state: State<'_, AppState>,
    via_host_id: Uuid,
    dest_host: String,
    dest_port: u16,
    local_port: Option<u16>,
    name: Option<String>,
) -> CmdResult<TunnelInfo> {
    let dest_host = if dest_host.trim().is_empty() { "127.0.0.1".to_string() } else { safe_host(&dest_host)? };
    let name = name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| format!("{dest_host}:{dest_port}"));
    open_tunnel(&state, via_host_id, dest_host, dest_port, local_port.unwrap_or(0), name).await
}

#[tauri::command]
pub fn tunnel_list(state: State<'_, AppState>) -> Vec<TunnelInfo> {
    let mut v: Vec<TunnelInfo> = state.tunnels.0.lock().unwrap().values().map(|r| r.info.clone()).collect();
    v.sort_by_key(|t| t.started);
    v
}

#[tauri::command]
pub async fn tunnel_stop(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    let r = state.tunnels.0.lock().unwrap().remove(&id);
    if let Some(r) = r {
        r.task.abort();
        r.conn.disconnect().await;
    }
    Ok(())
}

/// Accès à un service de l'hôte : direct, ou via un tunnel par son hôte de rebond.
async fn reach_service(state: &AppState, host: &Host, port: u16, label: &str) -> CmdResult<(String, u16)> {
    let addr = safe_host(&host.address)?;
    match host.ssh.jump_host_id {
        Some(jump) if host.protocol == Protocol::Ssh => {
            let t = open_tunnel(state, jump, addr, port, 0, format!("{label} {}", host.name)).await?;
            Ok(("127.0.0.1".into(), t.local_port))
        }
        _ => Ok((addr, port)),
    }
}

fn open_external(target: &str) -> CmdResult<()> {
    #[cfg(windows)]
    let r = std::process::Command::new("explorer.exe").arg(target).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(target).spawn();
    r.map(|_| ()).map_err(|e| CoreError::Other(format!("ouverture impossible : {e}")))
}

/// Adresse web personnalisée décomposée : schéma, hôte, port, reste (chemin + requête).
struct WebTarget {
    https: bool,
    host: String,
    port: Option<u16>,
    rest: String,
}

/// Lit « https://192.168.1.1:983/admin », « support.exemple.fr » ou « [fe80::1]:8443 ».
/// Seuls http et https sont acceptés ; caractères de contrôle, espaces et guillemets refusés.
fn parse_web_url(raw: &str) -> CmdResult<WebTarget> {
    let raw = raw.trim();
    let bad = || CoreError::Invalid(format!("adresse web « {raw} » invalide"));
    if raw.is_empty() || raw.len() > 2048 || raw.chars().any(|c| c.is_control() || c.is_whitespace() || "\"'<>^{}|\\".contains(c) || c == '\u{60}') {
        return Err(bad());
    }
    let lower = raw.to_ascii_lowercase();
    let (https, rest) = if lower.starts_with("https://") {
        (true, &raw[8..])
    } else if lower.starts_with("http://") {
        (false, &raw[7..])
    } else if raw.contains("://") {
        return Err(CoreError::Invalid("seuls http:// et https:// sont autorisés".into()));
    } else {
        (true, raw)
    };
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    if authority.contains('@') {
        return Err(CoreError::Invalid("identifiants dans l'adresse web refusés".into()));
    }
    let (host, port) = if let Some(a) = authority.strip_prefix('[') {
        let i = a.find(']').ok_or_else(bad)?;
        let after = &a[i + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().map_err(|_| bad())?),
            None if after.is_empty() => None,
            None => return Err(bad()),
        };
        (a[..i].to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), Some(p.parse::<u16>().map_err(|_| bad())?)),
            _ => (authority.to_string(), None),
        }
    };
    let host = safe_host(&host)?;
    Ok(WebTarget { https, host, port, rest: path.to_string() })
}

fn fmt_url(https: bool, host: &str, port: u16, rest: &str) -> String {
    let h = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    let scheme = if https { "https" } else { "http" };
    let rest = if rest.is_empty() { "/" } else { rest };
    if port == if https { 443 } else { 80 } {
        format!("{scheme}://{h}{rest}")
    } else {
        format!("{scheme}://{h}:{port}{rest}")
    }
}

/// Ouvre l'interface web de l'équipement dans le navigateur par défaut (via un tunnel si
/// l'hôte est derrière un rebond). L'adresse web de la fiche (web_url) est utilisée quand
/// elle est renseignée et qu'aucun port n'est imposé.
#[tauri::command]
pub async fn open_web_ui(state: State<'_, AppState>, host_id: Uuid, https: bool, port: Option<u16>) -> CmdResult<String> {
    let host = state.inventory.lock().unwrap().host(host_id)?.clone();
    if port.is_none() && !host.web_url.trim().is_empty() {
        let t = parse_web_url(&host.web_url)?;
        let p = t.port.unwrap_or(if t.https { 443 } else { 80 });
        let url = match host.ssh.jump_host_id {
            // Derrière un rebond : tunnel vers l'hôte de l'adresse web (résolu par le rebond).
            Some(jump) if host.protocol == Protocol::Ssh => {
                let tun = open_tunnel(&state, jump, t.host.clone(), p, 0, format!("Web {}", host.name)).await?;
                fmt_url(t.https, "127.0.0.1", tun.local_port, &t.rest)
            }
            _ => fmt_url(t.https, &t.host, p, &t.rest),
        };
        open_external(&url)?;
        return Ok(url);
    }
    let port = port.unwrap_or(if https { 443 } else { 80 });
    let (h, p) = reach_service(&state, &host, port, "Web").await?;
    let url = fmt_url(https, &h, p, "/");
    open_external(&url)?;
    Ok(url)
}

/// Cible RDP : rdp_target (« nom[:port] ») si renseignée, sinon l'adresse de l'hôte sur 3389.
pub(crate) fn rdp_target(host: &Host) -> CmdResult<(String, u16)> {
    let t = host.rdp_target.trim();
    if t.is_empty() {
        return Ok((safe_host(&host.address)?, 3389));
    }
    let invalid = || CoreError::Invalid(format!("cible RDP « {t} » invalide (nom[:port] attendu)"));
    let w = parse_web_url(&format!("http://{t}")).map_err(|_| invalid())?;
    if !w.rest.is_empty() {
        return Err(invalid());
    }
    Ok((w.host, w.port.unwrap_or(3389)))
}

/// Lance le client Bureau à distance du système vers l'hôte, via un tunnel si nécessaire :
/// mstsc sous Windows, FreeRDP ou Remmina sous Linux.
#[tauri::command]
pub async fn open_rdp(state: State<'_, AppState>, host_id: Uuid) -> CmdResult<String> {
    let host = state.inventory.lock().unwrap().host(host_id)?.clone();
    let (target, port) = rdp_target(&host)?;
    let (h, p) = match host.ssh.jump_host_id {
        Some(jump) if host.protocol == Protocol::Ssh => {
            let t = open_tunnel(&state, jump, target, port, 0, format!("RDP {}", host.name)).await?;
            ("127.0.0.1".to_string(), t.local_port)
        }
        _ => (target, port),
    };
    let h = if h.contains(':') && !h.starts_with('[') { format!("[{h}]") } else { h };
    let user = host.username.clone().unwrap_or_default();
    let user: String = user.chars().filter(|c| !c.is_control() && *c != '\n').collect();
    if !cfg!(windows) {
        let password = match host.password_id {
            Some(id) if state.vault.lock().unwrap().is_unlocked() => {
                Some(zeroize::Zeroizing::new(state.vault.lock().unwrap().reveal_password(id)?.to_string()))
            }
            _ => None,
        };
        return linux_rdp(&h, p, &user, password.as_deref().map(|s| s.as_str()));
    }
    // Fichier .rdp sans mot de passe (saisi dans mstsc).
    let rdp = format!("full address:s:{h}:{p}\r\nusername:s:{user}\r\nprompt for credentials:i:1\r\nadministrative session:i:0\r\n");
    let dir = std::env::temp_dir().join("ShellDeck");
    std::fs::create_dir_all(&dir)?;
    let name: String = host.name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    let file = dir.join(format!("{name}.rdp"));
    std::fs::write(&file, rdp)?;
    std::process::Command::new("mstsc.exe").arg(&file).spawn().map_err(|e| CoreError::Other(format!("mstsc : {e}")))?;
    Ok(format!("{h}:{p}"))
}

/// Programme disponible dans le PATH.
fn in_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// Arguments FreeRDP : utilisateur et domaine séparés, certificat accepté à la première connexion
/// puis vérifié (/cert:tofu), mot de passe lu sur l'entrée standard (jamais sur la ligne de commande).
fn freerdp_args(h: &str, p: u16, user: &str) -> Vec<String> {
    let mut a = vec![format!("/v:{h}:{p}"), "/cert:tofu".into(), "/dynamic-resolution".into(), "+clipboard".into()];
    match user.split_once('\\') {
        Some((d, u)) => {
            a.push(format!("/d:{d}"));
            a.push(format!("/u:{u}"));
        }
        None if !user.is_empty() => a.push(format!("/u:{user}")),
        None => {}
    }
    a.push("/from-stdin:force".into());
    a
}

/// Adresse Remmina rdp://[utilisateur@]hôte:port (utilisateur encodé).
fn remmina_url(h: &str, p: u16, user: &str) -> String {
    let enc: String = user
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect();
    if user.is_empty() { format!("rdp://{h}:{p}") } else { format!("rdp://{enc}@{h}:{p}") }
}

/// Client RDP du système sous Linux : FreeRDP si le mot de passe est dans le coffre (transmis par
/// l'entrée standard), sinon Remmina qui le demande lui-même.
fn linux_rdp(h: &str, p: u16, user: &str, password: Option<&str>) -> CmdResult<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let freerdp = ["xfreerdp3", "sdl-freerdp3", "xfreerdp"].into_iter().find(|n| in_path(n));
    let remmina = in_path("remmina");
    match (password, freerdp, remmina) {
        (Some(pw), Some(bin), _) => {
            let mut child = Command::new(bin)
                .args(freerdp_args(h, p, user))
                .stdin(Stdio::piped())
                .spawn()
                .map_err(|e| CoreError::Other(format!("{bin} : {e}")))?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "{pw}");
            }
            std::thread::spawn(move || child.wait());
        }
        (_, _, true) => {
            let child = Command::new("remmina").arg("-c").arg(remmina_url(h, p, user)).spawn();
            let mut child = child.map_err(|e| CoreError::Other(format!("remmina : {e}")))?;
            std::thread::spawn(move || child.wait());
        }
        (None, Some(_), false) => {
            return Err(CoreError::Invalid(
                "mot de passe absent du coffre (ou coffre verrouillé) : enregistrez-le dans le coffre ou installez Remmina".into(),
            ))
        }
        (_, None, false) => {
            return Err(CoreError::Invalid(
                "aucun client RDP trouvé : installez FreeRDP (sudo apt install freerdp3-x11) ou Remmina, ou utilisez le bureau à distance intégré".into(),
            ))
        }
    }
    Ok(format!("{h}:{p}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_rdp_arguments() {
        let a = freerdp_args("srv", 3389, "LAB\\admin");
        assert!(a.contains(&"/v:srv:3389".to_string()) && a.contains(&"/d:LAB".to_string()) && a.contains(&"/u:admin".to_string()));
        assert!(!a.iter().any(|x| x.starts_with("/p:")), "jamais de mot de passe sur la ligne de commande");
        assert_eq!(remmina_url("10.0.0.5", 3390, "LAB\\admin"), "rdp://LAB%5Cadmin@10.0.0.5:3390");
        assert_eq!(remmina_url("srv", 3389, ""), "rdp://srv:3389");
    }

    #[test]
    fn external_targets_are_sanitized() {
        assert!(safe_host("192.168.1.10").is_ok());
        assert!(safe_host("switch-01.lan").is_ok());
        assert!(safe_host("fe80::1").is_ok());
        assert!(safe_host("x & calc.exe").is_err());
        assert!(safe_host("-oProxyCommand=x").is_err());
        assert!(safe_host("host\"/c").is_err());
    }

    #[test]
    fn web_urls_are_parsed() {
        let t = parse_web_url("https://192.168.1.1:983").unwrap();
        assert!(t.https && t.host == "192.168.1.1" && t.port == Some(983) && t.rest.is_empty());
        let t = parse_web_url("support.exemple.fr").unwrap();
        assert!(t.https && t.host == "support.exemple.fr" && t.port.is_none());
        let t = parse_web_url("http://[fe80::1]:8080/admin?x=1").unwrap();
        assert!(!t.https && t.host == "fe80::1" && t.port == Some(8080) && t.rest == "/admin?x=1");
        assert_eq!(fmt_url(true, "support.exemple.fr", 443, ""), "https://support.exemple.fr/");
        assert_eq!(fmt_url(true, "192.168.1.1", 983, ""), "https://192.168.1.1:983/");
        assert!(parse_web_url("file:///c:/windows").is_err());
        assert!(parse_web_url("https://a b").is_err());
        assert!(parse_web_url("https://user@host").is_err());
        assert!(parse_web_url("https://x\"&calc").is_err());
    }
}
