//! Shell local intégré (PowerShell, cmd, WSL, Git Bash, bash…) dans un pseudo-terminal
//! (ConPTY sous Windows) et « Ouvrir avec OpenSSH système ».
//!
//! Sécurité : l'interface ne transmet jamais une commande à exécuter, seulement l'identifiant
//! d'un profil **détecté ici** (exécutables connus) ; pour OpenSSH, les arguments sont construits
//! à partir de l'hôte de l'inventaire et les options passent par la validation de
//! `ssh::options` (ProxyCommand, LocalCommand, Include… refusés). Aucun secret n'est transmis :
//! le mot de passe se saisit dans le terminal. Le shell tourne avec le compte de l'utilisateur.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use serde::Serialize;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::error::{CoreError, Result};
use crate::inventory::Inventory;
use crate::model::Protocol;
use crate::session::{EventSink, SessionEvent, SessionInput};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellProfile {
    pub id: String,
    pub name: String,
    #[serde(skip)]
    pub program: String,
    #[serde(skip)]
    pub args: Vec<String>,
}

fn which(exe: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(exe)).find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn wsl_distros() -> Vec<String> {
    use std::os::windows::process::CommandExt;
    let Ok(out) = std::process::Command::new("wsl.exe").args(["-l", "-q"]).creation_flags(0x0800_0000).output() else {
        return vec![];
    };
    // `wsl -l` écrit en UTF-16LE.
    let u16s: Vec<u16> = out.stdout.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16_lossy(&u16s)
        .lines()
        .map(|l| l.trim().trim_matches('\0').to_string())
        .filter(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)))
        .collect()
}

/// Profils de shell disponibles sur ce poste.
pub fn detect_profiles() -> Vec<ShellProfile> {
    let mut v = Vec::new();
    let mut add = |id: &str, name: &str, program: String, args: &[&str]| {
        v.push(ShellProfile { id: id.into(), name: name.into(), program, args: args.iter().map(|s| s.to_string()).collect() });
    };
    #[cfg(windows)]
    {
        if let Some(p) = which("pwsh.exe") {
            add("pwsh", "PowerShell 7", p, &["-NoLogo"]);
        }
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        add("powershell", "Windows PowerShell", format!("{sys}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), &["-NoLogo"]);
        add("cmd", "Invite de commandes", format!("{sys}\\System32\\cmd.exe"), &[]);
        for d in wsl_distros() {
            v.push(ShellProfile {
                id: format!("wsl:{d}"),
                name: format!("WSL : {d}"),
                program: format!("{sys}\\System32\\wsl.exe"),
                args: vec!["-d".into(), d.clone(), "--cd".into(), "~".into()],
            });
        }
        let git = ["ProgramFiles", "ProgramW6432", "LOCALAPPDATA"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .flat_map(|b| [format!("{b}\\Git\\bin\\bash.exe"), format!("{b}\\Programs\\Git\\bin\\bash.exe")])
            .find(|p| std::path::Path::new(p).is_file());
        if let Some(g) = git {
            v.push(ShellProfile { id: "gitbash".into(), name: "Git Bash".into(), program: g, args: vec!["--login".into(), "-i".into()] });
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(sh) = std::env::var("SHELL") {
            add("login", "Shell de connexion", sh, &["-l"]);
        }
        for (id, exe) in [("bash", "bash"), ("zsh", "zsh"), ("fish", "fish"), ("sh", "sh")] {
            if let Some(p) = which(exe) {
                add(id, exe, p, &[]);
            }
        }
    }
    v
}

/// Commande `ssh` du système pour un hôte de l'inventaire (avec rebond éventuel).
pub fn system_ssh_profile(inv: &Inventory, host_id: uuid::Uuid) -> Result<ShellProfile> {
    let h = inv.host(host_id)?;
    if h.protocol != Protocol::Ssh {
        return Err(CoreError::Invalid(format!("{} n'est pas un hôte SSH", h.name)));
    }
    let exe = if cfg!(windows) { "ssh.exe" } else { "ssh" };
    let program = which(exe).ok_or_else(|| {
        CoreError::NotFound("client OpenSSH du système introuvable (fonctionnalité Windows « Client OpenSSH »)".into())
    })?;
    let target = |hh: &crate::model::Host| match hh.username.as_deref().filter(|u| !u.trim().is_empty()) {
        Some(u) => format!("{u}@{}", hh.address.trim()),
        None => hh.address.trim().to_string(),
    };
    let mut args = vec!["-p".to_string(), h.effective_port().to_string()];
    if let Some(j) = h.ssh.jump_host_id {
        let jh = inv.host(j)?;
        args.push("-J".into());
        args.push(format!("{}:{}", target(jh), jh.effective_port()));
    }
    for o in crate::ssh::options::openssh_args(&h.ssh.extra_options)? {
        args.push("-o".into());
        args.push(o);
    }
    // Ne jamais transformer un nom d'hôte en option (« -oProxyCommand=… »).
    let t = target(h);
    if t.starts_with('-') || h.address.trim().is_empty() {
        return Err(CoreError::Invalid("adresse d'hôte invalide".into()));
    }
    args.push("--".into());
    args.push(t);
    Ok(ShellProfile { id: format!("ssh:{host_id}"), name: format!("{} (OpenSSH système)", h.name), program, args })
}

/// Lance le profil dans un pseudo-terminal ; renvoie quand le processus se termine.
/// `env` : variables non secrètes ajoutées (contexte d'hôte).
pub async fn run(
    profile: ShellProfile,
    cols: u16,
    rows: u16,
    env: Vec<(String, String)>,
    initial_input: Option<zeroize::Zeroizing<Vec<u8>>>,
    mut rx: UnboundedReceiver<SessionInput>,
    sink: EventSink,
) -> Result<()> {
    let pty = native_pty_system();
    let pair = pty
        .openpty(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
        .map_err(|e| CoreError::Other(format!("pseudo-terminal : {e}")))?;
    let mut cmd = CommandBuilder::new(&profile.program);
    cmd.args(&profile.args);
    if let Some(home) = dirs_home() {
        cmd.cwd(home);
    }
    cmd.env("TERM", "xterm-256color");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| CoreError::Other(format!("lancement de {} impossible : {e}", profile.name)))?;
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().map_err(|e| CoreError::Other(e.to_string()))?;
    let writer = Arc::new(Mutex::new(pair.master.take_writer().map_err(|e| CoreError::Other(e.to_string()))?));
    let master = Arc::new(Mutex::new(pair.master));
    let killer = Arc::new(Mutex::new(child.clone_killer()));
    // Saisie initiale (mot de passe lu masqué par le programme lancé), jamais affichée.
    if let Some(data) = initial_input {
        let w = writer.clone();
        let _ = tokio::task::spawn_blocking(move || w.lock().unwrap().write_all(&data)).await;
    }

    // Lecture bloquante dans un thread dédié.
    let out_sink = sink.clone();
    let reader_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out_sink(SessionEvent::data(&buf[..n])),
            }
        }
    });

    // Entrées (frappe, redimensionnement, fermeture).
    let (w, m, k) = (writer.clone(), master.clone(), killer.clone());
    let input_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                SessionInput::Data(d) => {
                    let w = w.clone();
                    let _ = tokio::task::spawn_blocking(move || w.lock().unwrap().write_all(&d)).await;
                }
                SessionInput::Resize { cols, rows } => {
                    let _ = m.lock().unwrap().resize(PtySize { rows: rows as u16, cols: cols as u16, pixel_width: 0, pixel_height: 0 });
                }
                SessionInput::Close => {
                    let _ = k.lock().unwrap().kill();
                    break;
                }
            }
        }
    });

    let status = tokio::task::spawn_blocking(move || child.wait()).await.map_err(|e| CoreError::Other(e.to_string()))?;
    // La tâche d'entrée détient des références au pseudo-terminal : on attend sa fin réelle.
    input_task.abort();
    let _ = input_task.await;
    // Dernières références libérées : ConPTY se ferme et la lecture reçoit sa fin de flux.
    drop(writer);
    drop(killer);
    drop(master);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::task::spawn_blocking(move || reader_thread.join())).await;
    let exit_status = status.ok().map(|s| s.exit_code());
    sink(SessionEvent::Closed { reason: None, exit_status });
    Ok(())
}

fn dirs_home() -> Option<std::path::PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, Host};

    fn inv_with(extra: &str) -> (tempfile::TempDir, Inventory, uuid::Uuid) {
        let dir = tempfile::tempdir().unwrap();
        let mut inv = Inventory::load(dir.path().join("i.json")).unwrap();
        let _ = inv.upsert_folder(Folder { id: uuid::Uuid::new_v4(), name: "x".into(), parent_id: None });
        let mut h: Host = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::new_v4(), "name": "sw", "address": "10.0.0.5", "username": "admin", "port": 2222
        }))
        .unwrap();
        h.ssh.extra_options = extra.into();
        let id = h.id;
        inv.upsert_host(h).unwrap();
        (dir, inv, id)
    }

    #[tokio::test]
    async fn runs_a_process_in_a_pty_and_reports_exit() {
        let (program, args) = if cfg!(windows) {
            (format!("{}\\System32\\cmd.exe", std::env::var("SystemRoot").unwrap_or("C:\\Windows".into())), vec!["/c".to_string(), "echo shelldeck-pty".to_string()])
        } else {
            ("/bin/sh".to_string(), vec!["-c".to_string(), "echo shelldeck-pty".to_string()])
        };
        let profile = ShellProfile { id: "t".into(), name: "test".into(), program, args };
        let out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let closed = Arc::new(Mutex::new(None));
        let (o, c) = (out.clone(), closed.clone());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |e| match e {
            SessionEvent::Data { data } => {
                use base64::Engine;
                let bytes = base64::engine::general_purpose::STANDARD.decode(data).unwrap();
                // ConPTY demande la position du curseur (DSR) au démarrage : un terminal répond
                // (xterm.js le fait dans l'application).
                if bytes.windows(4).any(|w| w == b"\x1b[6n") {
                    let _ = tx.send(SessionInput::Data(b"\x1b[1;1R".to_vec()));
                }
                o.lock().unwrap().extend(bytes)
            }
            SessionEvent::Closed { exit_status, .. } => *c.lock().unwrap() = Some(exit_status),
            SessionEvent::Notice { .. } => {}
        });
        tokio::time::timeout(std::time::Duration::from_secs(20), run(profile, 80, 24, vec![], None, rx, sink))
            .await
            .expect("le processus se termine")
            .unwrap();
        assert!(String::from_utf8_lossy(&out.lock().unwrap()).contains("shelldeck-pty"));
        assert_eq!(*closed.lock().unwrap(), Some(Some(0)));
    }

    #[test]
    fn profiles_are_detected() {
        let p = detect_profiles();
        assert!(!p.is_empty());
        if cfg!(windows) {
            assert!(p.iter().any(|x| x.id == "cmd"));
        }
    }

    #[test]
    fn system_ssh_args_are_validated() {
        let (_d, inv, id) = inv_with("-o HostKeyAlgorithms=+ssh-rsa");
        match system_ssh_profile(&inv, id) {
            Ok(p) => {
                assert!(p.args.windows(2).any(|w| w == ["-p", "2222"]));
                assert!(p.args.windows(2).any(|w| w == ["-o", "HostKeyAlgorithms=+ssh-rsa"]));
                assert_eq!(p.args.last().unwrap(), "admin@10.0.0.5");
                assert!(p.args.contains(&"--".to_string()), "l'hôte ne peut jamais être lu comme une option");
            }
            Err(CoreError::NotFound(_)) => {} // pas de client OpenSSH sur la machine de test
            Err(e) => panic!("{e}"),
        }
        // ProxyCommand refusé : déjà bloqué à l'enregistrement de l'hôte et à la construction.
        assert!(crate::ssh::options::openssh_args("-o ProxyCommand=calc.exe").is_err());
        assert!(crate::ssh::options::openssh_args("LocalCommand x").is_err());
    }
}
