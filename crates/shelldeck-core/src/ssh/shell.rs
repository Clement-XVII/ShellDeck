//! Session interactive SSH : pty + shell / commande / subsystem, pompe d'E/S.

use std::sync::Arc;

use russh::client::Msg;
use russh::{Channel, ChannelMsg};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

use crate::error::{CoreError, Result};
use crate::model::{SshMode, SshOptions};
use crate::session::{EventSink, SessionEvent, SessionInput};
use crate::ssh::Connection;

pub async fn open_channel(conn: &Connection, opts: &SshOptions, cols: u32, rows: u32) -> Result<Channel<Msg>> {
    let ch = conn.handle.channel_open_session().await?;
    let term = opts.term.as_deref().filter(|t| !t.is_empty()).unwrap_or("xterm-256color");
    match opts.mode {
        SshMode::Shell => {
            ch.request_pty(true, term, cols, rows, 0, 0, &[]).await?;
            ch.request_shell(true).await?;
        }
        SshMode::Command => {
            let cmd = opts
                .command
                .as_deref()
                .filter(|c| !c.trim().is_empty())
                .ok_or_else(|| CoreError::Invalid("aucune commande de connexion définie".into()))?;
            ch.request_pty(true, term, cols, rows, 0, 0, &[]).await?;
            ch.exec(true, cmd).await?;
        }
        SshMode::Subsystem => {
            let name = opts
                .subsystem
                .as_deref()
                .filter(|c| !c.trim().is_empty())
                .ok_or_else(|| CoreError::Invalid("aucun subsystem défini".into()))?;
            ch.request_subsystem(true, name).await?;
        }
    }
    Ok(ch)
}

/// Pompe les données entre le canal SSH et l'UI jusqu'à fermeture. `tasks` (redirections de
/// ports) sont arrêtées en même temps que la session.
pub async fn run(
    conn: Arc<Connection>,
    mut ch: Channel<Msg>,
    mut rx: UnboundedReceiver<SessionInput>,
    sink: EventSink,
    tasks: Vec<JoinHandle<()>>,
) {
    let mut exit_status = None;
    let mut reason = None;
    loop {
        tokio::select! {
            msg = ch.wait() => match msg {
                Some(ChannelMsg::Data { ref data }) => sink(SessionEvent::data(data)),
                Some(ChannelMsg::ExtendedData { ref data, .. }) => sink(SessionEvent::data(data)),
                Some(ChannelMsg::ExitStatus { exit_status: s }) => exit_status = Some(s),
                Some(ChannelMsg::ExitSignal { signal_name, error_message, .. }) => {
                    reason = Some(format!("signal {signal_name:?} {error_message}"));
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            input = rx.recv() => match input {
                Some(SessionInput::Data(bytes)) => {
                    if let Err(e) = ch.data(&bytes[..]).await {
                        reason = Some(e.to_string());
                        break;
                    }
                }
                Some(SessionInput::Resize { cols, rows }) => {
                    let _ = ch.window_change(cols, rows, 0, 0).await;
                }
                Some(SessionInput::Close) | None => {
                    let _ = ch.close().await;
                    reason = Some("fermée par l'utilisateur".into());
                    break;
                }
            },
        }
    }
    for t in tasks {
        t.abort();
    }
    conn.disconnect().await;
    sink(SessionEvent::Closed { reason, exit_status });
}
