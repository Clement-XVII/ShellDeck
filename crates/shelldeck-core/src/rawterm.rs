//! Sessions terminal non-SSH : Telnet (négociation minimale RFC 854/1073/1091), TCP brut et
//! port série. Même contrat que la session SSH : entrées via `SessionInput`, sorties via `EventSink`.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::error::{CoreError, Result};
use crate::model::{EnterKey, FlowControl, Parity, SerialOptions, TermOptions};
use crate::session::{EventSink, SessionEvent, SessionInput};

/// Applique la traduction de la touche Entrée et renvoie aussi l'écho local éventuel.
pub fn translate_input(data: &[u8], opts: &TermOptions) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut out = Vec::with_capacity(data.len() + 2);
    for &b in data {
        if b == b'\r' {
            match opts.enter {
                EnterKey::Cr => out.push(b'\r'),
                EnterKey::Lf => out.push(b'\n'),
                EnterKey::Crlf => out.extend_from_slice(b"\r\n"),
            }
        } else {
            out.push(b);
        }
    }
    let echo = opts.local_echo.then(|| {
        let mut e = Vec::new();
        for &b in data {
            match b {
                b'\r' => e.extend_from_slice(b"\r\n"),
                0x7f => e.extend_from_slice(b"\x08 \x08"),
                _ => e.push(b),
            }
        }
        e
    });
    (out, echo)
}

pub async fn connect_tcp(address: &str, port: u16) -> Result<TcpStream> {
    let target = format!("{}:{port}", address.trim());
    let s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target))
        .await
        .map_err(|_| CoreError::Connect(format!("délai dépassé vers {target}")))?
        .map_err(|e| CoreError::Connect(format!("{target} : {e}")))?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

// ───────────────────────────── TCP brut ─────────────────────────────

pub async fn run_raw(stream: TcpStream, opts: TermOptions, mut rx: UnboundedReceiver<SessionInput>, sink: EventSink) {
    let (mut rd, mut wr) = stream.into_split();
    let mut buf = vec![0u8; 16 * 1024];
    let reason = loop {
        tokio::select! {
            n = rd.read(&mut buf) => match n {
                Ok(0) => break Some("connexion fermée par le distant".to_string()),
                Ok(n) => sink(SessionEvent::data(&buf[..n])),
                Err(e) => break Some(e.to_string()),
            },
            input = rx.recv() => match input {
                Some(SessionInput::Data(d)) => {
                    let (out, echo) = translate_input(&d, &opts);
                    if let Some(e) = echo { sink(SessionEvent::data(&e)); }
                    if let Err(e) = wr.write_all(&out).await { break Some(e.to_string()); }
                }
                Some(SessionInput::Resize { .. }) => {}
                Some(SessionInput::Close) | None => break Some("fermée par l'utilisateur".into()),
            },
        }
    };
    sink(SessionEvent::Closed { reason, exit_status: None });
}

// ───────────────────────────── Telnet ─────────────────────────────

/// Taille maximale conservée d'une sous-négociation Telnet.
const SB_MAX: usize = 512;
const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

#[derive(Default)]
enum TState {
    #[default]
    Data,
    Iac,
    Cmd(u8),
    Sb(Vec<u8>),
    SbIac(Vec<u8>),
}

/// Décodeur Telnet : sépare les données affichables des négociations et prépare les réponses.
#[derive(Default)]
pub struct Telnet {
    state: TState,
    pub naws: bool,
    pub remote_echo: bool,
    answered: std::collections::HashSet<(u8, u8)>,
    pub cols: u16,
    pub rows: u16,
}

impl Telnet {
    pub fn naws_packet(&self) -> Vec<u8> {
        let mut p = vec![IAC, SB, OPT_NAWS];
        for b in self.cols.to_be_bytes().into_iter().chain(self.rows.to_be_bytes()) {
            p.push(b);
            if b == IAC {
                p.push(IAC);
            }
        }
        p.extend_from_slice(&[IAC, SE]);
        p
    }

    /// Renvoie (données à afficher, octets à répondre au serveur).
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut data, mut reply) = (Vec::with_capacity(input.len()), Vec::new());
        for &b in input {
            self.state = match std::mem::take(&mut self.state) {
                TState::Data if b == IAC => TState::Iac,
                TState::Data => {
                    data.push(b);
                    TState::Data
                }
                TState::Iac => match b {
                    IAC => {
                        data.push(IAC);
                        TState::Data
                    }
                    WILL | WONT | DO | DONT => TState::Cmd(b),
                    SB => TState::Sb(Vec::new()),
                    _ => TState::Data, // NOP, GA, etc.
                },
                TState::Cmd(cmd) => {
                    self.negotiate(cmd, b, &mut reply);
                    TState::Data
                }
                TState::Sb(mut v) if b == IAC => {
                    v.truncate(512);
                    TState::SbIac(v)
                }
                TState::Sb(mut v) => {
                    // Tampon plafonné : au-delà de 512 octets, la sous-négociation est ignorée
                    // jusqu'à IAC SE (un serveur hostile ne peut pas faire grossir la mémoire).
                    if v.len() < SB_MAX {
                        v.push(b);
                    }
                    TState::Sb(v)
                }
                TState::SbIac(v) if b == SE => {
                    if v.first() == Some(&OPT_TTYPE) && v.get(1) == Some(&1) {
                        reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                        reply.extend_from_slice(b"XTERM-256COLOR");
                        reply.extend_from_slice(&[IAC, SE]);
                    }
                    TState::Data
                }
                TState::SbIac(mut v) => {
                    if v.len() < SB_MAX {
                        v.push(b);
                    }
                    TState::Sb(v)
                }
            };
        }
        (data, reply)
    }

    fn negotiate(&mut self, cmd: u8, opt: u8, reply: &mut Vec<u8>) {
        let answer = match (cmd, opt) {
            (DO, OPT_NAWS) => {
                self.naws = true;
                Some(WILL)
            }
            (DO, OPT_TTYPE) => Some(WILL),
            (DO, _) => Some(WONT),
            (DONT, _) => Some(WONT),
            (WILL, OPT_ECHO) => {
                self.remote_echo = true;
                Some(DO)
            }
            (WILL, OPT_SGA) => Some(DO),
            (WILL, _) => Some(DONT),
            (WONT, OPT_ECHO) => {
                self.remote_echo = false;
                Some(DONT)
            }
            (WONT, _) => Some(DONT),
            _ => None,
        };
        if let Some(a) = answer {
            // Évite les boucles de négociation : une seule réponse par (commande, option).
            if self.answered.insert((cmd, opt)) {
                reply.extend_from_slice(&[IAC, a, opt]);
                if a == WILL && opt == OPT_NAWS {
                    reply.extend(self.naws_packet());
                }
            }
        }
    }
}

pub async fn run_telnet(
    stream: TcpStream,
    opts: TermOptions,
    cols: u32,
    rows: u32,
    mut rx: UnboundedReceiver<SessionInput>,
    sink: EventSink,
) {
    let (mut rd, mut wr) = stream.into_split();
    let mut tn = Telnet {
        cols: cols as u16,
        rows: rows as u16,
        ..Default::default()
    };
    let mut buf = vec![0u8; 16 * 1024];
    let reason = loop {
        tokio::select! {
            n = rd.read(&mut buf) => match n {
                Ok(0) => break Some("connexion fermée par le distant".to_string()),
                Ok(n) => {
                    let (data, reply) = tn.feed(&buf[..n]);
                    if !data.is_empty() { sink(SessionEvent::data(&data)); }
                    if !reply.is_empty() && wr.write_all(&reply).await.is_err() { break Some("écriture impossible".into()); }
                }
                Err(e) => break Some(e.to_string()),
            },
            input = rx.recv() => match input {
                Some(SessionInput::Data(d)) => {
                    let (out, echo) = translate_input(&d, &opts);
                    if let Some(e) = echo.filter(|_| !tn.remote_echo) { sink(SessionEvent::data(&e)); }
                    let mut esc = Vec::with_capacity(out.len());
                    for b in out { esc.push(b); if b == IAC { esc.push(IAC); } }
                    if let Err(e) = wr.write_all(&esc).await { break Some(e.to_string()); }
                }
                Some(SessionInput::Resize { cols, rows }) => {
                    tn.cols = cols as u16;
                    tn.rows = rows as u16;
                    if tn.naws { let _ = wr.write_all(&tn.naws_packet()).await; }
                }
                Some(SessionInput::Close) | None => break Some("fermée par l'utilisateur".into()),
            },
        }
    };
    sink(SessionEvent::Closed { reason, exit_status: None });
}

// ───────────────────────────── Série ─────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialPortInfo {
    pub name: String,
    pub description: String,
}

pub fn list_serial_ports() -> Vec<SerialPortInfo> {
    serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let description = match p.port_type {
                serialport::SerialPortType::UsbPort(u) => {
                    let mut d = [u.manufacturer, u.product].into_iter().flatten().collect::<Vec<_>>().join(" ");
                    if d.is_empty() {
                        d = "USB".into();
                    }
                    format!("{d} (VID {:04X} / PID {:04X})", u.vid, u.pid)
                }
                serialport::SerialPortType::BluetoothPort => "Bluetooth".into(),
                serialport::SerialPortType::PciPort => "PCI".into(),
                serialport::SerialPortType::Unknown => String::new(),
            };
            SerialPortInfo { name: p.port_name, description }
        })
        .collect()
}

pub fn open_serial(o: &SerialOptions) -> Result<Box<dyn serialport::SerialPort>> {
    let name = o
        .port
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| CoreError::Invalid("aucun port série sélectionné".into()))?;
    serialport::new(name, o.baud_rate)
        .data_bits(match o.data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match o.parity {
            Parity::None => serialport::Parity::None,
            Parity::Odd => serialport::Parity::Odd,
            Parity::Even => serialport::Parity::Even,
        })
        .stop_bits(if o.stop_bits == 2 { serialport::StopBits::Two } else { serialport::StopBits::One })
        .flow_control(match o.flow_control {
            FlowControl::None => serialport::FlowControl::None,
            FlowControl::Software => serialport::FlowControl::Software,
            FlowControl::Hardware => serialport::FlowControl::Hardware,
        })
        .timeout(Duration::from_millis(50))
        .open()
        .map_err(|e| CoreError::Connect(format!("{name} : {e}")))
}

pub async fn run_serial(
    port: Box<dyn serialport::SerialPort>,
    opts: TermOptions,
    mut rx: UnboundedReceiver<SessionInput>,
    sink: EventSink,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let reader = match port.try_clone() {
        Ok(r) => r,
        Err(e) => {
            sink(SessionEvent::Closed { reason: Some(e.to_string()), exit_status: None });
            return;
        }
    };
    let writer = Arc::new(Mutex::new(port));
    let (err_tx, mut err_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    // Lecture bloquante dans un thread dédié (le port série n'est pas asynchrone).
    {
        let (stop, sink) = (stop.clone(), sink.clone());
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(0) => {}
                    Ok(n) => sink(SessionEvent::data(&buf[..n])),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(e) => {
                        let _ = err_tx.send(e.to_string());
                        break;
                    }
                }
            }
        });
    }
    let reason = loop {
        tokio::select! {
            e = err_rx.recv() => break e.or(Some("port fermé".into())),
            input = rx.recv() => match input {
                Some(SessionInput::Data(d)) => {
                    let (out, echo) = translate_input(&d, &opts);
                    if let Some(e) = echo { sink(SessionEvent::data(&e)); }
                    let w = writer.clone();
                    let r = tokio::task::spawn_blocking(move || w.lock().unwrap().write_all(&out)).await;
                    if let Ok(Err(e)) = r { break Some(e.to_string()); }
                }
                Some(SessionInput::Resize { .. }) => {}
                Some(SessionInput::Close) | None => break Some("fermée par l'utilisateur".into()),
            },
        }
    };
    stop.store(true, Ordering::Relaxed);
    sink(SessionEvent::Closed { reason, exit_status: None });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telnet_subnegotiation_buffer_is_bounded() {
        let mut t = Telnet { cols: 80, rows: 24, ..Default::default() };
        let mut flood = vec![IAC, SB, 99];
        flood.extend(std::iter::repeat_n(b'A', 1_000_000));
        let (data, _) = t.feed(&flood);
        assert!(data.is_empty());
        match &t.state {
            TState::Sb(v) => assert!(v.len() <= SB_MAX),
            _ => panic!("sous-négociation attendue"),
        }
        // Fin de sous-négociation : retour au texte normal.
        let (data, _) = t.feed(&[IAC, SE, b'o', b'k']);
        assert_eq!(data, b"ok");
    }

    #[test]
    fn telnet_negotiation_and_data() {
        let mut t = Telnet { cols: 80, rows: 24, ..Default::default() };
        // DO NAWS, WILL ECHO, DO LINEMODE(34), texte avec IAC IAC.
        let (data, reply) = t.feed(&[IAC, DO, OPT_NAWS, IAC, WILL, OPT_ECHO, IAC, DO, 34, b'h', b'i', IAC, IAC]);
        assert_eq!(data, vec![b'h', b'i', IAC]);
        assert!(t.naws && t.remote_echo);
        assert!(reply.starts_with(&[IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE]));
        assert!(reply.windows(3).any(|w| w == [IAC, DO, OPT_ECHO]));
        assert!(reply.windows(3).any(|w| w == [IAC, WONT, 34]));
        // Pas de seconde réponse à une négociation répétée.
        let (_, again) = t.feed(&[IAC, DO, 34]);
        assert!(again.is_empty());
        // Sous-négociation TTYPE SEND.
        let (_, tt) = t.feed(&[IAC, SB, OPT_TTYPE, 1, IAC, SE]);
        assert!(tt.ends_with(&[IAC, SE]) && tt.windows(5).any(|w| w == b"XTERM"));
    }

    #[test]
    fn enter_translation_and_echo() {
        let o = TermOptions { local_echo: true, enter: EnterKey::Crlf };
        let (out, echo) = translate_input(b"ok\r", &o);
        assert_eq!(out, b"ok\r\n");
        assert_eq!(echo.unwrap(), b"ok\r\n");
    }
}
