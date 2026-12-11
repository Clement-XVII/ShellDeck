//! shelldeck-rdp : client RDP de ShellDeck (IronRDP), piloté par l'application.
//!
//! Entrée standard (lignes JSON) :
//! - 1re ligne : paramètres de connexion ([`Params`]) ;
//! - ensuite : commandes ([`Cmd`]) : clavier, souris, redimensionnement, réponse sur le certificat,
//!   presse-papiers local (`clipText`, `clipFiles`).
//!
//! Sortie standard (trames binaires `[type u8][longueur u32 LE][contenu]`) :
//! - 1 = image : x, y, largeur, hauteur (u16 LE) puis pixels RGBA ;
//! - 2 = événement JSON ([`Event`]) ;
//! - 3 = curseur : point chaud x, y, largeur, hauteur (u16 LE) puis pixels RGBA.
//!
//! Le certificat du serveur est soumis à l'application (empreinte SHA-256 de la clé publique)
//! AVANT l'authentification réseau (NLA) : aucun identifiant n'est envoyé à un serveur refusé.
//!
//! Presse-papiers (canal CLIPRDR, voir [`clip`]) : texte dans les deux sens, fichiers du poste
//! vers le serveur (glisser-déposer).

mod clip;

use std::time::Duration;

use anyhow::Context as _;
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{ClientConnector, ConnectionResult, Credentials, DesktopSize};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc;
use ironrdp_pdu::rdp::capability_sets::{client_codecs_capabilities, MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::CompressionType;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{fast_path, ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{single_sequence_step_read, split_tokio_framed, FramedWrite as _};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Params {
    host: String,
    port: u16,
    username: String,
    #[serde(default)]
    domain: Option<String>,
    password: String,
    width: u16,
    height: u16,
}

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
enum Cmd {
    Cert { accept: bool },
    Key { code: u16, down: bool },
    Unicode { ch: char, down: bool },
    Move { x: u16, y: u16 },
    Button { b: u8, down: bool },
    Wheel { vertical: bool, units: i16 },
    Resize { w: u16, h: u16 },
    ReleaseAll,
    Sync { caps: bool, num: bool, scroll: bool },
    /// Le presse-papiers local contient ce texte : il est proposé au serveur.
    ClipText { text: String },
    /// Fichiers / dossiers locaux à proposer au serveur (coller dans l'Explorateur distant).
    ClipFiles { paths: Vec<String> },
    Close,
}

#[derive(Serialize)]
#[serde(tag = "t", rename_all = "camelCase")]
enum Event {
    /// Empreinte à valider par l'application (réponse : commande `cert`).
    Cert { fingerprint: String },
    Connected { w: u16, h: u16 },
    Size { w: u16, h: u16 },
    Pointer { visible: bool },
    Closed { reason: String },
    /// `kind` : `auth`, `connect`, `cert` ou `other`.
    Error { kind: &'static str, message: String },
    /// Problème non bloquant pendant la session (presse-papiers, fichiers) : la session continue.
    Warning { message: String },
    /// Texte copié côté serveur.
    ClipText { text: String },
    /// Progression de l'envoi d'un fichier (nom relatif au dossier copié, séparateur `\`).
    FileProgress { name: String, done: u64, total: u64 },
    /// Tous les octets des fichiers proposés ont été servis.
    ClipFilesDone,
}

type Out = mpsc::Sender<Vec<u8>>;

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 5);
    v.push(kind);
    v.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(payload);
    v
}

async fn emit(out: &Out, e: &Event) {
    let _ = out.send(frame(2, &serde_json::to_vec(e).unwrap_or_default())).await;
}

#[tokio::main]
async fn main() {
    // Toutes les écritures sur la sortie standard passent par une seule tâche (trames entières).
    let (out, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(buf) = out_rx.recv().await {
            if stdout.write_all(&buf).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let result = async {
        let first = lines.next_line().await?.context("paramètres absents")?;
        let params: Params = serde_json::from_str(&first).context("paramètres illisibles")?;
        run(params, &mut lines, &out).await
    }
    .await;
    match result {
        Ok(reason) => emit(&out, &Event::Closed { reason }).await,
        Err(e) => {
            let (kind, message) = classify(&e);
            emit(&out, &Event::Error { kind, message }).await;
        }
    }
    drop(out);
    let _ = writer.await;
}

/// Catégorie d'erreur pour l'application (invite de mot de passe, alerte certificat…).
fn classify(e: &anyhow::Error) -> (&'static str, String) {
    let msg = format!("{e:#}");
    let low = msg.to_lowercase();
    let kind = if low.contains("certificat") {
        "cert"
    } else if ["logon", "credssp", "authentication", "access denied", "0xc000006d", "0x8009030c", "sec_e_logon_denied", "password"]
        .iter()
        .any(|k| low.contains(k))
    {
        "auth"
    } else if low.contains("tcp connect") || low.contains("connexion tcp") {
        "connect"
    } else {
        "other"
    };
    (kind, msg)
}

/// Disposition du clavier de ce poste (KLID), transmise au serveur.
fn keyboard_layout() -> u32 {
    #[cfg(windows)]
    {
        // SAFETY : appel sans effet de bord ; 0 = fil courant.
        let hkl = unsafe { windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyboardLayout(0) } as usize;
        (hkl & 0xFFFF) as u32
    }
    #[cfg(not(windows))]
    {
        0x0409
    }
}

fn client_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "ShellDeck".into()).chars().take(15).collect()
}

fn connector_config(p: &Params) -> anyhow::Result<ironrdp_connector::Config> {
    let codecs = client_codecs_capabilities(&[]).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(ironrdp_connector::Config {
        desktop_size: DesktopSize { width: p.width.clamp(200, 8192), height: p.height.clamp(200, 8192) },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword { username: p.username.clone(), password: p.password.clone() },
        domain: p.domain.clone().filter(|d| !d.is_empty()),
        client_build: 0,
        client_name: client_name(),
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: keyboard_layout(),
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(ironrdp_connector::BitmapConfig { lossy_compression: true, color_depth: 32, codecs }),
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: MajorPlatformType::WINDOWS,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: Default::default(),
        license_cache: None,
        timezone_info: Default::default(),
        compression_type: Some(CompressionType::K64),
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    })
}

type Lines = tokio::io::Lines<BufReader<tokio::io::Stdin>>;

async fn run(p: Params, lines: &mut Lines, out: &Out) -> anyhow::Result<String> {
    let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((p.host.as_str(), p.port)))
        .await
        .context("connexion TCP : délai dépassé")?
        .context("connexion TCP impossible")?;
    stream.set_nodelay(true).ok();
    let client_addr = stream.local_addr()?;
    let mut framed = ironrdp_tokio::TokioFramed::new(stream);

    let drdynvc = ironrdp_dvc::DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
    let cliprdr = ironrdp_cliprdr::CliprdrClient::new(Box::new(clip::Backend::default()));
    let mut connector =
        ClientConnector::new(connector_config(&p)?, client_addr).with_static_channel(drdynvc).with_static_channel(cliprdr);

    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await?;
    let (initial, leftover) = framed.into_inner();
    let (tls, cert) = ironrdp_tls::upgrade(initial, &p.host).await.context("négociation TLS")?;
    let public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .context("clé publique du certificat illisible")?
        .to_owned();

    // Validation du certificat par l'application (premier usage / changement) avant toute
    // transmission d'identifiants.
    let fingerprint = format!("SHA256:{}", b64(&sha2::Sha256::digest(&public_key)));
    emit(out, &Event::Cert { fingerprint }).await;
    // Commandes de presse-papiers reçues avant la session : rejouées une fois connecté.
    let mut early = Vec::new();
    loop {
        let line = lines.next_line().await?.context("application fermée")?;
        match serde_json::from_str::<Cmd>(&line) {
            Ok(Cmd::Cert { accept: true }) => break,
            Ok(Cmd::Cert { accept: false }) | Ok(Cmd::Close) => anyhow::bail!("certificat du serveur refusé"),
            Ok(c @ (Cmd::ClipText { .. } | Cmd::ClipFiles { .. })) => early.push(c),
            _ => {}
        }
    }

    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new_with_leftover(tls, leftover);
    let result = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut ReqwestNetworkClient::new(),
        p.host.clone().into(),
        public_key,
        None,
    )
    .await
    .context("authentification")?;

    let result = match result {
        ironrdp_connector::ConnectionOutcome::Connected(r) => r,
        ironrdp_connector::ConnectionOutcome::Redirected(_) => anyhow::bail!("redirection vers un autre serveur (ferme RDS) non prise en charge"),
    };
    session(framed, result, lines, out, early).await
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
    }
    s
}

/// Pixels RGBA d'un rectangle de l'image.
fn rect_frame(image: &DecodedImage, r: &ironrdp_pdu::geometry::InclusiveRectangle) -> Option<Vec<u8>> {
    let (w, h) = (image.width(), image.height());
    let (left, top) = (r.left.min(w.saturating_sub(1)), r.top.min(h.saturating_sub(1)));
    let (right, bottom) = (r.right.min(w - 1), r.bottom.min(h - 1));
    if right < left || bottom < top {
        return None;
    }
    let (rw, rh) = (right - left + 1, bottom - top + 1);
    let stride = image.stride();
    let data = image.data();
    let mut payload = Vec::with_capacity(8 + usize::from(rw) * usize::from(rh) * 4);
    for v in [left, top, rw, rh] {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    for y in top..=bottom {
        let start = usize::from(y) * stride + usize::from(left) * 4;
        let row = &data[start..start + usize::from(rw) * 4];
        // Format RgbA32 : l'alpha n'est pas significatif.
        for px in row.as_chunks::<4>().0 {
            payload.extend_from_slice(&[px[0], px[1], px[2], 255]);
        }
    }
    Some(frame(1, &payload))
}

async fn session(
    framed: ironrdp_tokio::TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    result: ConnectionResult,
    lines: &mut Lines,
    out: &Out,
    early: Vec<Cmd>,
) -> anyhow::Result<String> {
    let (mut reader, mut writer) = split_tokio_framed(framed);
    let size = result.desktop_size;
    let mut image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
    let activation_factory = result.activation_factory;
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    emit(out, &Event::Connected { w: size.width, h: size.height }).await;

    let mut input = Database::new();
    let mut clip = clip::ClipCtl::default();
    // Parcours des dossiers à copier hors de la boucle (disques lents, milliers de fichiers) ;
    // `files_gen` écarte un parcours devenu obsolète (nouveau contenu local entre-temps).
    let (files_tx, mut files_rx) = mpsc::channel::<(u64, Result<clip::FileSet, String>)>(4);
    let mut files_gen = 0u64;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut early = early.into_iter();
    loop {
        let input_ev = match early.next() {
            Some(cmd) => Input::Cmd(cmd),
            None => tokio::select! {
                frame = reader.read_pdu() => {
                    let (action, payload) = frame.context("lecture")?;
                    Input::Pdu(action, payload)
                }
                line = lines.next_line() => {
                    let Some(line) = line? else { return Ok("application fermée".into()) };
                    let Ok(cmd) = serde_json::from_str::<Cmd>(&line) else { continue };
                    Input::Cmd(cmd)
                }
                Some((generation, set)) = files_rx.recv() => Input::Files(generation, set),
                _ = tick.tick() => Input::Tick,
            },
        };
        let mut clip_out = clip::Output::default();
        let outputs: Vec<ActiveStageOutput> = match input_ev {
            Input::Pdu(action, payload) => stage.process(&mut image, action, &payload, reader.last_read_at())?,
            Input::Tick => {
                clip_out = clip.tick(&mut stage);
                vec![]
            }
            Input::Files(generation, set) => {
                if generation == files_gen {
                    match set {
                        Ok(set) => {
                            if set.skipped > 0 {
                                let message = format!("{} élément(s) ignoré(s) : nom invalide, chemin trop long ou illisible", set.skipped);
                                emit(out, &Event::Warning { message }).await;
                            }
                            clip_out = clip.local_files(&mut stage, set);
                        }
                        Err(message) => emit(out, &Event::Warning { message }).await,
                    }
                }
                vec![]
            }
            Input::Cmd(cmd) => {
                let ops = match cmd {
                    Cmd::Key { code, down } => {
                        let sc = Scancode::from_u16(code);
                        vec![if down { Operation::KeyPressed(sc) } else { Operation::KeyReleased(sc) }]
                    }
                    Cmd::Unicode { ch, down } => vec![if down { Operation::UnicodeKeyPressed(ch) } else { Operation::UnicodeKeyReleased(ch) }],
                    Cmd::Move { x, y } => vec![Operation::MouseMove(MousePosition { x, y })],
                    Cmd::Button { b, down } => match MouseButton::from_idx(usize::from(b)) {
                        Some(btn) => vec![if down { Operation::MouseButtonPressed(btn) } else { Operation::MouseButtonReleased(btn) }],
                        None => vec![],
                    },
                    Cmd::Wheel { vertical, units } => vec![Operation::WheelRotations(WheelRotations { is_vertical: vertical, rotation_units: units })],
                    Cmd::ReleaseAll => {
                        let events = input.release_all();
                        for o in stage.process_fastpath_input(&mut image, &events)? {
                            if let ActiveStageOutput::ResponseFrame(f) = o {
                                writer.write_all(&f).await?;
                            }
                        }
                        vec![]
                    }
                    Cmd::Sync { caps, num, scroll } => {
                        let ev = ironrdp_input::synchronize_event(scroll, num, caps, false);
                        for o in stage.process_fastpath_input(&mut image, &[ev])? {
                            if let ActiveStageOutput::ResponseFrame(f) = o {
                                writer.write_all(&f).await?;
                            }
                        }
                        vec![]
                    }
                    Cmd::Resize { w, h } => {
                        let (w, h) = ironrdp_displaycontrol::pdu::MonitorLayoutEntry::adjust_display_size(u32::from(w), u32::from(h));
                        if let Some(frame) = stage.encode_resize(w, h, None, None) {
                            writer.write_all(&frame?).await?;
                        }
                        vec![]
                    }
                    Cmd::Close => {
                        let outs = stage.graceful_shutdown()?;
                        for o in outs {
                            if let ActiveStageOutput::ResponseFrame(f) = o {
                                writer.write_all(&f).await?;
                            }
                        }
                        return Ok("fermée".into());
                    }
                    Cmd::ClipText { text } => {
                        files_gen += 1;
                        clip_out = clip.local_text(&mut stage, text);
                        vec![]
                    }
                    Cmd::ClipFiles { paths } => {
                        files_gen += 1;
                        let (generation, tx) = (files_gen, files_tx.clone());
                        tokio::task::spawn_blocking(move || {
                            let set = clip::build_file_set(&paths, clip::MAX_FILES);
                            let _ = tx.blocking_send((generation, set));
                        });
                        vec![]
                    }
                    Cmd::Cert { .. } => vec![],
                };
                if ops.is_empty() {
                    vec![]
                } else {
                    let events = input.apply(ops);
                    stage.process_fastpath_input(&mut image, &events)?
                }
            }
        };

        for o in outputs {
            match o {
                ActiveStageOutput::ResponseFrame(f) => writer.write_all(&f).await?,
                ActiveStageOutput::GraphicsUpdate(r) => {
                    if let Some(f) = rect_frame(&image, &r) {
                        out.send(f).await.ok();
                    }
                }
                ActiveStageOutput::PointerDefault => emit(out, &Event::Pointer { visible: true }).await,
                ActiveStageOutput::PointerHidden => emit(out, &Event::Pointer { visible: false }).await,
                ActiveStageOutput::PointerBitmap(ptr) => {
                    let mut payload = Vec::with_capacity(8 + ptr.bitmap_data.len());
                    for v in [ptr.hotspot_x, ptr.hotspot_y, ptr.width, ptr.height] {
                        payload.extend_from_slice(&v.to_le_bytes());
                    }
                    payload.extend_from_slice(&ptr.bitmap_data);
                    out.send(frame(3, &payload)).await.ok();
                }
                ActiveStageOutput::DeactivateAll => {
                    // Séquence de désactivation-réactivation (changement de résolution…).
                    let mut seq = activation_factory.create();
                    let mut buf = WriteBuf::new();
                    loop {
                        let written = single_sequence_step_read(&mut reader, &mut seq, &mut buf).await?;
                        if written.size().is_some() {
                            writer.write_all(buf.filled()).await?;
                        }
                        if let ConnectionActivationState::Finalized { desktop_size, share_id, enable_server_pointer, pointer_software_rendering, .. } =
                            seq.connection_activation_state()
                        {
                            image = DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                            stage.set_fastpath_processor(
                                fast_path::ProcessorBuilder {
                                    io_channel_id: seq.io_channel_id(),
                                    user_channel_id: seq.user_channel_id(),
                                    share_id,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                }
                                .build(),
                            );
                            stage.set_share_id(share_id);
                            stage.set_enable_server_pointer(enable_server_pointer);
                            emit(out, &Event::Size { w: desktop_size.width, h: desktop_size.height }).await;
                            break;
                        }
                    }
                }
                ActiveStageOutput::Terminate(reason) => return Ok(reason.to_string()),
                _ => {}
            }
        }

        // Presse-papiers : rappels du canal survenus pendant le traitement ci-dessus.
        let more = clip.pump(&mut stage);
        for f in clip_out.frames.iter().chain(&more.frames) {
            writer.write_all(f).await?;
        }
        for e in clip_out.events.iter().chain(&more.events) {
            emit(out, e).await;
        }
    }
}

enum Input {
    Pdu(ironrdp_pdu::Action, bytes::BytesMut),
    Cmd(Cmd),
    Files(u64, Result<clip::FileSet, String>),
    Tick,
}
