//! Test de bout en bout du client SSH contre un serveur russh embarqué :
//! épinglage de clé d'hôte (inconnue → acceptée → reconnue → changée = bloquée),
//! authentification par clé du coffre, refus d'une mauvaise clé, aller-retour shell.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use shelldeck_core::history::History;
use shelldeck_core::inventory::Inventory;
use shelldeck_core::mass::{self, MassAction, MassContext, MassEvent, PreparedTarget};
use shelldeck_core::ssh::exec::Interpreter;
use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::model::{Host, SshOptions};
use shelldeck_core::session::{EventSink, SessionEvent, SessionInput};
use shelldeck_core::ssh::{self, shell, AcceptKey};
use shelldeck_core::vault::Vault;
use shelldeck_core::CoreError;
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone)]
struct EchoServer {
    allowed: PublicKey,
    /// Canaux shell : seuls ceux-ci renvoient l'écho des données reçues.
    shells: std::collections::HashSet<ChannelId>,
    mode: AuthMode,
}

/// Mot de passe faux du test de verrouillage, et nombre de tentatives reçues avec lui.
const LOCKOUT_PW: &str = "faux-verrouillage";
static LOCKOUT_ATTEMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Comportement d'authentification du serveur de test.
#[derive(Clone, Default)]
enum AuthMode {
    /// Clé publique uniquement (défaut).
    #[default]
    Key,
    /// Accepte la méthode « none » (comme un Cisco SG : identification dans la console).
    NoneOk,
    /// Refuse « none », n'accepte que ce mot de passe.
    Password(String),
    /// Switch : keyboard-interactive uniquement (ce mot de passe), console avec invite `sw#`.
    Switch(String),
}

impl EchoServer {
    fn check(&self, k: &PublicKey) -> Auth {
        if k.key_data() == self.allowed.key_data() {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }
}

impl server::Handler for EchoServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, _u: &str) -> Result<Auth, Self::Error> {
        Ok(match self.mode {
            AuthMode::NoneOk => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_password(&mut self, _u: &str, pw: &str) -> Result<Auth, Self::Error> {
        if pw == LOCKOUT_PW {
            LOCKOUT_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(match &self.mode {
            AuthMode::Password(p) if p == pw => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_keyboard_interactive<'a>(&'a mut self, _u: &str, _sub: &str, response: Option<server::Response<'a>>) -> Result<Auth, Self::Error> {
        let AuthMode::Switch(expected) = &self.mode else { return Ok(Auth::reject()) };
        Ok(match response {
            None => Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: std::borrow::Cow::Owned(vec![(std::borrow::Cow::Borrowed("Password: "), false)]),
            },
            Some(mut r) => {
                if r.next().is_some_and(|b| b.as_ref() == expected.as_bytes()) {
                    Auth::Accept
                } else {
                    Auth::reject()
                }
            }
        })
    }

    async fn auth_publickey_offered(&mut self, _u: &str, offer: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        Ok(self.check(offer.public_key))
    }

    async fn auth_publickey(&mut self, _u: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        Ok(self.check(key.public_key))
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    /// Comme sshd : connecte la destination demandée et relaie les octets.
    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _oa: &str,
        _op: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Ok(mut sock) = tokio::net::TcpStream::connect((host.to_string(), port as u16)).await else {
            return Ok(()); // refus implicite
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _c: u32,
        _r: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.shells.insert(channel);
        session.channel_success(channel)?;
        let banner: &[u8] = if matches!(self.mode, AuthMode::Switch(_)) { b"bienvenue\r\nsw# " } else { b"bienvenue\r\n" };
        session.data(channel, banner.to_vec())?;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        session.channel_success(channel)?;
        session.data(channel, format!("ran: {cmd}\n").into_bytes())?;
        session.exit_status_request(channel, if cmd.contains("fail") { 3 } else { 0 })?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if self.shells.contains(&channel) {
            session.data(channel, data.to_vec())?;
            // Console de switch : sortie de la commande puis nouvelle invite.
            if matches!(self.mode, AuthMode::Switch(_)) && data.contains(&b'\r') {
                session.data(channel, b"\r\nCisco SG350 v2.5\r\nsw# ".to_vec())?;
            }
        }
        Ok(())
    }
}

/// Démarre un serveur SSH local avec la clé d'hôte donnée ; renvoie le port.
async fn start_server(host_key: PrivateKey, allowed: PublicKey) -> u16 {
    start_server_with(host_key, allowed, russh::Preferred::default()).await
}

async fn start_server_with(host_key: PrivateKey, allowed: PublicKey, preferred: russh::Preferred) -> u16 {
    start_server_full(host_key, allowed, preferred, AuthMode::Key).await
}

async fn start_server_full(host_key: PrivateKey, allowed: PublicKey, preferred: russh::Preferred, mode: AuthMode) -> u16 {
    let methods = match mode {
        AuthMode::Password(_) => russh::MethodSet::from(&[russh::MethodKind::Password][..]),
        AuthMode::Switch(_) => russh::MethodSet::from(&[russh::MethodKind::KeyboardInteractive][..]),
        _ => russh::MethodSet::server_supported(),
    };
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(10),
        preferred,
        methods,
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let cfg = config.clone();
            let h = EchoServer { allowed: allowed.clone(), shells: Default::default(), mode: mode.clone() };
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(cfg, sock, h).await {
                    let _ = running.await;
                }
            });
        }
    });
    port
}

fn random_key() -> PrivateKey {
    PrivateKey::random(&mut rand10::rng(), Algorithm::Ed25519).unwrap()
}

struct Env {
    _dir: tempfile::TempDir,
    inv: Inventory,
    vault: Vault,
    known: Arc<Mutex<KnownHosts>>,
    host_id: Uuid,
    client_pub: PublicKey,
}

fn setup(port: u16) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = Vault::new(dir.path().join("vault.json"));
    vault.create("mot de passe maitre de test").unwrap();
    let key = vault.generate_key("clé test".into(), "test@shelldeck".into()).unwrap();
    let client_pub = PublicKey::from_openssh(key.public_key.as_deref().unwrap()).unwrap();

    let mut inv = Inventory::load(dir.path().join("inv.json")).unwrap();
    let host_id = Uuid::new_v4();
    inv.upsert_host(Host {
        id: host_id,
        folder_id: None,
        name: "local".into(),
        address: "127.0.0.1".into(),
        protocol: Default::default(),
        port: Some(port),
        username: Some("admin".into()),
        key_id: Some(key.id),
        password_id: None,
        paste_secret_ids: vec![],
        paste_folder_ids: vec![],
        mac: None,
        production: false,
        expected_ports: vec![],
        custom: Default::default(),
        doc_url: String::new(),
        web_url: String::new(),
        rdp_target: String::new(),
        icon: String::new(),
        order: None,
        machine_type: Default::default(),
        tags: vec![],
        favorite: false,
        notes: String::new(),
        winrm: Default::default(),
        ssh: SshOptions::default(),
        serial: Default::default(),
        term: Default::default(),
        files: Default::default(),
    })
    .unwrap();
    let known = Arc::new(Mutex::new(KnownHosts::load(dir.path().join("kh.json")).unwrap()));
    Env {
        _dir: dir,
        inv,
        vault,
        known,
        host_id,
        client_pub,
    }
}

async fn try_connect(env: &Env, accept: Option<AcceptKey>) -> Result<ssh::Connection, CoreError> {
    let chain = ssh::build_chain(&env.inv, &env.vault, env.host_id, None, accept)?;
    ssh::connect(chain, env.known.clone()).await
}

#[tokio::test]
async fn host_key_pinning_auth_and_shell_roundtrip() {
    let server_key = random_key();
    // Le port est choisi par l'OS : on prépare l'environnement après le démarrage
    // avec une clé client provisoire, puis on relance avec la vraie clé autorisée.
    let probe_env = setup(1);
    let port = start_server(server_key.clone(), probe_env.client_pub.clone()).await;
    let mut env = probe_env;
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port);
    env.inv.upsert_host(h).unwrap();

    // 1. Clé d'hôte inconnue : refus avec l'empreinte à confirmer.
    let fp = match try_connect(&env, None).await {
        Err(CoreError::UnknownHostKey { host, fingerprint, .. }) => {
            assert_eq!(host, format!("127.0.0.1:{port}"));
            fingerprint
        }
        Err(e) => panic!("attendu UnknownHostKey, obtenu {e}"),
        Ok(_) => panic!("connexion acceptée sans confirmation de la clé d'hôte"),
    };

    // 2. Mauvaise empreinte « acceptée » : toujours refusé.
    let bad = AcceptKey { host: format!("127.0.0.1:{port}"), fingerprint: "SHA256:faux".into() };
    assert!(matches!(try_connect(&env, Some(bad)).await, Err(CoreError::UnknownHostKey { .. })));

    // 3. Empreinte confirmée : connexion + shell interactif.
    let accept = AcceptKey { host: format!("127.0.0.1:{port}"), fingerprint: fp.clone() };
    let conn = try_connect(&env, Some(accept)).await.expect("connexion après acceptation");
    let ch = shell::open_channel(&conn, &SshOptions::default(), 80, 24).await.unwrap();

    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let closed = Arc::new(Mutex::new(false));
    let (r2, c2) = (received.clone(), closed.clone());
    let sink: EventSink = Arc::new(move |e| match e {
        SessionEvent::Data { data } => {
            use base64::Engine;
            r2.lock().unwrap().extend(base64::engine::general_purpose::STANDARD.decode(data).unwrap());
        }
        SessionEvent::Closed { .. } => *c2.lock().unwrap() = true,
        SessionEvent::Notice { .. } => {}
    });
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(shell::run(Arc::new(conn), ch, rx, sink, vec![]));
    tx.send(SessionInput::Data(b"echo ok\r".to_vec())).unwrap();
    tx.send(SessionInput::Resize { cols: 120, rows: 40 }).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let text = String::from_utf8_lossy(&received.lock().unwrap()).to_string();
        if text.contains("bienvenue") && text.contains("echo ok") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "écho non reçu : {text:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tx.send(SessionInput::Close).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    assert!(*closed.lock().unwrap());

    // 4. Reconnexion : la clé est désormais connue, aucune confirmation requise.
    try_connect(&env, None).await.expect("clé d'hôte reconnue");

    // 5. Le serveur change de clé d'hôte : connexion bloquée (alerte MITM).
    let port2 = start_server(random_key(), env.client_pub.clone()).await;
    env.known.lock().unwrap().add(
        &format!("127.0.0.1:{port2}"),
        "ssh-ed25519",
        &fp,
        &server_key.public_key().to_openssh().unwrap(),
    ).unwrap();
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port2);
    env.inv.upsert_host(h).unwrap();
    match try_connect(&env, None).await {
        Err(CoreError::HostKeyChanged { old_fingerprint, new_fingerprint, .. }) => {
            assert_eq!(old_fingerprint, fp);
            assert_ne!(new_fingerprint, fp);
        }
        Err(e) => panic!("attendu HostKeyChanged, obtenu {e}"),
        Ok(_) => panic!("connexion acceptée malgré un changement de clé d'hôte"),
    }
    // Même en « acceptant » la nouvelle empreinte, un changement reste bloquant
    // tant que l'ancienne clé n'a pas été explicitement oubliée.
    let new_fp = match try_connect(&env, None).await {
        Err(CoreError::HostKeyChanged { new_fingerprint, .. }) => new_fingerprint,
        _ => unreachable!(),
    };
    let sneaky = AcceptKey { host: format!("127.0.0.1:{port2}"), fingerprint: new_fp };
    assert!(matches!(try_connect(&env, Some(sneaky)).await, Err(CoreError::HostKeyChanged { .. })));
}

#[tokio::test]
async fn wrong_client_key_is_reported_as_auth_failure() {
    let server_key = random_key();
    let other = random_key();
    let port = start_server(server_key, other.public_key().clone()).await;
    let env = setup(port);
    let fp = match try_connect(&env, None).await {
        Err(CoreError::UnknownHostKey { fingerprint, .. }) => fingerprint,
        _ => panic!("attendu UnknownHostKey"),
    };
    let accept = AcceptKey { host: format!("127.0.0.1:{port}"), fingerprint: fp };
    match try_connect(&env, Some(accept)).await {
        Err(CoreError::AuthFailed { tried, .. }) => assert_eq!(tried, vec!["publickey"]),
        Err(e) => panic!("attendu AuthFailed, obtenu {e}"),
        Ok(_) => panic!("authentification acceptée avec une clé non autorisée"),
    }
}

#[tokio::test]
async fn mass_command_reports_one_result_per_host() {
    let env0 = setup(1);
    let port = start_server(random_key(), env0.client_pub.clone()).await;
    let mut env = env0;
    // 3 hôtes joignables + 1 hôte injoignable (port fermé).
    let closed = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let base = env.inv.host(env.host_id).unwrap().clone();
    let mut ids = vec![];
    for (i, p) in [port, port, port, closed].into_iter().enumerate() {
        let mut h = base.clone();
        h.id = Uuid::new_v4();
        h.name = format!("poste-{i}");
        h.port = Some(p);
        env.inv.upsert_host(h.clone()).unwrap();
        ids.push(h.id);
    }
    let targets: Vec<PreparedTarget> = ids
        .iter()
        .map(|id| PreparedTarget {
            wake: None,
            cli: None,
            host_id: *id,
            host_name: env.inv.host(*id).unwrap().name.clone(),
            winrm: None,
            chain: ssh::build_chain(&env.inv, &env.vault, *id, None, None).map(|mut c| {
                c.iter_mut().for_each(|t| t.trust_unknown = true);
                c
            }),
        })
        .collect();
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev = events.clone();
    let history = Arc::new(History::new(env._dir.path().join("history.jsonl")));
    mass::run(
        Uuid::new_v4(),
        targets,
        MassAction::Command { interpreter: Interpreter::Raw, script: "hostname".into(), timeout_secs: 10, what_if: false },
        MassContext { known: env.known.clone(), history: history.clone(), limit: 2, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: None, wave_gate: None },
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    )
    .await;

    {
    let ev = events.lock().unwrap();
    let finished: Vec<_> = ev.iter().filter_map(|e| match e { MassEvent::Finished { host_id, ok, .. } => Some((*host_id, *ok)), _ => None }).collect();
    assert_eq!(finished.len(), 4, "un résultat par hôte");
    assert_eq!(finished.iter().filter(|(_, ok)| *ok).count(), 3);
    assert!(finished.contains(&(ids[3], false)));
    assert!(matches!(ev.last(), Some(MassEvent::Done { ok: 3, failed: 1 })));
    assert!(ev.iter().any(|e| matches!(e, MassEvent::Output { text, .. } if text.contains("ran: hostname"))));
    // Journal : 4 entrées horodatées, consultables par hôte.
    assert_eq!(history.list(None, 100).unwrap().len(), 4);
    let h3 = history.list(Some(ids[3]), 10).unwrap();
    assert!(!h3[0].ok && h3[0].error.is_some());
    }

    // Vagues (F8) : l'hôte injoignable en canari (1re vague) arrête le reste.
    let order = [ids[3], ids[0], ids[1], ids[2]];
    let targets: Vec<PreparedTarget> = order
        .iter()
        .map(|id| PreparedTarget {
            wake: None,
            cli: None,
            host_id: *id,
            host_name: env.inv.host(*id).unwrap().name.clone(),
            winrm: None,
            chain: ssh::build_chain(&env.inv, &env.vault, *id, None, None).map(|mut c| {
                c.iter_mut().for_each(|t| t.trust_unknown = true);
                c
            }),
        })
        .collect();
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev2 = events.clone();
    let plan = mass::WavePlan { percents: vec![25, 100], pause_secs: 0, auto_continue: true, max_failure_percent: 0, window: String::new() };
    mass::run(
        Uuid::new_v4(),
        targets,
        MassAction::Command { interpreter: Interpreter::Raw, script: "hostname".into(), timeout_secs: 10, what_if: false },
        MassContext { known: env.known.clone(), history, limit: 2, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: Some(plan), wave_gate: None },
        Arc::new(move |e| ev2.lock().unwrap().push(e)),
    )
    .await;
    let ev = events.lock().unwrap();
    let not_run = ev.iter().filter(|e| matches!(e, MassEvent::Finished { error: Some(m), .. } if m.contains("arrêt automatique"))).count();
    assert_eq!(not_run, 3, "les 3 hôtes des vagues suivantes ne sont pas touchés");
    assert!(!ev.iter().any(|e| matches!(e, MassEvent::Output { .. })), "aucune commande exécutée après le canari en échec");
}

#[tokio::test]
async fn local_port_forward_tunnels_through_ssh() {
    use shelldeck_core::model::{ForwardKind, PortForward};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Service cible joignable « depuis le serveur » (ici localhost).
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tport = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = target.accept().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&[b"pong".as_slice(), &b].concat()).await.unwrap();
    });

    let env0 = setup(1);
    let port = start_server(random_key(), env0.client_pub.clone()).await;
    let mut env = env0;
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port);
    env.inv.upsert_host(h).unwrap();
    let mut chain = ssh::build_chain(&env.inv, &env.vault, env.host_id, None, None).unwrap();
    chain[0].trust_unknown = true;
    let conn = Arc::new(ssh::connect(chain, env.known.clone()).await.unwrap());

    let free = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let fwd = PortForward { kind: ForwardKind::Local, bind_address: None, bind_port: free, dest_host: Some("127.0.0.1".into()), dest_port: Some(tport), allow_non_loopback: false };
    let task = ssh::forward::start(conn.clone(), fwd, Arc::new(|_| {})).await.unwrap();

    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", free)).await.unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut out = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut out)).await.unwrap().unwrap();
    assert_eq!(&out, b"pongping");
    task.abort();
}

#[tokio::test]
async fn legacy_algorithms_require_opt_in() {
    use std::borrow::Cow;
    // Serveur « ancien » : uniquement DH group14-sha1, aes128-cbc, hmac-sha1, clé d'hôte ssh-rsa.
    let legacy = russh::Preferred {
        kex: Cow::Owned(vec![russh::kex::DH_G14_SHA1, russh::kex::EXTENSION_SUPPORT_AS_SERVER]),
        cipher: Cow::Owned(vec![russh::cipher::AES_128_CBC]),
        mac: Cow::Owned(vec![russh::mac::HMAC_SHA1]),
        ..Default::default()
    };
    let rsa = PrivateKey::random(&mut rand10::rng(), Algorithm::Rsa { hash: None }).unwrap();
    let env0 = setup(1);
    let port = start_server_with(rsa, env0.client_pub.clone(), legacy).await;
    let mut env = env0;
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port);
    env.inv.upsert_host(h.clone()).unwrap();
    let chain = |env: &Env| {
        let mut c = ssh::build_chain(&env.inv, &env.vault, env.host_id, None, None).unwrap();
        c[0].trust_unknown = true;
        c
    };

    // Sans option : échec, avec un message qui liste les propositions et suggère l'option.
    let err = ssh::connect(chain(&env), env.known.clone()).await.err().expect("refus par défaut");
    let msg = err.to_string();
    assert!(msg.contains("diffie-hellman-group14-sha1"), "le message cite la proposition du serveur : {msg}");
    assert!(msg.contains("Autoriser les algorithmes anciens"), "{msg}");

    // Option de l'hôte activée : repli, signalé sur la connexion.
    h.ssh.allow_legacy_fallback = true;
    env.inv.upsert_host(h.clone()).unwrap();
    let c = ssh::connect(chain(&env), env.known.clone()).await.expect("repli autorisé");
    assert!(c.legacy_used.is_some());

    // Préréglage explicite dans les options : connexion OK, sans repli.
    h.ssh.allow_legacy_fallback = false;
    h.ssh.extra_options = shelldeck_core::ssh::options::LEGACY_PRESET.to_string();
    env.inv.upsert_host(h).unwrap();
    let c = ssh::connect(chain(&env), env.known.clone()).await.expect("connexion avec les options héritées");
    assert!(c.legacy_used.is_none());
}

/// Port d'un serveur de test démarré pour l'environnement (clé client autorisée).
async fn env_with_server(preferred: russh::Preferred, mode: AuthMode) -> Env {
    let mut env = setup(1);
    let port = start_server_full(random_key(), env.client_pub.clone(), preferred, mode).await;
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port);
    env.inv.upsert_host(h).unwrap();
    env
}

fn trusted_chain(env: &Env, password: Option<&str>) -> Vec<ssh::Target> {
    let mut c = ssh::build_chain(
        &env.inv,
        &env.vault,
        env.host_id,
        password.map(|p| zeroize::Zeroizing::new(p.to_string())),
        None,
    )
    .unwrap();
    c[0].trust_unknown = true;
    c
}

#[tokio::test]
async fn none_auth_is_detected_and_blocks_mass_actions() {
    // Serveur type Cisco SG : la méthode « none » suffit, l'identification se fait dans la console.
    let env = env_with_server(russh::Preferred::default(), AuthMode::NoneOk).await;
    let c = ssh::connect(trusted_chain(&env, None), env.known.clone()).await.expect("connexion « none »");
    assert!(c.auth_none);
    assert!(c.check_mass_allowed().is_err(), "action de masse refusée par défaut");

    // Action de masse réelle : un résultat en échec avec le message explicite.
    let history = Arc::new(History::new(env._dir.path().join("h.jsonl")));
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev = events.clone();
    let mut chain = trusted_chain(&env, None);
    chain[0].policy.for_mass = true;
    mass::run(
        Uuid::new_v4(),
        vec![PreparedTarget { host_id: env.host_id, host_name: "sg".into(), wake: None, cli: None, winrm: None, chain: Ok(chain) }],
        MassAction::Command { interpreter: Interpreter::Raw, script: "show version".into(), timeout_secs: 10, what_if: false },
        MassContext { known: env.known.clone(), history, limit: 1, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: None, wave_gate: None },
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    )
    .await;
    let failed = events.lock().unwrap().iter().any(|e| {
        matches!(e, MassEvent::Finished { ok: false, error: Some(m), .. } if m.contains("sans authentification SSH"))
    });
    assert!(failed, "l'hôte « none » est refusé en action de masse");

    // Option explicite de l'hôte : autorisé.
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.ssh.allow_unauthenticated_exec = true;
    let mut env = env;
    env.inv.upsert_host(h).unwrap();
    let c = ssh::connect(trusted_chain(&env, None), env.known.clone()).await.unwrap();
    assert!(c.check_mass_allowed().is_ok());
}

#[tokio::test]
async fn password_server_refusing_none_keeps_current_behaviour() {
    // « none » refusé, seul « password » annoncé : la clé n'est même pas proposée.
    let env = env_with_server(russh::Preferred::default(), AuthMode::Password("s3cret".into())).await;
    let c = ssh::connect(trusted_chain(&env, Some("s3cret")), env.known.clone()).await.expect("mot de passe accepté");
    assert!(!c.auth_none);
    match ssh::connect(trusted_chain(&env, Some("faux")), env.known.clone()).await {
        Err(CoreError::AuthFailed { tried, .. }) => {
            assert_eq!(tried, vec!["password".to_string()], "seules les méthodes annoncées sont tentées, une fois")
        }
        other => panic!("échec d'authentification attendu, obtenu {:?}", other.err()),
    }
}

#[tokio::test]
async fn ecdh_is_chosen_before_group_exchange() {
    use std::borrow::Cow;
    // Proposition type Cisco SG220 : ECDH NIST, échange de groupe DH, group14-sha1 ; pas de curve25519.
    let sg = russh::Preferred {
        kex: Cow::Owned(vec![
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::DH_GEX_SHA256,
            russh::kex::DH_G14_SHA1,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
        ]),
        ..Default::default()
    };
    let env = env_with_server(sg, AuthMode::Key).await;
    let c = ssh::connect(trusted_chain(&env, None), env.known.clone()).await.expect("négociation sans option");
    assert!(c.legacy_used.is_none(), "aucun algorithme ancien nécessaire");
}

#[tokio::test]
async fn kexinit_probe_reads_server_proposal() {
    let env = env_with_server(russh::Preferred::default(), AuthMode::Key).await;
    let port = env.inv.host(env.host_id).unwrap().port.unwrap();
    let p = ssh::kexprobe::server_proposal("127.0.0.1", port).await.expect("proposition lue");
    assert!(p.banner.starts_with("SSH-2.0-"));
    assert!(p.kex.iter().any(|k| k == "curve25519-sha256"));
    assert!(!p.host_key.is_empty());
}

#[tokio::test]
async fn playbook_conditions_and_stop_on_error() {
    use shelldeck_core::mass::PlaybookStep;
    let env = env_with_server(russh::Preferred::default(), AuthMode::Key).await;
    let step = |name: &str, script: &str, only_if: bool, stop: bool| PlaybookStep {
        name: name.into(),
        interpreter: Interpreter::Raw,
        script: script.into(),
        timeout_secs: 10,
        only_if_previous_ok: only_if,
        stop_on_error: stop,
        id: None,
        on_success: None,
        on_failure: None,
    };
    let steps = vec![
        step("a", "echo a", false, true),
        step("b", "fail now", false, false),
        step("c", "echo c", true, true),
        step("d", "echo d", false, true),
    ];
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev = events.clone();
    let history = Arc::new(History::new(env._dir.path().join("h.jsonl")));
    mass::run(
        Uuid::new_v4(),
        vec![PreparedTarget { host_id: env.host_id, host_name: "p".into(), wake: None, cli: None, winrm: None, chain: Ok(trusted_chain(&env, None)) }],
        MassAction::Playbook { steps, what_if: false },
        MassContext { known: env.known.clone(), history, limit: 1, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: None, wave_gate: None },
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    )
    .await;
    let ev = events.lock().unwrap().clone();
    let out: String = ev.iter().filter_map(|e| match e { MassEvent::Output { text, .. } => Some(text.as_str()), _ => None }).collect();
    assert!(out.contains("ran: echo a") && out.contains("ran: fail now") && out.contains("ran: echo d"));
    assert!(!out.contains("ran: echo c") && out.contains("ignorée"), "étape conditionnelle sautée");
    assert!(ev.iter().any(|e| matches!(e, MassEvent::Finished { ok: false, .. })), "playbook en échec partiel");
}

#[tokio::test]
async fn wrong_password_is_not_sprayed_in_parallel() {
    // 8 postes, 8 connexions simultanées autorisées, arrêt après 3 échecs : sans authentification
    // en série jusqu'au premier succès, les 8 tentatives partiraient d'un coup (verrouillage AD).
    let mut env = env_with_server(russh::Preferred::default(), AuthMode::Password("bon-verrouillage".into())).await;
    let pw = env.vault.add_password("faux".into(), Some("admin".into()), shelldeck_core::vault::Secret::new(LOCKOUT_PW.into())).unwrap();
    let base = env.inv.host(env.host_id).unwrap().clone();
    let mut ids = vec![];
    for i in 0..8 {
        let mut h = base.clone();
        h.id = Uuid::new_v4();
        h.name = format!("pc-{i}");
        h.key_id = None;
        h.password_id = Some(pw.id);
        env.inv.upsert_host(h.clone()).unwrap();
        ids.push(h.id);
    }
    let targets: Vec<PreparedTarget> = ids
        .iter()
        .map(|id| PreparedTarget {
            wake: None,
            cli: None,
            host_id: *id,
            host_name: env.inv.host(*id).unwrap().name.clone(),
            winrm: None,
            chain: ssh::build_chain(&env.inv, &env.vault, *id, None, None).map(|mut c| {
                c.iter_mut().for_each(|t| t.trust_unknown = true);
                c
            }),
        })
        .collect();
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev = events.clone();
    let history = Arc::new(History::new(env._dir.path().join("history.jsonl")));
    mass::run(
        Uuid::new_v4(),
        targets,
        MassAction::Command { interpreter: Interpreter::Raw, script: "hostname".into(), timeout_secs: 10, what_if: false },
        MassContext { known: env.known.clone(), history, limit: 8, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: None, wave_gate: None },
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    )
    .await;
    assert_eq!(LOCKOUT_ATTEMPTS.load(std::sync::atomic::Ordering::SeqCst), 3, "3 tentatives au plus, pas 8");
    let ev = events.lock().unwrap();
    assert!(matches!(ev.last(), Some(MassEvent::Done { ok: 0, failed: 8 })));
}

#[tokio::test]
async fn switch_command_in_mass_uses_keyboard_interactive_and_cli() {
    // Cisco SG : seule la méthode keyboard-interactive est annoncée. Une commande brute en masse
    // sur un hôte de type Cisco s'authentifie et passe par le moteur CLI (invite `sw#`).
    let mut env = env_with_server(russh::Preferred::default(), AuthMode::Switch("sg-pass".into())).await;
    let pw = env.vault.add_password("sg".into(), Some("admin".into()), shelldeck_core::vault::Secret::new("sg-pass".into())).unwrap();
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.key_id = None;
    h.password_id = Some(pw.id);
    h.machine_type = shelldeck_core::model::MachineType::Cisco;
    env.inv.upsert_host(h).unwrap();
    let action = MassAction::Command { interpreter: Interpreter::Raw, script: "show version".into(), timeout_secs: 20, what_if: false };
    let targets = mass::prepare_targets(&env.inv, &env.vault, &[env.host_id], &action, true);
    let events = Arc::new(Mutex::new(Vec::<MassEvent>::new()));
    let ev = events.clone();
    let history = Arc::new(History::new(env._dir.path().join("h.jsonl")));
    mass::run(
        Uuid::new_v4(),
        targets,
        action,
        MassContext { known: env.known.clone(), history, limit: 4, max_auth_failures: 3, configs_dir: None, verify_key: None, vault_fingerprints: vec![], facts_dir: None, waves: None, wave_gate: None },
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    )
    .await;
    let ev = events.lock().unwrap().clone();
    let out: String = ev.iter().filter_map(|e| match e { MassEvent::Output { text, .. } => Some(text.clone()), _ => None }).collect();
    let fin = ev.iter().find_map(|e| match e { MassEvent::Finished { ok, error, .. } => Some((*ok, error.clone())), _ => None });
    assert_eq!(fin, Some((true, None)), "sortie : {out}");
    assert!(out.contains("Cisco SG350"), "sortie : {out}");

    // Hôte générique (pas un équipement réseau) : keyboard-interactive reste refusé en masse, avec un message clair.
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.machine_type = Default::default();
    env.inv.upsert_host(h).unwrap();
    let mut chain = ssh::build_chain(&env.inv, &env.vault, env.host_id, None, None).unwrap();
    chain[0].policy.for_mass = true;
    match ssh::connect(chain, env.known.clone()).await {
        Err(CoreError::AuthFailed { tried, .. }) => assert!(tried.iter().any(|t| t.contains("keyboard-interactive non essayé")), "{tried:?}"),
        other => panic!("échec attendu, obtenu {:?}", other.err()),
    }
}

// ───────────────────────────── Pont agent, de bout en bout ─────────────────────────────

struct AgentTestEnv {
    dir: std::path::PathBuf,
    inv: Mutex<Inventory>,
    vault: Mutex<Vault>,
    masker: Arc<std::sync::RwLock<shelldeck_core::redact::SecretMasker>>,
    known: Arc<Mutex<KnownHosts>>,
    history: Arc<History>,
    audit: shelldeck_core::audit::AuditLog,
}

impl shelldeck_core::agent::AgentEnv for AgentTestEnv {
    fn data_dir(&self) -> std::path::PathBuf {
        self.dir.clone()
    }
    fn configs_dir(&self) -> std::path::PathBuf {
        self.dir.join("configs")
    }
    fn with_state(&self, f: &mut dyn FnMut(&Inventory, &mut Vault)) {
        let inv = self.inv.lock().unwrap();
        let mut v = self.vault.lock().unwrap();
        f(&inv, &mut v)
    }
    fn masker(&self) -> Arc<std::sync::RwLock<shelldeck_core::redact::SecretMasker>> {
        self.masker.clone()
    }
    fn known_hosts(&self) -> Arc<Mutex<KnownHosts>> {
        self.known.clone()
    }
    fn history(&self) -> Arc<History> {
        self.history.clone()
    }
    fn audit(&self, caller: &str, action: &str, target: &str, detail: &str) {
        self.audit.log_as(caller, action, target, detail)
    }
    fn monitor_status(&self, _host_id: Uuid) -> Vec<serde_json::Value> {
        vec![]
    }
    fn notify(&self, _n: shelldeck_core::agent::Notice) {}
}

/// run_command via le courtier contre le serveur SSH de test : identifiant du dossier de l'agent
/// injecté côté Rust, sortie (qui reprend la commande, donc le secret) masquée, clé d'hôte
/// inconnue refusée (jamais de `trust_unknown` pour l'agent).
#[tokio::test]
async fn agent_broker_runs_a_command_end_to_end() {
    use shelldeck_core::agent::{policy, rules::AllowRule, tokens::TokenStore, AgentMode, Broker, MassExecutor, PolicyInput};
    use shelldeck_core::agentlink::{LinkHandler, LinkRequest, PeerInfo};
    const PW: &str = "Agent-Pw-123456";
    let server_key = random_key();
    let mut env = setup(1);
    let port = start_server_full(server_key.clone(), env.client_pub.clone(), russh::Preferred::default(), AuthMode::Password(PW.into())).await;
    let dir = env._dir.path().to_path_buf();
    // Identifiant dans le dossier du coffre réservé à l'agent.
    let folder = env.vault.folder_save(shelldeck_core::vault::VaultFolder { id: Uuid::new_v4(), name: "agent".into() }).unwrap();
    let cred = env.vault.add_password("agent-ops".into(), Some("agent-ops".into()), shelldeck_core::vault::Secret::new(PW.into())).unwrap();
    env.vault.set_folder(cred.id, Some(folder.id)).unwrap();
    let mut h = env.inv.host(env.host_id).unwrap().clone();
    h.port = Some(port);
    h.key_id = None;
    h.password_id = Some(cred.id);
    env.inv.upsert_host(h.clone()).unwrap();
    // Même serveur sous un autre nom : clé d'hôte jamais vue.
    let mut unknown = h.clone();
    unknown.id = Uuid::new_v4();
    unknown.name = "inconnu".into();
    unknown.address = "localhost".into();
    env.inv.upsert_host(unknown.clone()).unwrap();
    env.known
        .lock()
        .unwrap()
        .add(
            &format!("127.0.0.1:{port}"),
            "ssh-ed25519",
            &server_key.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string(),
            &server_key.public_key().to_openssh().unwrap(),
        )
        .unwrap();
    let integrity = shelldeck_core::agent::integrity::InventoryIntegrity::new(&dir, &dir.join("inv.json"));
    integrity.unlock(env.vault.derive_subkey(shelldeck_core::agent::integrity::MAC_KEY_PURPOSE).unwrap());
    let pkey = env.vault.derive_subkey(policy::POLICY_KEY_PURPOSE).unwrap();
    let inp = PolicyInput {
        hosts: vec![h.id, unknown.id],
        mode: AgentMode::ReadOnly,
        allowlist: vec![AllowRule { pattern: "echo".into(), prefix: true, write: false, interpreter: None }],
        credential_folder: Some(folder.id),
        ..Default::default()
    };
    let creds = policy::CredIndex::from_vault(&env.vault).unwrap();
    let (mut pol, w) = policy::resolve(&inp, &env.inv, None, &creds, &[], chrono::Utc::now()).unwrap();
    pol.effective_at = pol.saved_at;
    // Ancres (anti-retour arrière) dans le coffre, comme dans l'application.
    let vault_m = Arc::new(Mutex::new(std::mem::replace(&mut env.vault, Vault::new(dir.join("autre.json")))));
    policy::save(&dir, &pkey, pol, None, w, vault_m.as_ref()).unwrap();
    let tkey = vault_m.lock().unwrap().derive_subkey(shelldeck_core::agent::tokens::TOKENS_KEY_PURPOSE).unwrap();
    let token = TokenStore::open(&dir, &tkey, vault_m.clone()).unwrap().create("e2e", false).unwrap().token.to_string();
    env.vault = std::mem::replace(&mut *vault_m.lock().unwrap(), Vault::new(dir.join("autre.json")));
    let masker = Arc::new(std::sync::RwLock::new(shelldeck_core::redact::SecretMasker::from_values(env.vault.secret_values())));
    let agent_env = Arc::new(AgentTestEnv {
        dir: dir.clone(),
        inv: Mutex::new(std::mem::replace(&mut env.inv, Inventory::detached(Default::default()))),
        vault: Mutex::new(std::mem::replace(&mut env.vault, Vault::new(dir.join("autre.json")))),
        masker,
        known: env.known.clone(),
        history: Arc::new(History::new(dir.join("history.jsonl"))),
        audit: shelldeck_core::audit::AuditLog::open(&dir),
    });
    let broker = Broker::new(agent_env.clone(), Arc::new(MassExecutor), integrity);
    broker.enable(Duration::from_secs(600), "test".into(), tokio::sync::watch::channel(false).0);
    let peer = PeerInfo { pid: Some(1), user: Some("u".into()), exe: None };
    let call = |host: &str| LinkRequest {
        id: 1,
        token: zeroize::Zeroizing::new(token.clone()),
        tool: "run_command".into(),
        args: serde_json::json!({ "host": host, "command": format!("echo {PW}") }),
    };
    let r = broker.call(&peer, call("local")).await;
    assert!(r.ok, "{:?}", r.error);
    let out = r.result["output"].as_str().unwrap();
    assert!(out.contains("ran: echo ***"), "{out}");
    assert!(!out.contains(PW) && !out.contains("127.0.0.1"), "{out}");
    assert_eq!(r.result["exitCode"], 0);
    // Clé d'hôte inconnue : refus, et elle n'est pas enregistrée.
    let r = broker.call(&peer, call("inconnu")).await;
    let text = format!("{:?} {:?}", r.error, r.result);
    assert!(!r.result["ok"].as_bool().unwrap_or(false), "{text}");
    assert!(!text.contains(PW));
    assert!(env.known.lock().unwrap().list().iter().all(|k| !k.host.starts_with("localhost")));
    assert!(agent_env.audit.verify().ok);
}
