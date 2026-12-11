//! Test de bout en bout contre le faux serveur RDP (testserver/, compilé à part :
//! `cargo build --manifest-path testserver/Cargo.toml`). Ignoré s'il est absent.
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn server_exe() -> Option<std::path::PathBuf> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testserver/target/debug/rdp-testserver.exe");
    p.exists().then_some(p)
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

/// Lance le faux serveur ; renvoie le processus et les lignes de sa sortie.
fn start_server(port: u16) -> Option<(Kill, mpsc::Receiver<String>)> {
    let mut child = Command::new(server_exe()?).args([&port.to_string(), "alice", "s3cret"]).stdout(Stdio::piped()).spawn().ok()?;
    let out = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(20)).ok().as_deref(), Some("READY"));
    Some((Kill(child), rx))
}

fn read_frame(r: &mut impl Read) -> (u8, Vec<u8>) {
    let mut h = [0u8; 5];
    r.read_exact(&mut h).unwrap();
    let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
    let mut b = vec![0; len];
    r.read_exact(&mut b).unwrap();
    (h[0], b)
}

fn event(b: &[u8]) -> serde_json::Value {
    serde_json::from_slice(b).unwrap()
}

fn client(port: u16, password: &str) -> (Kill, std::process::ChildStdin, std::process::ChildStdout) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_shelldeck-rdp")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let stdout = c.stdout.take().unwrap();
    let p = serde_json::json!({ "host": "127.0.0.1", "port": port, "username": "alice", "password": password, "width": 800, "height": 600 });
    writeln!(stdin, "{p}").unwrap();
    (Kill(c), stdin, stdout)
}

#[test]
fn connects_shows_image_and_sends_keys() {
    let Some((_srv, lines)) = start_server(34891) else { return eprintln!("faux serveur absent : test ignoré") };
    let (_c, mut stdin, mut out) = client(34891, "s3cret");

    // 1. Certificat soumis avant l'authentification.
    let (k, b) = read_frame(&mut out);
    let ev = event(&b);
    assert_eq!((k, ev["t"].as_str()), (2, Some("cert")), "{ev}");
    assert!(ev["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    writeln!(stdin, r#"{{"t":"cert","accept":true}}"#).unwrap();

    // 2. Connexion puis carré rouge (RGBA).
    let mut connected = false;
    let mut red = false;
    for _ in 0..200 {
        let (k, b) = read_frame(&mut out);
        match k {
            2 => {
                let ev = event(&b);
                assert_ne!(ev["t"], "error", "{ev}");
                if ev["t"] == "connected" {
                    connected = true;
                }
            }
            1 => {
                let (x, y, w, h) = (u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]]), u16::from_le_bytes([b[4], b[5]]), u16::from_le_bytes([b[6], b[7]]));
                let px = &b[8..];
                assert_eq!(px.len(), usize::from(w) * usize::from(h) * 4);
                // Pixel (20, 20) de l'écran s'il est dans le rectangle reçu.
                if (x..x + w).contains(&20) && (y..y + h).contains(&20) {
                    let i = (usize::from(20 - y) * usize::from(w) + usize::from(20 - x)) * 4;
                    // Compression avec perte : rouge à ±3 près.
                    if px[i] >= 250 && px[i + 1] <= 3 && px[i + 2] <= 3 {
                        red = true;
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    assert!(connected && red, "connecté : {connected}, carré rouge reçu : {red}");

    // 3. Touche « A » (scancode 0x1E) puis flèche haut (étendue 0xE048).
    writeln!(stdin, r#"{{"t":"key","code":30,"down":true}}"#).unwrap();
    writeln!(stdin, r#"{{"t":"key","code":30,"down":false}}"#).unwrap();
    writeln!(stdin, r#"{{"t":"key","code":57416,"down":true}}"#).unwrap();
    let keys: Vec<String> = (0..2).filter_map(|_| lines.recv_timeout(Duration::from_secs(10)).ok()).collect();
    assert_eq!(keys, ["KEY 1e", "KEY e048"]);
}

#[test]
fn wrong_password_is_an_auth_error() {
    let Some((_srv, _lines)) = start_server(34892) else { return };
    let (_c, mut stdin, mut out) = client(34892, "faux");
    let (_, b) = read_frame(&mut out);
    assert_eq!(event(&b)["t"], "cert");
    writeln!(stdin, r#"{{"t":"cert","accept":true}}"#).unwrap();
    let (_, b) = read_frame(&mut out);
    let ev = event(&b);
    assert_eq!(ev["t"], "error", "{ev}");
    assert_eq!(ev["kind"], "auth", "{ev}");
}

#[test]
fn refused_certificate_sends_no_credentials() {
    let Some((_srv, _lines)) = start_server(34893) else { return };
    let (_c, mut stdin, mut out) = client(34893, "s3cret");
    let (_, b) = read_frame(&mut out);
    assert_eq!(event(&b)["t"], "cert");
    writeln!(stdin, r#"{{"t":"cert","accept":false}}"#).unwrap();
    let (_, b) = read_frame(&mut out);
    let ev = event(&b);
    assert_eq!((ev["t"].as_str(), ev["kind"].as_str()), (Some("error"), Some("cert")), "{ev}");
}

// ------------------------------------------------------------------------------------------
// Presse-papiers
// ------------------------------------------------------------------------------------------

struct Session {
    _srv: Kill,
    srv_in: std::process::ChildStdin,
    srv_lines: mpsc::Receiver<String>,
    _client: Kill,
    stdin: std::process::ChildStdin,
    events: mpsc::Receiver<serde_json::Value>,
}

impl Session {
    /// Faux serveur + client connecté ; `before_cert` : commandes envoyées avant d'accepter le
    /// certificat (doivent être mises en attente).
    fn start(port: u16, before_cert: &[String]) -> Option<Self> {
        let mut child =
            Command::new(server_exe()?).args([&port.to_string(), "alice", "s3cret"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
        let srv_in = child.stdin.take()?;
        let sout = child.stdout.take()?;
        let (tx, srv_lines) = mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(sout).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        assert_eq!(srv_lines.recv_timeout(Duration::from_secs(20)).ok().as_deref(), Some("READY"));
        let (client, mut stdin, mut out) = client(port, "s3cret");
        let (_, b) = read_frame(&mut out);
        assert_eq!(event(&b)["t"], "cert");
        for c in before_cert {
            writeln!(stdin, "{c}").unwrap();
        }
        writeln!(stdin, r#"{{"t":"cert","accept":true}}"#).unwrap();
        let (etx, events) = mpsc::channel();
        std::thread::spawn(move || loop {
            let mut h = [0u8; 5];
            if out.read_exact(&mut h).is_err() {
                break;
            }
            let mut b = vec![0; u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize];
            if out.read_exact(&mut b).is_err() {
                break;
            }
            if h[0] == 2 && etx.send(event(&b)).is_err() {
                break;
            }
        });
        let s = Session { _srv: Kill(child), srv_in, srv_lines, _client: client, stdin, events };
        s.wait_event("connected");
        Some(s)
    }

    /// Prochain événement de type `t` (les autres sont ignorés, sauf les erreurs).
    fn wait_event(&self, t: &str) -> serde_json::Value {
        loop {
            let ev = self.events.recv_timeout(Duration::from_secs(15)).unwrap_or_else(|_| panic!("événement « {t} » attendu"));
            assert_ne!(ev["t"], "error", "{ev}");
            if ev["t"] == t {
                return ev;
            }
        }
    }

    /// Prochaine ligne du serveur commençant par `prefix`.
    fn wait_line(&self, prefix: &str) -> String {
        loop {
            let l = self.srv_lines.recv_timeout(Duration::from_secs(15)).unwrap_or_else(|_| panic!("ligne « {prefix} » attendue"));
            if l.starts_with(prefix) {
                return l;
            }
        }
    }

    fn cmd(&mut self, v: serde_json::Value) {
        writeln!(self.stdin, "{v}").unwrap();
    }

    fn server(&mut self, line: &str) {
        writeln!(self.srv_in, "{line}").unwrap();
    }
}

#[test]
fn clipboard_text_local_to_remote() {
    // Commande envoyée avant même l'acceptation du certificat : mise en attente.
    let early = serde_json::json!({ "t": "clipText", "text": "héllo\nwörld 🌍" }).to_string();
    let Some(mut s) = Session::start(34894, &[early]) else { return };
    assert_eq!(s.wait_line("CLIP"), r#"CLIP "héllo\r\nwörld 🌍""#);
    s.cmd(serde_json::json!({ "t": "clipText", "text": "second" }));
    assert_eq!(s.wait_line("CLIP"), r#"CLIP "second""#);
}

#[test]
fn clipboard_text_remote_to_local() {
    let Some(mut s) = Session::start(34895, &[]) else { return };
    s.server("COPY Bonjour 🌍");
    assert_eq!(s.wait_event("clipText")["text"], "Bonjour 🌍");
    // Même texte : pas de nouvel événement ; le suivant est « B ».
    s.server("COPY Bonjour 🌍");
    s.server("COPY B");
    assert_eq!(s.wait_event("clipText")["text"], "B");
    // L'application renvoie le texte reçu (écho de son presse-papiers) : rien n'est proposé au
    // serveur ; un nouveau texte local, lui, l'est.
    s.cmd(serde_json::json!({ "t": "clipText", "text": "B" }));
    s.cmd(serde_json::json!({ "t": "clipText", "text": "C" }));
    assert_eq!(s.wait_line("CLIP"), r#"CLIP "C""#);
}

#[test]
fn clipboard_files_local_to_remote() {
    let dir = std::env::temp_dir().join(format!("shelldeck-rdp-e2e-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("dossier/sous")).unwrap();
    std::fs::write(dir.join("a.txt"), "contenu A").unwrap();
    std::fs::write(dir.join("dossier/b.txt"), "B").unwrap();
    std::fs::write(dir.join("dossier/sous/c.txt"), "fichier C, plusieurs plages").unwrap();
    let paths = [dir.join("a.txt"), dir.join("dossier")].map(|p| p.to_string_lossy().into_owned());

    let Some(mut s) = Session::start(34896, &[]) else { return };
    s.cmd(serde_json::json!({ "t": "clipFiles", "paths": paths }));
    assert_eq!(s.wait_line("FILES"), "FILES 5");
    let mut got: Vec<String> = (0..5).map(|_| s.wait_line("")).filter(|l| l.starts_with("DIR") || l.starts_with("FILE")).collect();
    got.sort();
    assert_eq!(
        got,
        [
            r#"DIR "dossier""#,
            r#"DIR "dossier\\sous""#,
            r#"FILE "a.txt" 9 "contenu A""#,
            r#"FILE "dossier\\b.txt" 1 "B""#,
            r#"FILE "dossier\\sous\\c.txt" 27 "fichier C, plusieurs plages""#,
        ]
    );
    // Progression puis fin.
    let mut last = std::collections::HashMap::new();
    loop {
        let ev = s.events.recv_timeout(Duration::from_secs(15)).expect("clipFilesDone attendu");
        assert_ne!(ev["t"], "error", "{ev}");
        if ev["t"] == "fileProgress" {
            assert!(ev["done"].as_u64() <= ev["total"].as_u64(), "{ev}");
            last.insert(ev["name"].as_str().unwrap().to_owned(), (ev["done"].as_u64().unwrap(), ev["total"].as_u64().unwrap()));
        }
        if ev["t"] == "clipFilesDone" {
            break;
        }
    }
    assert_eq!(last.get("dossier\\sous\\c.txt"), Some(&(27, 27)));
    assert_eq!(last.get("a.txt"), Some(&(9, 9)));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn clipboard_files_over_limit_is_refused() {
    let Some(mut s) = Session::start(34897, &[]) else { return };
    let dir = std::env::temp_dir().join(format!("shelldeck-rdp-e2e-many-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // 10 001 éléments : le dossier + 10 000 fichiers vides.
    for i in 0..10_000 {
        std::fs::write(dir.join(format!("{i}")), "").unwrap();
    }
    s.cmd(serde_json::json!({ "t": "clipFiles", "paths": [dir.to_string_lossy()] }));
    let ev = loop {
        let ev = s.events.recv_timeout(Duration::from_secs(30)).expect("erreur attendue");
        if ev["t"] == "warning" {
            break ev;
        }
        assert_ne!(ev["t"], "error", "erreur bloquante inattendue : {ev}");
    };
    assert!(ev["message"].as_str().unwrap().contains("trop de fichiers"), "{ev}");
    // La session continue.
    s.server("COPY toujours là");
    assert_eq!(s.wait_event("clipText")["text"], "toujours là");
    std::fs::remove_dir_all(&dir).ok();
}
